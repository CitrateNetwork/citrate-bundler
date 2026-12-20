/**
 * MEMBER-TOKEN-064 (owner 2026-12-20, option 1(a)): a cancellation or an expiry keeps the member's
 * leaf; identity's relay and this sponsor refuse re-proofs while the member is unpaid, so the token
 * lapses within the revocation limit and re-proves on the same leaf after a new payment. The
 * sponsor:
 *  - sponsors a member's own MemberSBTv2.reprove only when identity says KYC "verified" AND
 *    payment "paid" (one generic reason to the client, the detail in the operator log);
 *  - refuses when the checker cannot say "paid" (unknown, an old identity without `payment`, a
 *    checker without payment(), no checker);
 *  - leaves the attestor account's relayed re-proof to identity (identity gates it before sending);
 *  - refuses to boot with a rule open to members' re-proofs and no KYC check configured.
 * Plus the real HTTP checker reads identity's `payment` field fail closed.
 * Test keys and addresses only.
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { encodeFunctionData, getAddress, toHex, type Address, type Hex } from 'viem';

import { encodeCreateAccount } from '../src/account-origin.js';
import { PQ_ACCOUNT_EXEC_ABI } from '../src/calldata-policy.js';
import { loadConfig } from '../src/config.js';
import { createKycChecker, hasMemberReprove, type KycChecker, type KycVerdict, type PaymentVerdict } from '../src/kyc-check.js';
import { createLogger } from '../src/log.js';
import { createSponsor, REPROVE_SELECTOR, SponsorError } from '../src/sponsor.js';
import { accountOf, baseEnv, CHAIN_ID, creation, ENTRY_POINT, FakeChain, MEMBER_SBT, MINT_SELECTOR, memRedis, rpcOp, testKey } from './helpers.js';

const T0 = Date.UTC(2026, 11, 20, 9, 0, 0);
const CID = toHex(CHAIN_ID);
const GWEI = 1_000_000_000n;
/** A test-only service secret, the same fixture as kyc-mint.test.ts. */
const SHARED_FIXTURE = 'sponsor-kyc-secret-0123456789abcdef';

const reproveCall: Hex = encodeFunctionData({
  abi: PQ_ACCOUNT_EXEC_ABI,
  functionName: 'execute',
  args: [MEMBER_SBT, 0n, `${REPROVE_SELECTOR}${'00'.repeat(96)}` as Hex],
});

function checker(kyc: KycVerdict, payment: PaymentVerdict | null, asked: string[] = []): KycChecker {
  const c: KycChecker = {
    async check(a: Address) {
      asked.push(`kyc:${getAddress(a)}`);
      return kyc;
    },
  };
  if (payment !== null) {
    c.payment = async (a: Address) => {
      asked.push(`pay:${getAddress(a)}`);
      return payment;
    };
  }
  return c;
}

function setup(kyc: KycChecker | undefined, over: Record<string, string> = {}) {
  const key = testKey();
  const chain = new FakeChain(key);
  const att = creation(7);
  const attestor = chain.deploy(att);
  const env = baseEnv({
    SPONSOR_ALLOW_RULES: JSON.stringify([
      { name: 'membership-mint', target: MEMBER_SBT, selectors: [MINT_SELECTOR] },
      { name: 'membership-reprove', target: MEMBER_SBT, selectors: [REPROVE_SELECTOR] },
    ]),
    SPONSOR_MINT_CONTRACT: MEMBER_SBT,
    SPONSOR_ATTESTOR_ACCOUNT: attestor,
    SPONSOR_ATTESTOR_MAX_FEE_PER_GAS_WEI: GWEI.toString(),
    SPONSOR_ATTESTOR_MAX_COST_PER_OP_WEI: (5_000_000n * GWEI).toString(),
    ...over,
  });
  const config = loadConfig(env);
  const lines: string[] = [];
  const sponsor = createSponsor({ ...(kyc ? { kyc } : {}), config, key, chain, redis: memRedis(), log: createLogger((l) => lines.push(l)), now: () => T0 });
  const memberOp = () => rpcOp({ callData: reproveCall, callGasLimit: '0x30d40' });
  const relayOp = () => rpcOp({ sender: attestor, factory: undefined, factoryData: undefined, nonce: '0x1', callGasLimit: '0x30d40', callData: reproveCall });
  const ctx = { pqAccount: { factoryData: encodeCreateAccount(att) } };
  return { sponsor, lines, memberOp, relayOp, ctx, attestor };
}

async function reason(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof SponsorError) return e.reason;
    throw e;
  }
  return 'ok';
}

describe('a member\'s own re-proof needs identity to say verified AND paid', () => {
  it('detects a wrapped re-proof (execute and executeBatch), not a mint', () => {
    expect(hasMemberReprove(reproveCall)).toBe(true);
    const batch = encodeFunctionData({
      abi: PQ_ACCOUNT_EXEC_ABI,
      functionName: 'executeBatch',
      args: [[MEMBER_SBT], [0n], [`${REPROVE_SELECTOR}${'00'.repeat(96)}` as Hex]],
    });
    expect(hasMemberReprove(batch)).toBe(true);
    const mint = encodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, functionName: 'execute', args: [MEMBER_SBT, 0n, `${MINT_SELECTOR}${'00'.repeat(32)}` as Hex] });
    expect(hasMemberReprove(mint)).toBe(false);
    expect(hasMemberReprove('0x')).toBe(false);
  });

  it('verified and paid: sponsored; identity is asked about the sender', async () => {
    const asked: string[] = [];
    const { sponsor, memberOp } = setup(checker('verified', 'paid', asked));
    expect(await reason(sponsor.sign([memberOp(), ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('ok');
    const sender = accountOf(creation());
    expect(asked).toEqual([`kyc:${sender}`, `pay:${sender}`]);
  });

  it('not paid, unknown, or a checker without payment(): refused with the one generic reason (sign and stub)', async () => {
    for (const payment of ['not_paid', 'unknown', null] as const) {
      const { sponsor, memberOp, lines } = setup(checker('verified', payment));
      expect(await reason(sponsor.sign([memberOp(), ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('reprove_refused');
      expect(await reason(sponsor.stub([memberOp(), ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('reprove_refused');
      expect(lines.join()).toContain('sponsor.reprove_refused');
    }
  });

  it('paid but KYC not verified: refused the same way', async () => {
    for (const v of ['kyc_expired', 'person_revoked', 'kyc_unavailable'] as const) {
      const { sponsor, memberOp, lines } = setup(checker(v, 'paid'));
      expect(await reason(sponsor.sign([memberOp(), ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('reprove_refused');
      expect(lines.join()).toMatch(new RegExp(v));
    }
  });

  it('the attestor account\'s relayed re-proof is left to identity (it is not asked here)', async () => {
    const asked: string[] = [];
    const { sponsor, relayOp, ctx } = setup(checker('kyc_expired', 'not_paid', asked));
    expect(await reason(sponsor.sign([relayOp(), ENTRY_POINT, CID, ctx], '203.0.113.7'))).not.toBe('reprove_refused');
    expect(asked).toEqual([]);
  });

  it('boot refuses a rule open to members\' re-proofs without the KYC check; an attestor-only rule does not need it', () => {
    const rules = (r: object[]) => ({ SPONSOR_ALLOW_RULES: JSON.stringify(r), SPONSOR_KYC_STATUS_URL: '', SPONSOR_KYC_STATUS_SECRET_FILE: '' });
    expect(() => loadConfig(baseEnv(rules([{ name: 'membership-reprove', target: MEMBER_SBT, selectors: [REPROVE_SELECTOR] }])))).toThrow(/re-proofs \(0xc2f397d9\)/);
    const attestor = accountOf(creation(7));
    expect(() => loadConfig(baseEnv(rules([{ name: 'attestor-reprove', target: MEMBER_SBT, selectors: [REPROVE_SELECTOR], senders: [attestor] }])))).not.toThrow();
  });
});

describe('the HTTP checker reads identity\'s payment field fail closed', () => {
  let server: Server;
  let url = '';
  const ACCOUNT = accountOf(creation());
  let reply: { status: number; body: unknown } = { status: 200, body: {} };

  beforeAll(async () => {
    server = createServer((_req, res) => {
      res.writeHead(reply.status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(reply.body));
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/membership/kyc-status`;
  });
  afterAll(() => server.close());

  it('paid and not_paid as said; missing, other values, another account, non-200 or unreachable are unknown', async () => {
    const c = createKycChecker({ url, secret: SHARED_FIXTURE, tls: 'required', allowPlaintextLocal: true });
    const cases: [typeof reply, PaymentVerdict][] = [
      [{ status: 200, body: { account: ACCOUNT, status: 'verified', payment: 'paid' } }, 'paid'],
      [{ status: 200, body: { account: ACCOUNT, status: 'verified', payment: 'not_paid' } }, 'not_paid'],
      [{ status: 200, body: { account: ACCOUNT, status: 'verified', payment: 'unknown' } }, 'unknown'],
      [{ status: 200, body: { account: ACCOUNT, status: 'verified' } }, 'unknown'],
      [{ status: 200, body: { account: ACCOUNT, status: 'verified', payment: 'PAID' } }, 'unknown'],
      [{ status: 200, body: { account: accountOf(creation(9)), status: 'verified', payment: 'paid' } }, 'unknown'],
      [{ status: 404, body: { error: 'no_identity' } }, 'unknown'],
      [{ status: 502, body: { error: 'store_unavailable' } }, 'unknown'],
    ];
    for (const [r, want] of cases) {
      reply = r;
      expect(await c.payment!(ACCOUNT)).toBe(want);
    }
    const dead = createKycChecker({ url: 'http://127.0.0.1:1/membership/kyc-status', secret: SHARED_FIXTURE, tls: 'required', allowPlaintextLocal: true });
    expect(await dead.payment!(ACCOUNT)).toBe('unknown');
  });
});
