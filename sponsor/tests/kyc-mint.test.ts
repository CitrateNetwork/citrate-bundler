/**
 * Owner decision 2026-12-09: the sponsor refuses to sponsor a membership mint for a member whose
 * KYC is expired; identity unreachable or ambiguous refuses too. Only mint ops are affected.
 *
 * Red first. The identity side is a REAL local HTTP server speaking citrate-identity's
 * GET /membership/kyc-status contract; the checker under test is the real createKycChecker.
 */
import { chmodSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { encodeFunctionData, getAddress, toHex, type Address, type Hex } from 'viem';

import { encodeCreateAccount } from '../src/account-origin.js';
import { PQ_ACCOUNT_EXEC_ABI } from '../src/calldata-policy.js';
import { loadConfig } from '../src/config.js';
import { createKycChecker, hasMemberMint, loadKycSecret, type KycChecker } from '../src/kyc-check.js';
import { createLogger } from '../src/log.js';
import { createSponsor, SponsorError } from '../src/sponsor.js';
import { accountOf, baseEnv, CHAIN_ID, creation, ENTRY_POINT, FakeChain, MEMBER_SBT, MINT_SELECTOR, memRedis, rpcOp, testConfig, testKey } from './helpers.js';

const T0 = Date.UTC(2026, 11, 9, 8, 0, 0);
const CID = toHex(CHAIN_ID);
const SHARED_FIXTURE = 'sponsor-kyc-secret-0123456789abcdef';
const ROTATE: Hex = '0x7353a2b1';

// ── a local identity speaking GET /membership/kyc-status ────────────────────────────────
let identity: Server;
let identityUrl = '';
const answers = new Map<string, { status: number; body: unknown }>();
const seen: { auth?: string; account?: string; cosigners?: string; path?: string; keys?: string[] }[] = [];
const logLines: string[] = [];

function answer(account: Address, status: number, body: unknown): void {
  answers.set(account.toLowerCase(), { status, body });
}

beforeAll(async () => {
  identity = createServer((req: IncomingMessage, res) => {
    const u = new URL(req.url ?? '/', 'http://x');
    const account = u.searchParams.get('account') ?? '';
    seen.push({ auth: req.headers.authorization, account, cosigners: u.searchParams.get('cosigners') ?? '', path: u.pathname, keys: [...u.searchParams.keys()] });
    const a = answers.get(account.toLowerCase());
    res.writeHead(a?.status ?? 404, { 'content-type': 'application/json' });
    res.end(JSON.stringify(a?.body ?? { error: 'no_identity' }));
  });
  await new Promise<void>((r) => identity.listen(0, '127.0.0.1', () => r()));
  identityUrl = `http://127.0.0.1:${(identity.address() as AddressInfo).port}/membership/kyc-status`;
});
afterAll(() => identity.close());
beforeEach(() => {
  answers.clear();
  seen.length = 0;
  logLines.length = 0;
});

function checker(url = identityUrl): KycChecker {
  return createKycChecker({ url, secret: SHARED_FIXTURE, tls: 'required', allowPlaintextLocal: true });
}

function setup(kyc: KycChecker = checker()) {
  const key = testKey();
  const chain = new FakeChain(key);
  const sponsor = createSponsor({ config: testConfig(), key, chain, redis: memRedis(), log: createLogger((l) => logLines.push(l)), now: () => T0, kyc });
  return { chain, sponsor };
}

const mintCall = (to: Address): Hex =>
  encodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, functionName: 'execute', args: [MEMBER_SBT, 0n, `${MINT_SELECTOR}${to.slice(2).toLowerCase().padStart(64, '0')}`] });

/** A first-op deploy that mints in the same op (Core's first mint). */
function mintOp(n = 1): Record<string, unknown> {
  return rpcOp({ ...(n === 1 ? {} : { sender: accountOf(creation(n)), factoryData: encodeCreateAccount(creation(n)) }), callData: mintCall(accountOf(creation(n))), callGasLimit: '0x30d40' });
}

async function refusal(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof SponsorError) return e.reason;
    throw e;
  }
  return 'sponsored';
}

describe('membership mint sponsorship asks identity for the member\'s KYC', () => {
  it('sponsors a mint for a verified member, authenticating with the sponsor\'s own service secret', async () => {
    const { sponsor } = setup();
    const a = accountOf(creation());
    answer(a, 200, { account: a, status: 'verified', expiresAt: T0 + 86_400_000 });
    await sponsor.sign([mintOp(), ENTRY_POINT, CID, {}], '203.0.113.7');
    expect(seen).toHaveLength(1);
    expect(seen[0]!.auth).toBe(`Bearer ${SHARED_FIXTURE}`);
    expect(seen[0]!.path).toBe('/membership/kyc-status');
    expect(getAddress(seen[0]!.account!)).toBe(a);
    // REVIEWER-C3 on #25: only the account (proof of control lives in identity); no co-signer list
    expect(seen[0]!.keys).toEqual(['account']);
  });

  it('refuses the mint (stub and sign) when the member\'s KYC is expired', async () => {
    const { sponsor } = setup();
    const a = accountOf(creation());
    answer(a, 200, { account: a, status: 'kyc_expired' });
    expect(await refusal(sponsor.stub([mintOp(), ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('kyc_refused');
    expect(await refusal(sponsor.sign([mintOp(), ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('kyc_refused');
  });

  it('refuses on every other gate answer, no identity, or ambiguity', async () => {
    const { sponsor } = setup();
    const a = accountOf(creation());
    for (const s of ['kyc_not_verified', 'not_adult', 'no_person', 'person_revoked']) {
      answer(a, 200, { account: a, status: s });
      expect(await refusal(sponsor.sign([mintOp(), ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('kyc_refused');
    }
    answers.clear();
    expect(await refusal(sponsor.sign([mintOp(), ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('kyc_refused');
    answer(a, 409, { error: 'ambiguous_identity' });
    expect(await refusal(sponsor.sign([mintOp(), ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('kyc_refused');
  });

  it('fails closed: identity down, 5xx, malformed, an unknown status, or an answer for another account', async () => {
    const a = accountOf(creation());
    expect(await refusal(setup(checker('http://127.0.0.1:1/membership/kyc-status')).sponsor.sign([mintOp(), ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('kyc_refused');
    const { sponsor } = setup();
    for (const [status, body] of [
      [503, { error: 'membership_kyc_status_unconfigured' }],
      [200, 'not json object'],
      [200, { account: a, status: 'VERIFIED' }],
      [200, { account: accountOf(creation(2)), status: 'verified' }],
      [401, { error: 'unauthorized' }],
    ] as const) {
      answer(a, status, body);
      expect(await refusal(sponsor.sign([mintOp(), ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('kyc_refused');
    }
  });

  it('checks a mint inside executeBatch too', async () => {
    const { sponsor } = setup();
    const a = accountOf(creation());
    answer(a, 200, { account: a, status: 'kyc_expired' });
    const callData = encodeFunctionData({
      abi: PQ_ACCOUNT_EXEC_ABI,
      functionName: 'executeBatch',
      args: [[a, MEMBER_SBT], [0n, 0n], [ROTATE, `${MINT_SELECTOR}${a.slice(2).toLowerCase().padStart(64, '0')}`]],
    });
    expect(await refusal(sponsor.sign([rpcOp({ callData, callGasLimit: '0x30d40' }), ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('kyc_refused');
  });

  it('a verified member cannot carry a mint TO another account (the KYC check is about the sender)', async () => {
    const { sponsor } = setup();
    const a = accountOf(creation());
    answer(a, 200, { account: a, status: 'verified' });
    const other = accountOf(creation(7));
    const op = rpcOp({ callData: mintCall(other), callGasLimit: '0x30d40' });
    expect(await refusal(sponsor.sign([op, ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('mint_recipient_not_sender');
    const bare = encodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, functionName: 'execute', args: [MEMBER_SBT, 0n, MINT_SELECTOR] });
    expect(await refusal(sponsor.sign([rpcOp({ callData: bare, callGasLimit: '0x30d40' }), ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('mint_call_malformed');
    expect(seen).toHaveLength(0);
  });

  it('leaves non-mint ops alone: identity is not asked, even when it is down', async () => {
    const { sponsor } = setup(checker('http://127.0.0.1:1/membership/kyc-status'));
    const res = await sponsor.sign([rpcOp(), ENTRY_POINT, CID, {}], '203.0.113.7');
    expect(res.paymasterData.length).toBeGreaterThan(2);
    expect(seen).toHaveLength(0);
  });
});

describe('REVIEWER-C3 on #25: no KYC oracle, no KYC borrowing', () => {
  it('every KYC outcome reaches the client as one generic reason, on the stub too; the detail only in the log', async () => {
    const { sponsor } = setup();
    const a = accountOf(creation());
    const outcomes: string[] = [];
    for (const [status, body] of [
      [200, { account: a, status: 'not_adult' }],
      [200, { account: a, status: 'kyc_expired' }],
      [200, { account: a, status: 'person_revoked' }],
      [404, { error: 'no_identity' }],
      [409, { error: 'ambiguous_identity' }],
      [503, { error: 'x' }],
    ] as const) {
      answer(a, status, body);
      outcomes.push(await refusal(sponsor.stub([mintOp(), ENTRY_POINT, CID, {}], '203.0.113.7')));
    }
    expect(new Set(outcomes)).toEqual(new Set(['kyc_refused']));
    expect(logLines.join()).toMatch(/not_adult/);
    expect(logLines.join()).toMatch(/kyc_no_identity/);
  });

  it('no checker configured is the same generic reason', async () => {
    const key = testKey();
    const chain = new FakeChain(key);
    const sponsor = createSponsor({ config: testConfig(), key, chain, redis: memRedis(), log: createLogger(() => undefined), now: () => T0 });
    expect(await refusal(sponsor.stub([mintOp(), ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('kyc_refused');
  });

  it('a config naming a verified member\'s wallet as a co-signer borrows nothing: the sponsor never sends co-signers', async () => {
    const { sponsor } = setup();
    const a = accountOf(creation());
    // identity would answer "verified" only for a query that names the victim's wallet
    answer(a, 404, { error: 'no_identity' });
    expect(await refusal(sponsor.sign([mintOp(), ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('kyc_refused');
    expect(seen.every((q) => (q.keys ?? []).join() === 'account')).toBe(true);
  });
});

describe('config and custody of the identity service secret', () => {
  it('refuses to start when a rule allows member mints but the KYC check is not configured', () => {
    expect(() => loadConfig(baseEnv({ SPONSOR_KYC_STATUS_URL: undefined }))).toThrow(/SPONSOR_KYC_STATUS_URL/);
    expect(() => loadConfig(baseEnv({ SPONSOR_KYC_STATUS_SECRET_FILE: undefined }))).toThrow(/SPONSOR_KYC_STATUS_SECRET_FILE/);
  });

  it('needs no KYC config when no rule allows member mints', () => {
    const rules = JSON.stringify([{ name: 'account-setup', target: 'self', selectors: [ROTATE] }]);
    const c = loadConfig(baseEnv({ SPONSOR_ALLOW_RULES: rules, SPONSOR_KYC_STATUS_URL: undefined, SPONSOR_KYC_STATUS_SECRET_FILE: undefined }));
    expect(c.kycStatusUrl).toBeNull();
  });

  it('production needs https', () => {
    expect(() => loadConfig(baseEnv({ NODE_ENV: 'production', SPONSOR_KYC_STATUS_URL: 'http://10.0.0.5/membership/kyc-status' }))).toThrow(/SPONSOR_KYC_STATUS_URL/);
  });

  it('the secret file must be a regular, owner-only file with one secret', () => {
    const d = mkdtempSync(join(tmpdir(), 'kyc-secret-'));
    const good = join(d, 'good');
    writeFileSync(good, `${SHARED_FIXTURE}\n`, { mode: 0o600 });
    expect(loadKycSecret(good)).toBe(SHARED_FIXTURE);
    const loose = join(d, 'loose');
    writeFileSync(loose, SHARED_FIXTURE, { mode: 0o644 });
    chmodSync(loose, 0o644);
    expect(() => loadKycSecret(loose)).toThrow(/owner-only/);
    const link = join(d, 'link');
    symlinkSync(good, link);
    expect(() => loadKycSecret(link)).toThrow(/symlink/);
    const short = join(d, 'short');
    writeFileSync(short, 'abc', { mode: 0o600 });
    expect(() => loadKycSecret(short)).toThrow(/16\.\.512/);
  });
});

describe('hasMemberMint', () => {
  it('finds the member-mint selector in execute and executeBatch only', () => {
    expect(hasMemberMint(mintCall(accountOf(creation())))).toBe(true);
    expect(hasMemberMint('0x')).toBe(false);
    expect(hasMemberMint(encodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, functionName: 'execute', args: [MEMBER_SBT, 0n, ROTATE] }))).toBe(false);
    expect(hasMemberMint(MINT_SELECTOR)).toBe(false);
  });
});

describe('STARK-SOAK F4/F5: mint simulation before signing, per-op gas cap', () => {
  function verifiedSetup() {
    const s = setup();
    const a = accountOf(creation());
    answer(a, 200, { account: a, status: 'verified' });
    return s;
  }

  it('simulates a first-op mint from the sender with 63/64 of the op callGasLimit (what the account can forward), then signs', async () => {
    const { sponsor, chain } = verifiedSetup();
    await sponsor.sign([mintOp(), ENTRY_POINT, CID, {}], '203.0.113.7');
    expect(chain.simulated).toHaveLength(1);
    expect(chain.simulated[0]!.from).toBe(accountOf(creation()));
    expect(chain.simulated[0]!.to).toBe(getAddress(MEMBER_SBT));
    expect(chain.simulated[0]!.gas).toBe(196_875n); // 200,000 * 63 / 64
  });

  it('never signs a mint whose execution would revert (the paymaster would pay for it)', async () => {
    const { sponsor, chain } = verifiedSetup();
    chain.sim = 'revert';
    expect(await refusal(sponsor.sign([mintOp(), ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('mint_would_revert');
  });

  it('refuses when the node cannot simulate (fail closed until chain#646 for deployed senders)', async () => {
    const { sponsor, chain } = verifiedSetup();
    chain.sim = 'down';
    expect(await refusal(sponsor.sign([mintOp(), ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('mint_simulation_unavailable');
  });

  it('a deployed member account is simulated as the EntryPoint calling it', async () => {
    const { sponsor, chain } = setup();
    const a = chain.deploy(creation());
    answer(a, 200, { account: a, status: 'verified' });
    const op = rpcOp({ factory: undefined, factoryData: undefined, nonce: '0x1', callData: mintCall(a), callGasLimit: '0x30d40' });
    await sponsor.sign([op, ENTRY_POINT, CID, { pqAccount: { factoryData: encodeCreateAccount(creation()) } }], '203.0.113.7');
    expect(chain.simulated.at(-1)).toMatchObject({ from: ENTRY_POINT, to: a, gas: 0x30d40n });
  });

  it('the stub is never simulated (its gas is not final)', async () => {
    const { sponsor, chain } = verifiedSetup();
    await sponsor.stub([mintOp(), ENTRY_POINT, CID, {}], '203.0.113.7');
    expect(chain.simulated).toHaveLength(0);
  });

  it('non-mint ops are not simulated', async () => {
    const { sponsor, chain } = setup();
    await sponsor.sign([rpcOp(), ENTRY_POINT, CID, {}], '203.0.113.7');
    expect(chain.simulated).toHaveLength(0);
  });

  it('caps every sponsored op at SPONSOR_MAX_OP_GAS, default 28M: a real STARK mint as Core declares it fits (lead 2026-12-14)', async () => {
    const { sponsor } = setup();
    const fee = { maxFeePerGas: '0x1', maxPriorityFeePerGas: '0x1' };
    // ~19.97M actual (rehearsal), ~22M declared: verification 1M + call 9.5M + preVerification 11M
    // + paymaster 150k = 21.65M -> signed.
    const mint = { verificationGasLimit: toHex(1_000_000), callGasLimit: toHex(9_500_000), preVerificationGas: toHex(11_000_000), ...fee };
    expect((await sponsor.sign([rpcOp(mint), ENTRY_POINT, CID, {}], '203.0.113.7')).paymasterData).toMatch(/^0x/);
    // 1M + 11.9M + 11M + 150k = 24.05M: over the old 24M cap, under the 28M one -> signed
    expect((await sponsor.sign([rpcOp({ ...mint, callGasLimit: toHex(11_900_000) }), ENTRY_POINT, CID, {}], '203.0.113.8')).paymasterData).toMatch(/^0x/);
    // 1M + 15.9M + 11M + 150k = 28.05M -> refused (fee 1 wei/gas, so the wei cost cap is not what refuses it)
    expect(await refusal(sponsor.sign([rpcOp({ ...mint, callGasLimit: toHex(15_900_000) }), ENTRY_POINT, CID, {}], '203.0.113.9'))).toBe('op_gas_above_cap');
    expect(testConfig().maxOpGas).toBe(28_000_000n);
    expect(() => testConfig({ SPONSOR_MAX_OP_GAS: '30000000' })).toThrow(/SPONSOR_MAX_OP_GAS/);
    // a cap whose own one-op bundle cannot fit a block is refused at start (was accepted up to 29,999,999)
    expect(() => testConfig({ SPONSOR_MAX_OP_GAS: '29999999' })).toThrow(/SPONSOR_MAX_OP_GAS/);
    expect(testConfig({ SPONSOR_MAX_OP_GAS: '28900000' }).maxOpGas).toBe(28_900_000n);
  });
});
