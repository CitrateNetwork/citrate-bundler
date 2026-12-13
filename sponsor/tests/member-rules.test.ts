/**
 * PQ-SEND (Citrate Core 0.6.1): a member's own WorkMarket join (carrying the offer's join bond)
 * and withdraw, and native transfers between member accounts, are sponsored UserOps from the
 * member's PQAccount. Members are not a fixed list, so a `members` rule is decided by identity's
 * KYC verdict for the sender (the same check as the member mint), and only such a rule (or a
 * sender-scoped one) may carry value, capped per op by `maxValueWei`.
 */
import { describe, expect, it } from 'vitest';
import { encodeFunctionData, getAddress, toFunctionSelector, toHex, type Address, type Hex } from 'viem';

import { encodeCreateAccount } from '../src/account-origin.js';
import { checkCalls, parseAllowRules, PQ_ACCOUNT_EXEC_ABI, usesMemberRule } from '../src/calldata-policy.js';
import { type KycChecker, type KycVerdict } from '../src/kyc-check.js';
import { createLogger } from '../src/log.js';
import { createSponsor, SponsorError } from '../src/sponsor.js';
import { accountOf, CHAIN_ID, creation, ENTRY_POINT, FakeChain, memRedis, rpcOp, testConfig, testKey } from './helpers.js';

const MARKET = getAddress('0x3e5c63644e683549055b9be8653de26e0b4cd36e');
const JOIN = toFunctionSelector('join(uint256,uint128,bytes32[])');
const WITHDRAW = toFunctionSelector('withdraw()');
const POST_PAYOUT = toFunctionSelector('postPayout(uint256,bytes32,uint64,uint8)');
const BOND = 10n ** 15n;
const T0 = Date.UTC(2026, 11, 11, 21, 0, 0);
const CID = toHex(CHAIN_ID);
const member = accountOf(creation(31));
const isPq = async () => true;

const exec = (dest: Address, value: bigint, data: Hex) =>
  encodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, functionName: 'execute', args: [dest, value, data] });
const batch = (calls: [Address, bigint, Hex][]) =>
  encodeFunctionData({
    abi: PQ_ACCOUNT_EXEC_ABI,
    functionName: 'executeBatch',
    args: [calls.map((c) => c[0]), calls.map((c) => c[1]), calls.map((c) => c[2])],
  });
const joinData = (id = 7n): Hex => `${JOIN}${id.toString(16).padStart(64, '0')}${'0'.repeat(64)}${'60'.padStart(64, '0')}${'0'.repeat(64)}` as Hex;

const MEMBER_RULES = [
  { name: 'member-fl-join', target: MARKET, selectors: [JOIN], members: true, maxValueWei: BOND.toString() },
  { name: 'member-fl-withdraw', target: MARKET, selectors: [WITHDRAW], members: true },
  // Lead decision 2026-12-12: the sponsor pays the gas, so a sponsored transfer is for members too.
  { name: 'transfer', nativeTransfer: true, members: true },
];
const rules = parseAllowRules(JSON.stringify(MEMBER_RULES));

function asked(verdict: boolean) {
  const seen: Address[] = [];
  return { seen, fn: async (a: Address) => (seen.push(a), verdict) };
}

describe('members rules (calldata policy)', () => {
  it('a verified member may join carrying the bond, and withdraw', async () => {
    const yes = asked(true);
    expect(await checkCalls(rules, member, exec(MARKET, BOND, joinData()), false, isPq, yes.fn)).toBeNull();
    expect(await checkCalls(rules, member, exec(MARKET, 0n, WITHDRAW), false, isPq, yes.fn)).toBeNull();
    expect(yes.seen).toEqual([member, member]);
  });

  it('anyone whose KYC is not verified is refused with one generic reason', async () => {
    const no = asked(false);
    expect(await checkCalls(rules, member, exec(MARKET, BOND, joinData()), false, isPq, no.fn)).toBe('kyc_refused');
    expect(await checkCalls(rules, member, exec(MARKET, 0n, WITHDRAW), false, isPq, no.fn)).toBe('kyc_refused');
  });

  it('fails closed when no member check is wired', async () => {
    expect(await checkCalls(rules, member, exec(MARKET, 0n, WITHDRAW), false, isPq)).toBe('kyc_refused');
  });

  it('the bond is capped per op, and withdraw carries no value', async () => {
    const yes = asked(true);
    expect(await checkCalls(rules, member, exec(MARKET, BOND + 1n, joinData()), false, isPq, yes.fn)).toBe('value_on_contract_call');
    expect(await checkCalls(rules, member, batch([[MARKET, BOND, joinData(1n)], [MARKET, BOND, joinData(2n)]]), false, isPq, yes.fn)).toBe(
      'value_on_contract_call',
    );
    expect(await checkCalls(rules, member, exec(MARKET, 1n, WITHDRAW), false, isPq, yes.fn)).toBe('value_on_contract_call');
  });

  it('asks identity at most once per op, and never for calls outside a members rule', async () => {
    const yes = asked(true);
    expect(await checkCalls(rules, member, batch([[MARKET, 0n, WITHDRAW], [MARKET, BOND, joinData()], [accountOf(creation(32)), 5n, '0x']]), false, isPq, yes.fn)).toBeNull();
    expect(yes.seen).toHaveLength(1);
    const setupOnly = parseAllowRules(JSON.stringify([{ name: 'account-setup', target: 'self', selectors: ['0x7353a2b1'] }]));
    const other = asked(true);
    expect(await checkCalls(setupOnly, member, exec(member, 0n, '0x7353a2b1'), false, isPq, other.fn)).toBeNull();
    expect(other.seen).toHaveLength(0);
  });

  it('a sponsored native transfer needs a verified member, failing closed (lead 2026-12-12)', async () => {
    const friend = accountOf(creation(32));
    expect(await checkCalls(rules, member, exec(friend, 5n, '0x'), false, isPq, asked(true).fn)).toBeNull();
    expect(await checkCalls(rules, member, exec(friend, 5n, '0x'), false, isPq, asked(false).fn)).toBe('kyc_refused');
    expect(await checkCalls(rules, member, exec(friend, 5n, '0x'), false, isPq)).toBe('kyc_refused');
  });

  it('other WorkMarket calls stay refused for members', async () => {
    const yes = asked(true);
    expect(await checkCalls(rules, member, exec(MARKET, 0n, POST_PAYOUT), false, isPq, yes.fn)).toBe('call_not_allowed');
  });

  it('usesMemberRule finds a members-rule call in execute and executeBatch', () => {
    expect(usesMemberRule(rules, member, exec(MARKET, BOND, joinData()), false)).toBe(true);
    expect(usesMemberRule(rules, member, batch([[accountOf(creation(32)), 1n, '0x'], [MARKET, 0n, WITHDRAW]]), false)).toBe(true);
    // A transfer is under a members rule too now (lead 2026-12-12), so it is simulated.
    expect(usesMemberRule(rules, member, exec(accountOf(creation(32)), 1n, '0x'), false)).toBe(true);
    const setupOnly = parseAllowRules(JSON.stringify([{ name: 'account-setup', target: 'self', selectors: ['0x7353a2b1'] }]));
    expect(usesMemberRule(setupOnly, member, exec(member, 0n, '0x7353a2b1'), false)).toBe(false);
    expect(usesMemberRule(rules, member, '0xdeadbeef', false)).toBe(false);
  });

  it('parses members only as true, never together with senders; maxValueWei needs senders or members', () => {
    expect(() => parseAllowRules(JSON.stringify([{ name: 'x', target: MARKET, selectors: [JOIN], members: 'yes' }]))).toThrow(/members/);
    expect(() =>
      parseAllowRules(JSON.stringify([{ name: 'x', target: MARKET, selectors: [JOIN], members: true, senders: [member] }])),
    ).toThrow(/senders or members/);
    expect(() => parseAllowRules(JSON.stringify([{ name: 'x', target: MARKET, selectors: [JOIN], maxValueWei: '1' }]))).toThrow(/senders/);
    expect(rules[0]).toMatchObject({ members: true, maxValueWei: BOND });
    expect(rules[1]!.maxValueWei).toBeUndefined();
  });
});

// ── the sponsor end to end (in-memory chain, identity as a KycChecker) ──────────────────────

const RULES_ENV = JSON.stringify([
  { name: 'account-setup', target: 'self', selectors: ['0x7353a2b1'] },
  ...MEMBER_RULES,
]);

function setup(verdict: KycVerdict) {
  const key = testKey();
  const chain = new FakeChain(key);
  const asks: Address[] = [];
  const kyc: KycChecker = {
    check: async (a) => {
      asks.push(a);
      return verdict;
    },
  };
  const lines: string[] = [];
  const sponsor = createSponsor({
    config: testConfig({ SPONSOR_ALLOW_RULES: RULES_ENV }),
    key,
    chain,
    redis: memRedis(),
    log: createLogger((l) => lines.push(l)),
    now: () => T0,
    kyc,
  });
  return { chain, sponsor, asks, lines };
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

function deployedOp(callData: Hex): { op: Record<string, unknown>; ctx: Record<string, unknown> } {
  return {
    op: rpcOp({ factory: undefined, factoryData: undefined, nonce: '0x1', callData, callGasLimit: '0x30d40' }),
    ctx: { pqAccount: { factoryData: encodeCreateAccount(creation()) } },
  };
}

describe('the sponsor pays for a member join and withdraw', () => {
  it('sponsors a verified member join with the bond after simulating it', async () => {
    const s = setup('verified');
    const a = s.chain.deploy(creation());
    const { op, ctx } = deployedOp(exec(MARKET, BOND, joinData()));
    expect(await refusal(s.sponsor.sign([op, ENTRY_POINT, CID, ctx], '203.0.113.9'))).toBe('sponsored');
    expect(s.asks).toEqual([a]);
    expect(s.chain.simulated.at(-1)).toMatchObject({ from: ENTRY_POINT, to: a });
  });

  it('never signs a join whose execution would revert (offer full, past deadline, wrong bond)', async () => {
    const s = setup('verified');
    s.chain.deploy(creation());
    s.chain.sim = 'revert';
    const { op, ctx } = deployedOp(exec(MARKET, BOND, joinData()));
    expect(await refusal(s.sponsor.sign([op, ENTRY_POINT, CID, ctx], '203.0.113.9'))).toBe('mint_would_revert');
  });

  it('refuses a member whose KYC lapsed on the stub and the sign, detail only in the log', async () => {
    const s = setup('kyc_expired');
    s.chain.deploy(creation());
    const { op, ctx } = deployedOp(exec(MARKET, 0n, WITHDRAW));
    expect(await refusal(s.sponsor.stub([op, ENTRY_POINT, CID, ctx], '203.0.113.9'))).toBe('kyc_refused');
    expect(await refusal(s.sponsor.sign([op, ENTRY_POINT, CID, ctx], '203.0.113.9'))).toBe('kyc_refused');
    expect(s.lines.some((l) => l.includes('sponsor.member_kyc_refused') && l.includes('kyc_expired'))).toBe(true);
  });

  it('a native transfer is refused (stub and sign) unless the sender is a verified member', async () => {
    for (const verdict of ['kyc_unavailable', 'kyc_expired', 'kyc_not_verified'] as const) {
      const s = setup(verdict);
      s.chain.deploy(creation());
      const friend = s.chain.deploy(creation(33));
      const { op, ctx } = deployedOp(exec(friend, 5n, '0x'));
      expect(await refusal(s.sponsor.stub([op, ENTRY_POINT, CID, ctx], '203.0.113.9'))).toBe('kyc_refused');
      expect(await refusal(s.sponsor.sign([op, ENTRY_POINT, CID, ctx], '203.0.113.9'))).toBe('kyc_refused');
    }
  });

  it('a verified member transfer to another member account is sponsored after simulating it', async () => {
    const s = setup('verified');
    const a = s.chain.deploy(creation());
    const friend = s.chain.deploy(creation(33));
    const { op, ctx } = deployedOp(exec(friend, 5n, '0x'));
    expect(await refusal(s.sponsor.sign([op, ENTRY_POINT, CID, ctx], '203.0.113.9'))).toBe('sponsored');
    expect(s.asks).toEqual([a]);
    expect(s.chain.simulated.at(-1)).toMatchObject({ from: ENTRY_POINT, to: a });
  });

  it('the per-account rate limit still applies to member transfers', async () => {
    const s = setup('verified');
    s.chain.deploy(creation());
    const friend = s.chain.deploy(creation(33));
    const { op, ctx } = deployedOp(exec(friend, 5n, '0x'));
    const outcomes: string[] = [];
    for (let i = 0; i < 12; i++) outcomes.push(await refusal(s.sponsor.sign([op, ENTRY_POINT, CID, ctx], `203.0.113.${20 + i}`)));
    expect(outcomes.slice(0, 10).every((o) => o === 'sponsored')).toBe(true);
    expect(outcomes.slice(10).every((o) => o !== 'sponsored')).toBe(true);
  });

  it('a transfer to an address that is not a member account is refused', async () => {
    const s = setup('verified');
    s.chain.deploy(creation());
    const { op, ctx } = deployedOp(exec(getAddress('0x00000000000000000000000000000000000000f1'), 5n, '0x'));
    expect(await refusal(s.sponsor.sign([op, ENTRY_POINT, CID, ctx], '203.0.113.9'))).toBe('transfer_recipient_not_pq_account');
  });
});

describe('config', () => {
  it('a members rule needs the KYC check configured', () => {
    expect(() =>
      testConfig({ SPONSOR_ALLOW_RULES: RULES_ENV, SPONSOR_KYC_STATUS_URL: undefined, SPONSOR_KYC_STATUS_SECRET_FILE: undefined }),
    ).toThrow(/for members/);
  });
});
