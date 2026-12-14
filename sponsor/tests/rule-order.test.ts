/**
 * Allow rules decide by what they say, not by where they stand (2026-12-14 devnet run: a
 * sender-scoped transfer rule listed after the members transfer rule was never reached).
 *
 * - A rule scoped to named `senders` is used before a `members` or unscoped rule that matches
 *   the same call, in any order.
 * - Two rules that would decide the same call for the same sender are refused at load, with a
 *   message naming both.
 * - A `senders` native-transfer rule must carry `maxValueWei` (the most value its calls move per
 *   op); a `members` one may.
 * - `limitPerHour` on a `senders` rule gives those senders their own hourly limit, counted per
 *   sender and source address.
 * Test keys and addresses only.
 */
import { describe, expect, it } from 'vitest';
import { encodeFunctionData, getAddress, toHex, type Address, type Hex } from 'viem';

import { encodeCreateAccount } from '../src/account-origin.js';
import { checkCalls, parseAllowRules, PQ_ACCOUNT_EXEC_ABI, senderLimitPerHour, usesMemberRule } from '../src/calldata-policy.js';
import { type KycChecker } from '../src/kyc-check.js';
import { createLogger } from '../src/log.js';
import { createSponsor, SponsorError } from '../src/sponsor.js';
import { accountOf, CHAIN_ID, creation, ENTRY_POINT, FakeChain, memRedis, rpcOp, testConfig, testKey } from './helpers.js';

const CID = toHex(CHAIN_ID);
const T0 = Date.UTC(2026, 11, 14, 18, 0, 0);
const CLAIM = 25n * 10n ** 18n;
const faucet = accountOf(creation(41));
const member = accountOf(creation(42));
const stranger = accountOf(creation(43));
const friend = accountOf(creation(44));
const TARGET = getAddress('0x3e5c63644e683549055b9be8653de26e0b4cd36e');
const SEL_A: Hex = '0x11111111';
const SEL_B: Hex = '0x22222222';
const isPq = async () => true;
const isMember = async (a: Address) => a === member;

const exec = (dest: Address, value: bigint, data: Hex) =>
  encodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, functionName: 'execute', args: [dest, value, data] });
const batch = (calls: [Address, bigint, Hex][]) =>
  encodeFunctionData({
    abi: PQ_ACCOUNT_EXEC_ABI,
    functionName: 'executeBatch',
    args: [calls.map((c) => c[0]), calls.map((c) => c[1]), calls.map((c) => c[2])],
  });

const TRANSFER = { name: 'transfer', nativeTransfer: true, members: true };
const FAUCET = { name: 'starter-faucet', nativeTransfer: true, senders: [faucet], maxValueWei: CLAIM.toString() };
const parse = (rules: object[]) => parseAllowRules(JSON.stringify(rules));

describe('a sender-scoped rule is reached wherever it stands', () => {
  for (const [label, list] of [
    ['listed after the members rule (the order that failed on the devnet)', [TRANSFER, FAUCET]],
    ['listed before the members rule', [FAUCET, TRANSFER]],
  ] as const) {
    it(`starter-faucet ${label}`, async () => {
      const rules = parse([...list]);
      // the faucet account is no member: its own rule decides
      expect(await checkCalls(rules, faucet, exec(friend, CLAIM, '0x'), false, isPq, isMember)).toBeNull();
      // a member still sends under the members rule, anyone else is refused
      expect(await checkCalls(rules, member, exec(friend, 5n, '0x'), false, isPq, isMember)).toBeNull();
      expect(await checkCalls(rules, stranger, exec(friend, 5n, '0x'), false, isPq, isMember)).toBe('kyc_refused');
      // the faucet's send is not a members-rule call (no KYC ask, no member simulation)
      expect(usesMemberRule(rules, faucet, exec(friend, CLAIM, '0x'), false)).toBe(false);
      expect(usesMemberRule(rules, member, exec(friend, 5n, '0x'), false)).toBe(true);
    });
  }

  it('the same holds for contract calls: senders first, then members', async () => {
    const scoped = { name: 'coordinator-withdraw', target: TARGET, selectors: [SEL_A], senders: [faucet] };
    const members = { name: 'member-withdraw', target: TARGET, selectors: [SEL_A], members: true };
    for (const list of [[members, scoped], [scoped, members]]) {
      const rules = parse(list);
      expect(await checkCalls(rules, faucet, exec(TARGET, 0n, SEL_A), false, isPq, isMember)).toBeNull();
      expect(await checkCalls(rules, member, exec(TARGET, 0n, SEL_A), false, isPq, isMember)).toBeNull();
      expect(await checkCalls(rules, stranger, exec(TARGET, 0n, SEL_A), false, isPq, isMember)).toBe('kyc_refused');
    }
  });
});

describe('the value cap of a transfer rule', () => {
  const rules = parse([TRANSFER, FAUCET]);

  it('a senders transfer moves at most maxValueWei per op', async () => {
    expect(await checkCalls(rules, faucet, exec(friend, CLAIM, '0x'), false, isPq, isMember)).toBeNull();
    expect(await checkCalls(rules, faucet, exec(friend, CLAIM + 1n, '0x'), false, isPq, isMember)).toBe('transfer_value_above_cap');
    // a batch cannot multiply the cap
    expect(await checkCalls(rules, faucet, batch([[friend, CLAIM, '0x'], [member, 1n, '0x']]), false, isPq, isMember)).toBe('transfer_value_above_cap');
    expect(await checkCalls(rules, faucet, batch([[friend, CLAIM - 1n, '0x'], [member, 1n, '0x']]), false, isPq, isMember)).toBeNull();
  });

  it('a senders transfer rule without maxValueWei is refused at load', () => {
    expect(() => parse([{ name: 'starter-faucet', nativeTransfer: true, senders: [faucet] }])).toThrow(
      /rule 0 \(starter-faucet\): a nativeTransfer rule with senders needs maxValueWei/,
    );
  });

  it('a members transfer rule may carry one; without it members are not capped here', async () => {
    const capped = parse([{ ...TRANSFER, maxValueWei: '100' }]);
    expect(await checkCalls(capped, member, exec(friend, 100n, '0x'), false, isPq, isMember)).toBeNull();
    expect(await checkCalls(capped, member, exec(friend, 101n, '0x'), false, isPq, isMember)).toBe('transfer_value_above_cap');
    expect(await checkCalls(parse([TRANSFER]), member, exec(friend, 10n ** 24n, '0x'), false, isPq, isMember)).toBeNull();
  });

  it('the recipient rule still applies under the cap', async () => {
    expect(await checkCalls(rules, faucet, exec(friend, 1n, '0x'), false, async () => false, isMember)).toBe('transfer_recipient_not_pq_account');
    expect(await checkCalls(rules, faucet, exec(faucet, 1n, '0x'), false, isPq, isMember)).toBe('transfer_recipient_not_pq_account');
  });
});

describe('rules that would decide the same call are refused at load', () => {
  const overlap = /both match/;

  it('two unscoped rules on the same target and selector', () => {
    expect(() =>
      parse([
        { name: 'one', target: TARGET, selectors: [SEL_A, SEL_B] },
        { name: 'two', target: TARGET, selectors: [SEL_B] },
      ]),
    ).toThrow(new RegExp(`rules "one" and "two" both match 0x22222222 on ${TARGET} for every sender`));
  });

  it('a members rule and an unscoped rule, or two members rules', () => {
    expect(() =>
      parse([
        { name: 'open', target: TARGET, selectors: [SEL_A] },
        { name: 'gated', target: TARGET, selectors: [SEL_A], members: true },
      ]),
    ).toThrow(/rules "open" and "gated" both match/);
    expect(() => parse([TRANSFER, { name: 'transfer-2', nativeTransfer: true, members: true }])).toThrow(
      /rules "transfer" and "transfer-2" both match a native transfer for every sender/,
    );
    expect(() =>
      parse([
        { name: 'setup', target: 'self', selectors: [SEL_A] },
        { name: 'setup-again', target: 'self', selectors: [SEL_A] },
      ]),
    ).toThrow(/both match 0x11111111 on self/);
  });

  it('two senders rules that share a sender', () => {
    expect(() =>
      parse([FAUCET, { name: 'reserve', nativeTransfer: true, senders: [stranger, faucet], maxValueWei: '5' }]),
    ).toThrow(new RegExp(`rules "starter-faucet" and "reserve" both match a native transfer for sender ${faucet}`));
  });

  it('disjoint rules load: other selectors, other targets, other senders, senders beside members', () => {
    expect(
      parse([
        { name: 'a', target: TARGET, selectors: [SEL_A] },
        { name: 'b', target: TARGET, selectors: [SEL_B] },
        { name: 'c', target: friend, selectors: [SEL_A] },
        { name: 'd', target: 'self', selectors: [SEL_A] },
        TRANSFER,
        FAUCET,
        { name: 'reserve', nativeTransfer: true, senders: [stranger], maxValueWei: '5' },
        { name: 'e', target: TARGET, selectors: [SEL_A], senders: [faucet] },
        { name: 'f', target: TARGET, selectors: [SEL_A], senders: [stranger] },
      ]).map((r) => r.name),
    ).toEqual(['a', 'b', 'c', 'd', 'transfer', 'starter-faucet', 'reserve', 'e', 'f']);
    expect(overlap.test('rules "x" and "y" both match')).toBe(true);
  });
});

describe('limitPerHour on a senders rule', () => {
  it('parses with senders only, as an integer from 1 to 10000', () => {
    const r = parse([{ ...FAUCET, limitPerHour: 120 }]);
    expect(r[0]).toMatchObject({ name: 'starter-faucet', limitPerHour: 120, maxValueWei: CLAIM });
    expect(() => parse([{ ...TRANSFER, limitPerHour: 5 }])).toThrow(/limitPerHour requires senders/);
    expect(() => parse([{ name: 'x', target: TARGET, selectors: [SEL_A], limitPerHour: 5 }])).toThrow(/limitPerHour requires senders/);
    for (const bad of [0, -1, 1.5, '120', 10_001, null]) {
      expect(() => parse([{ ...FAUCET, limitPerHour: bad }])).toThrow(/limitPerHour must be an integer from 1 to 10000/);
    }
  });

  it('senderLimitPerHour: the largest limit of the rules naming the sender, else none', () => {
    const rules = parse([
      TRANSFER,
      { ...FAUCET, limitPerHour: 120 },
      { name: 'e', target: TARGET, selectors: [SEL_A], senders: [faucet, stranger], limitPerHour: 40 },
      { name: 'f', target: TARGET, selectors: [SEL_B], senders: [friend] },
    ]);
    expect(senderLimitPerHour(rules, faucet)).toEqual({ named: true, limitPerHour: 120 });
    expect(senderLimitPerHour(rules, stranger)).toEqual({ named: true, limitPerHour: 40 });
    expect(senderLimitPerHour(rules, friend)).toEqual({ named: true });
    expect(senderLimitPerHour(rules, member)).toEqual({ named: false });
  });
});

describe('the sponsor applies them', () => {
  function setup(rules: object[], env: Record<string, string> = {}) {
    const key = testKey();
    const chain = new FakeChain(key);
    const kyc: KycChecker = { check: async (a) => (a === member ? 'verified' : 'kyc_not_verified') };
    const lines: string[] = [];
    const sponsor = createSponsor({
      config: testConfig({ SPONSOR_ALLOW_RULES: JSON.stringify(rules), SPONSOR_IP_LIMIT_PER_MINUTE: '1000', ...env }),
      key,
      chain,
      redis: memRedis(),
      log: createLogger((l) => lines.push(l)),
      now: () => T0,
      kyc,
    });
    for (const n of [41, 42, 43, 44]) chain.deploy(creation(n));
    const send = (n: number, callData: Hex, ip: string) =>
      sponsor.sign(
        [
          rpcOp({ sender: accountOf(creation(n)), factory: undefined, factoryData: undefined, nonce: '0x1', callData, callGasLimit: '0x30d40' }),
          ENTRY_POINT,
          CID,
          { pqAccount: { factoryData: encodeCreateAccount(creation(n)) } },
        ],
        ip,
      );
    return { sponsor, chain, lines, send };
  }
  async function outcome(p: Promise<unknown>): Promise<string> {
    try {
      await p;
    } catch (e) {
      if (e instanceof SponsorError) return e.reason;
      throw e;
    }
    return 'sponsored';
  }

  it('signs the faucet send with the rule after the members rule, and refuses one over the cap', async () => {
    const s = setup([TRANSFER, FAUCET]);
    expect(await outcome(s.send(41, exec(friend, CLAIM, '0x'), '198.51.100.1'))).toBe('sponsored');
    expect(await outcome(s.send(41, exec(friend, CLAIM + 1n, '0x'), '198.51.100.1'))).toBe('transfer_value_above_cap');
    // no member simulation was asked for the faucet's own rule
    expect(s.chain.simulated).toHaveLength(0);
    expect(await outcome(s.send(43, exec(friend, 5n, '0x'), '198.51.100.2'))).toBe('kyc_refused');
  });

  it('a sender named in a rule has its own hourly limit, counted per source address', async () => {
    const s = setup([TRANSFER, { ...FAUCET, limitPerHour: 12 }]);
    const call = exec(friend, CLAIM, '0x');
    // one source address spends its own allowance for this sender
    const other: string[] = [];
    for (let i = 0; i < 14; i++) other.push(await outcome(s.send(41, call, '203.0.113.50')));
    expect(other.slice(0, 12).every((o) => o === 'sponsored')).toBe(true);
    expect(other.slice(12).every((o) => o === 'locked_out' || o === 'rate_limited')).toBe(true);
    // the allowance of another source address for the same sender is untouched
    const own: string[] = [];
    for (let i = 0; i < 12; i++) own.push(await outcome(s.send(41, call, '198.51.100.1')));
    expect(own.every((o) => o === 'sponsored')).toBe(true);
    expect(await outcome(s.send(41, call, '198.51.100.1'))).not.toBe('sponsored');
  });

  it('a named sender without limitPerHour keeps the global figure, still per source address', async () => {
    const s = setup([TRANSFER, FAUCET], { SPONSOR_ACCOUNT_LIMIT_PER_HOUR: '3' });
    const call = exec(friend, CLAIM, '0x');
    for (let i = 0; i < 3; i++) expect(await outcome(s.send(41, call, '203.0.113.50'))).toBe('sponsored');
    expect(await outcome(s.send(41, call, '203.0.113.50'))).not.toBe('sponsored');
    expect(await outcome(s.send(41, call, '198.51.100.1'))).toBe('sponsored');
  });

  it('every other account is counted per account, whatever the source address', async () => {
    const s = setup([TRANSFER, { ...FAUCET, limitPerHour: 12 }], { SPONSOR_ACCOUNT_LIMIT_PER_HOUR: '3' });
    const call = exec(friend, 5n, '0x');
    const out: string[] = [];
    for (let i = 0; i < 5; i++) out.push(await outcome(s.send(42, call, `198.51.100.${10 + i}`)));
    expect(out.slice(0, 3).every((o) => o === 'sponsored')).toBe(true);
    expect(out.slice(3).every((o) => o !== 'sponsored')).toBe(true);
  });
});
