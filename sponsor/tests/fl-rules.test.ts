/**
 * Owner round 8 item 4 (CUTOVER G-16): the FL coordinator's chain writes are PQAccount UserOps.
 * Sponsorship rules for them are sender-scoped (only role:FLCommitter may have FederatedRoundLedger
 * calls sponsored, only role:FLCoordinator WorkMarket calls), and WorkMarket.postPayout carries the
 * offer's coordinator bond as value. `maxValueWei` lets exactly such a sender-scoped rule admit value
 * up to a cap; every other contract call still carries 0.
 */
import { describe, expect, it } from 'vitest';
import { encodeFunctionData, getAddress, type Address, type Hex } from 'viem';

import { checkCalls, parseAllowRules, PQ_ACCOUNT_EXEC_ABI } from '../src/calldata-policy.js';
import { accountOf, creation } from './helpers.js';

const committer = accountOf(creation(21));
const coordinator = accountOf(creation(22));
const someone = accountOf(creation(23));
const LEDGER = getAddress('0x25fc02fbfad9589d0dde84f858d0962bfa0253c5');
const MARKET = getAddress('0x3e5c63644e683549055b9be8653de26e0b4cd36e');
const REGISTER: Hex = '0x4ca8d3a6';
const POST_PAYOUT: Hex = '0x63a6e4a3';
const CLAIM_BOND: Hex = '0xd7e65e17';
const BOND = 10n ** 18n;
const isPq = async () => true;

const exec = (dest: Address, value: bigint, data: Hex) =>
  encodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, functionName: 'execute', args: [dest, value, data] });

const rules = parseAllowRules(
  JSON.stringify([
    { name: 'fl-commit', target: LEDGER, selectors: [REGISTER], senders: [committer] },
    { name: 'fl-payout', target: MARKET, selectors: [POST_PAYOUT, CLAIM_BOND], senders: [coordinator], maxValueWei: BOND.toString() },
  ]),
);

describe('sender-scoped FL rules', () => {
  it('sponsor the ledger call only from the committer', async () => {
    expect(await checkCalls(rules, committer, exec(LEDGER, 0n, REGISTER), false, isPq)).toBeNull();
    expect(await checkCalls(rules, someone, exec(LEDGER, 0n, REGISTER), false, isPq)).toBe('call_not_allowed');
    expect(await checkCalls(rules, coordinator, exec(LEDGER, 0n, REGISTER), false, isPq)).toBe('call_not_allowed');
  });

  it('admit the coordinator bond as value up to maxValueWei, and only for the coordinator', async () => {
    expect(await checkCalls(rules, coordinator, exec(MARKET, BOND, POST_PAYOUT), false, isPq)).toBeNull();
    expect(await checkCalls(rules, coordinator, exec(MARKET, BOND + 1n, POST_PAYOUT), false, isPq)).toBe('value_on_contract_call');
    expect(await checkCalls(rules, someone, exec(MARKET, BOND, POST_PAYOUT), false, isPq)).toBe('value_on_contract_call');
    expect(await checkCalls(rules, coordinator, exec(MARKET, 0n, CLAIM_BOND), false, isPq)).toBeNull();
  });

  it('a value-capped rule never covers the committer ledger rule or other targets', async () => {
    expect(await checkCalls(rules, committer, exec(LEDGER, 1n, REGISTER), false, isPq)).toBe('value_on_contract_call');
    expect(await checkCalls(rules, coordinator, exec(LEDGER, BOND, POST_PAYOUT), false, isPq)).toBe('value_on_contract_call');
  });

  it('maxValueWei is refused without senders or when malformed; a native-transfer rule takes it as its per-op cap', () => {
    expect(() => parseAllowRules(JSON.stringify([{ name: 'x', target: MARKET, selectors: [POST_PAYOUT], maxValueWei: '1' }]))).toThrow(/senders/);
    expect(
      parseAllowRules(JSON.stringify([{ name: 'x', nativeTransfer: true, senders: [coordinator], maxValueWei: '1' }]))[0],
    ).toMatchObject({ nativeTransfer: true, maxValueWei: 1n });
    for (const bad of ['0', '-1', '1e18', 1, '']) {
      expect(() =>
        parseAllowRules(JSON.stringify([{ name: 'x', target: MARKET, selectors: [POST_PAYOUT], senders: [coordinator], maxValueWei: bad }])),
      ).toThrow(/maxValueWei/);
    }
  });
});

describe('the value cap bounds the whole op, not each call (review note on #20)', () => {
  const batch = (calls: [Address, bigint, Hex][]) =>
    encodeFunctionData({
      abi: PQ_ACCOUNT_EXEC_ABI,
      functionName: 'executeBatch',
      args: [calls.map((c) => c[0]), calls.map((c) => c[1]), calls.map((c) => c[2])],
    });

  it('two capped calls in one batch may not move more than the cap together', async () => {
    const half = BOND / 2n;
    expect(await checkCalls(rules, coordinator, batch([[MARKET, half, POST_PAYOUT], [MARKET, half, POST_PAYOUT]]), false, isPq)).toBeNull();
    expect(await checkCalls(rules, coordinator, batch([[MARKET, BOND, POST_PAYOUT], [MARKET, BOND, POST_PAYOUT]]), false, isPq)).toBe(
      'value_on_contract_call',
    );
    expect(await checkCalls(rules, coordinator, batch([[MARKET, BOND, POST_PAYOUT], [MARKET, 1n, POST_PAYOUT]]), false, isPq)).toBe(
      'value_on_contract_call',
    );
  });
});
