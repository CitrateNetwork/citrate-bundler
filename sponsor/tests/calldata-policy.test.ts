import { describe, expect, it } from 'vitest';
import { encodeFunctionData, getAddress, type Address, type Hex } from 'viem';

import { checkCalls, MAX_BATCH, parseAllowRules, PQ_ACCOUNT_EXEC_ABI } from '../src/calldata-policy.js';
import { accountOf, ALLOW_RULES, creation, MEMBER_SBT, MINT_SELECTOR, ROTATE_SELECTOR } from './helpers.js';

const rules = parseAllowRules(ALLOW_RULES);
const sender = accountOf(creation(1));
/** Identity's KYC verdict "verified" for every sender (the transfer rule is members-only). */
const member = async () => true;
const peer = accountOf(creation(2));
const stranger = getAddress('0x00000000000000000000000000000000000000aa');
const isPq = async (a: Address) => a.toLowerCase() === peer.toLowerCase() || a.toLowerCase() === sender.toLowerCase();

const exec = (dest: Address, value: bigint, data: Hex) =>
  encodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, functionName: 'execute', args: [dest, value, data] });
const batch = (calls: [Address, bigint, Hex][]) =>
  encodeFunctionData({
    abi: PQ_ACCOUNT_EXEC_ABI,
    functionName: 'executeBatch',
    args: [calls.map((c) => c[0]), calls.map((c) => c[1]), calls.map((c) => c[2])],
  });

describe('allow-list rules', () => {
  it('parse the three soak rule kinds', () => {
    expect(rules.map((r) => r.name)).toEqual(['account-setup', 'membership-mint', 'transfer']);
  });

  it('refuse malformed rules', () => {
    expect(() => parseAllowRules('[]')).toThrow();
    expect(() => parseAllowRules('not json')).toThrow();
    expect(() => parseAllowRules('[{"name":"x","target":"self","selectors":["0x12"]}]')).toThrow();
    expect(() => parseAllowRules('[{"name":"x","target":"nobody","selectors":["0x12345678"]}]')).toThrow();
    expect(() => parseAllowRules('[{"name":"x","nativeTransfer":true,"target":"self"}]')).toThrow();
    // An unscoped transfer rule (neither members nor senders) is refused: a mis-typed env fails closed.
    expect(() => parseAllowRules('[{"name":"x","nativeTransfer":true}]')).toThrow(/members .* or senders/);
    expect(() => parseAllowRules('[{"name":"x","nativeTransfer":true,"members":false}]')).toThrow(/members/);
    expect(() => parseAllowRules('[{"name":"x","nativeTransfer":true,"member":true}]')).toThrow(/unknown field member/);
    expect(parseAllowRules('[{"name":"x","nativeTransfer":true,"members":true}]')[0]).toMatchObject({ nativeTransfer: true, members: true });
    // A senders transfer rule names the most value it moves per op (sponsor/tests/rule-order.test.ts).
    expect(() => parseAllowRules(`[{"name":"x","nativeTransfer":true,"senders":["${sender}"]}]`)).toThrow(/needs maxValueWei/);
    expect(parseAllowRules(`[{"name":"x","nativeTransfer":true,"senders":["${sender}"],"maxValueWei":"7"}]`)[0]).toMatchObject({ senders: [sender], maxValueWei: 7n });
    expect(() => parseAllowRules('[{"name":"x","target":"self","selectors":["0x12345678"],"any":true}]')).toThrow();
    expect(() => parseAllowRules('[{"name":"x","target":"self"}]')).toThrow();
  });
});

describe('checkCalls', () => {
  it('admits account setup on self, the membership mint and a transfer to a PQAccount', async () => {
    expect(await checkCalls(rules, sender, exec(sender, 0n, `${ROTATE_SELECTOR}00`), false, isPq)).toBeNull();
    expect(await checkCalls(rules, sender, exec(MEMBER_SBT, 0n, MINT_SELECTOR), false, isPq)).toBeNull();
    // The transfer rule is members-only (lead 2026-12-12): a verified member's transfer passes, no checker refuses.
    expect(await checkCalls(rules, sender, exec(peer, 5n, '0x'), false, isPq, member)).toBeNull();
    expect(await checkCalls(rules, sender, exec(peer, 5n, '0x'), false, isPq)).toBe('kyc_refused');
    expect(
      await checkCalls(rules, sender, batch([[sender, 0n, ROTATE_SELECTOR], [MEMBER_SBT, 0n, MINT_SELECTOR]]), false, isPq),
    ).toBeNull();
  });

  it('admits empty callData only on the deploy op', async () => {
    expect(await checkCalls(rules, sender, '0x', true, isPq)).toBeNull();
    expect(await checkCalls(rules, sender, '0x', false, isPq)).toBe('empty_call_data_without_deploy');
  });

  it('refuses anything not on the list', async () => {
    expect(await checkCalls(rules, sender, exec(stranger, 0n, MINT_SELECTOR), false, isPq)).toBe('call_not_allowed');
    expect(await checkCalls(rules, sender, exec(MEMBER_SBT, 0n, '0xdeadbeef'), false, isPq)).toBe('call_not_allowed');
    expect(await checkCalls(rules, sender, exec(peer, 0n, ROTATE_SELECTOR), false, isPq)).toBe('call_not_allowed');
    expect(await checkCalls(rules, sender, exec(MEMBER_SBT, 0n, '0x0c8e0e'), false, isPq)).toBe('call_not_allowed');
    expect(await checkCalls(rules, sender, exec(peer, 0n, '0x'), false, isPq)).toBe('call_not_allowed');
    expect(await checkCalls(rules, sender, '0xb61d27f6', false, isPq)).toBe('call_data_not_execute');
    expect(await checkCalls(rules, sender, `${ROTATE_SELECTOR}00`, false, isPq)).toBe('call_data_not_execute');
  });

  it('refuses value on a contract call and transfers to anything but another PQAccount', async () => {
    expect(await checkCalls(rules, sender, exec(MEMBER_SBT, 1n, MINT_SELECTOR), false, isPq)).toBe('value_on_contract_call');
    expect(await checkCalls(rules, sender, exec(stranger, 5n, '0x'), false, isPq, member)).toBe('transfer_recipient_not_pq_account');
    expect(await checkCalls(rules, sender, exec(sender, 5n, '0x'), false, isPq, member)).toBe('transfer_recipient_not_pq_account');
  });

  it('one bad call refuses the whole batch, and batches are bounded', async () => {
    expect(
      await checkCalls(rules, sender, batch([[MEMBER_SBT, 0n, MINT_SELECTOR], [stranger, 0n, MINT_SELECTOR]]), false, isPq),
    ).toBe('call_not_allowed');
    const many = Array.from({ length: MAX_BATCH + 1 }, () => [MEMBER_SBT, 0n, MINT_SELECTOR] as [Address, bigint, Hex]);
    expect(await checkCalls(rules, sender, batch(many), false, isPq)).toBe('batch_too_large');
  });

  it('without a transfer rule no value moves at all', async () => {
    const noTransfer = parseAllowRules(JSON.stringify([{ name: 'm', target: MEMBER_SBT, selectors: [MINT_SELECTOR] }]));
    expect(await checkCalls(noTransfer, sender, exec(peer, 5n, '0x'), false, isPq)).toBe('call_not_allowed');
  });
});
