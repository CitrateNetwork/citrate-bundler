/**
 * What a sponsored op may do (sponsorship policy rule 2): the PQAccount's callData must be
 * `execute(dest, value, data)` or `executeBatch(dest[], value[], data[])` and EVERY call in it
 * must match an allow-list rule:
 *
 *   { "name": "account-setup",   "target": "self",     "selectors": ["0x..."] }  // rotate, cancelRecovery
 *   { "name": "membership-mint", "target": "0x<addr>", "selectors": ["0x..."] }  // MemberSBTv2 mint
 *   { "name": "transfer",        "nativeTransfer": true, "members": true }        // value, empty data; members (or senders) required
 *   { "name": "attestor-mint",   "target": "0x<sbt>",  "selectors": ["0xcf0c16a7"],
 *     "senders": ["0x<attestor>"] }   // MemberSBTv2.mintByAttestor, only from the attestor account
 *
 * `senders` (optional, non-empty, distinct) limits a rule to those PQAccounts: a call only one
 * account can make succeed (mintByAttestor authorises msg.sender) is never sponsored for
 * anyone else, whose op would revert in execution and still burn sponsored gas.
 *
 * `maxValueWei` (optional, decimal wei > 0, only together with `senders`): the calls matching the
 * rule may carry value, AT MOST maxValueWei IN TOTAL per op (a batch cannot multiply the cap),
 * paid from the account's own balance (the paymaster pays gas only). G-16: role:FLCoordinator's
 * WorkMarket.postPayout carries the offer's coordinator bond.
 *   { "name": "fl-post-payout", "target": "0x<WorkMarket>", "selectors": [postPayout],
 *     "senders": ["0x<role:FLCoordinator>"], "maxValueWei": "<bond cap>" }
 *   { "name": "fl-coordinator-claims", "target": "0x<WorkMarket>", "selectors": [claimBond, withdraw],
 *     "senders": ["0x<role:FLCoordinator>"] }   // no value (DEPLOY.md, FL coordinator rules)
 *
 * `members: true` (PQ-SEND, Core 0.6.1) scopes a rule to verified MEMBERS instead of a fixed list:
 * the sender's own KYC verdict from identity (`GET /membership/kyc-status`, the same check as the
 * member mint) must be "verified", asked only when a call matches the rule. Members are not a
 * static set, so this is how a member call may carry value: `maxValueWei` needs `senders` OR
 * `members`. WorkMarket.join carries the offer's join bond; withdraw carries none:
 *   { "name": "member-fl-join", "target": "0x<WorkMarket>", "selectors": [join],
 *     "members": true, "maxValueWei": "<the largest join bond the soak's offers set>" }
 *   { "name": "member-fl-withdraw", "target": "0x<WorkMarket>", "selectors": [withdraw],
 *     "members": true }
 *
 * - A native transfer must move value (> 0), carry no data, and go to a deployed block-0-factory
 *   PQAccount (a clone of the pinned implementation): under the bootstrap-only EOA rule (E-6)
 *   value only lives at code-bearing accounts, and limiting the recipient to our own clones
 *   keeps a "transfer" from being a sponsored call into some contract's receive/fallback.
 * - "self" means the sender (a PQAccount calling itself, which is how `rotate` adds a guardian).
 * - A call with data must carry value 0; only a native-transfer rule admits value, and only
 *   with empty data.
 * - Empty callData is admitted only on the op that deploys the account (EntryPoint v0.7 skips
 *   the call; the op then only creates the account).
 * Anything else, including any other PQAccount selector, is refused.
 */
import { decodeFunctionData, getAddress, isAddress, isAddressEqual, slice, type Address, type Hex } from 'viem';

export const PQ_ACCOUNT_EXEC_ABI = [
  {
    type: 'function',
    name: 'execute',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'dest', type: 'address' },
      { name: 'value', type: 'uint256' },
      { name: 'data', type: 'bytes' },
    ],
    outputs: [],
  },
  {
    type: 'function',
    name: 'executeBatch',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'dest', type: 'address[]' },
      { name: 'value', type: 'uint256[]' },
      { name: 'data', type: 'bytes[]' },
    ],
    outputs: [],
  },
] as const;

/** Most calls one sponsored batch may carry. */
export const MAX_BATCH = 8;

export interface AllowRule {
  name: string;
  target?: 'self' | Address;
  selectors?: readonly Hex[];
  nativeTransfer?: boolean;
  senders?: readonly Address[];
  /** Only for senders whose identity KYC verdict is "verified" (members are not a fixed list). */
  members?: true;
  /** Value a matching contract call may carry (requires `senders` or `members`). */
  maxValueWei?: bigint;
}

export type CallRefusal =
  | 'call_data_not_execute'
  | 'empty_call_data_without_deploy'
  | 'batch_too_large'
  | 'call_not_allowed'
  | 'value_on_contract_call'
  | 'transfer_recipient_not_pq_account'
  | 'kyc_refused';

export interface Call {
  dest: Address;
  value: bigint;
  data: Hex;
}

/** Parse and validate the rule list (config). Throws on any malformed rule. */
export function parseAllowRules(json: string): AllowRule[] {
  let raw: unknown;
  try {
    raw = JSON.parse(json);
  } catch {
    throw new Error('SPONSOR_ALLOW_RULES must be JSON');
  }
  if (!Array.isArray(raw) || raw.length === 0) throw new Error('SPONSOR_ALLOW_RULES must be a non-empty array');
  return raw.map((r, i) => {
    if (typeof r !== 'object' || r === null) throw new Error(`rule ${i}: must be an object`);
    const o = r as Record<string, unknown>;
    if (typeof o.name !== 'string' || o.name.length === 0) throw new Error(`rule ${i}: name required`);
    const keys = Object.keys(o).filter((k) => !['name', 'target', 'selectors', 'nativeTransfer', 'senders', 'members', 'maxValueWei'].includes(k));
    let senders: Address[] | undefined;
    if (o.senders !== undefined) {
      if (!Array.isArray(o.senders) || o.senders.length === 0) throw new Error(`rule ${i}: senders must be a non-empty array`);
      senders = o.senders.map((a) => {
        if (typeof a !== 'string' || !isAddress(a, { strict: false })) throw new Error(`rule ${i}: sender ${String(a)} is not an address`);
        return getAddress(a);
      });
      if (new Set(senders).size !== senders.length) throw new Error(`rule ${i}: senders repeat`);
    }
    if (keys.length > 0) throw new Error(`rule ${i}: unknown field ${keys[0]}`);
    let members: true | undefined;
    if (o.members !== undefined) {
      if (o.members !== true) throw new Error(`rule ${i}: members must be true or absent`);
      if (senders) throw new Error(`rule ${i}: a rule takes senders or members, not both`);
      members = true;
    }
    let maxValueWei: bigint | undefined;
    if (o.maxValueWei !== undefined) {
      if (typeof o.maxValueWei !== 'string' || !/^[1-9][0-9]{0,38}$/.test(o.maxValueWei)) {
        throw new Error(`rule ${i}: maxValueWei must be a positive decimal amount in wei`);
      }
      if (o.nativeTransfer !== undefined) throw new Error(`rule ${i}: a nativeTransfer rule takes no maxValueWei`);
      if (!senders && !members) {
        throw new Error(`rule ${i}: maxValueWei requires senders or members (only named accounts or verified members move value)`);
      }
      maxValueWei = BigInt(o.maxValueWei);
    }
    if (o.nativeTransfer === true) {
      if (o.target !== undefined || o.selectors !== undefined) {
        throw new Error(`rule ${i}: a nativeTransfer rule takes no target or selectors`);
      }
      // The sponsor pays the gas of every transfer it admits (lead 2026-12-12), so an unscoped
      // transfer rule (a mis-typed env that dropped "members") fails closed at start-up.
      if (!senders && !members) {
        throw new Error(`rule ${i}: a nativeTransfer rule needs members (KYC-verified senders) or senders`);
      }
      return { name: o.name, nativeTransfer: true, ...(senders ? { senders } : {}), ...(members ? { members } : {}) };
    }
    if (o.nativeTransfer !== undefined) throw new Error(`rule ${i}: nativeTransfer must be true or absent`);
    let target: 'self' | Address;
    if (o.target === 'self') target = 'self';
    else if (typeof o.target === 'string' && isAddress(o.target, { strict: false })) target = getAddress(o.target);
    else throw new Error(`rule ${i}: target must be "self" or an address`);
    if (!Array.isArray(o.selectors) || o.selectors.length === 0) throw new Error(`rule ${i}: selectors required`);
    const selectors = o.selectors.map((s) => {
      if (typeof s !== 'string' || !/^0x[0-9a-fA-F]{8}$/.test(s)) throw new Error(`rule ${i}: selector ${String(s)} is not 4 bytes`);
      return s.toLowerCase() as Hex;
    });
    return {
      name: o.name,
      target,
      selectors,
      ...(senders ? { senders } : {}),
      ...(members ? { members } : {}),
      ...(maxValueWei ? { maxValueWei } : {}),
    };
  });
}

/** The calls an op makes, or the refusal. `deploying` = the op carries factory/factoryData. */
export function decodeCalls(callData: Hex, deploying: boolean): Call[] | CallRefusal {
  if (callData === '0x') return deploying ? [] : 'empty_call_data_without_deploy';
  let d;
  try {
    d = decodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, data: callData });
  } catch {
    return 'call_data_not_execute';
  }
  if (d.functionName === 'execute') {
    const [dest, value, data] = d.args;
    return [{ dest: getAddress(dest), value, data }];
  }
  const [dests, values, datas] = d.args;
  if (dests.length !== values.length || dests.length !== datas.length || dests.length === 0) {
    return 'call_data_not_execute';
  }
  if (dests.length > MAX_BATCH) return 'batch_too_large';
  return dests.map((dest, i) => ({ dest: getAddress(dest), value: values[i] as bigint, data: datas[i] as Hex }));
}

function ruleMatches(rule: AllowRule, call: Call, sender: Address): boolean {
  if (rule.senders && !rule.senders.some((s) => isAddressEqual(s, sender))) return false;
  if (rule.nativeTransfer) return call.data === '0x' && call.value > 0n;
  if (call.data.length < 10) return false;
  const target = rule.target === 'self' ? sender : rule.target;
  if (!target || !isAddressEqual(call.dest, target)) return false;
  const sel = slice(call.data, 0, 4).toLowerCase();
  return (rule.selectors ?? []).includes(sel as Hex);
}

/**
 * Null when every call is allowed; else the refusal. `isPqAccount(addr)` answers whether a
 * deployed block-0-factory clone sits at `addr` (eth_getCode + the clone check).
 * `isVerifiedMember(sender)` answers a `members` rule (identity's KYC verdict is "verified"); it is
 * asked at most once per op and only when a call matches such a rule. Absent = no member rule
 * passes (fail closed).
 */
export async function checkCalls(
  rules: readonly AllowRule[],
  sender: Address,
  callData: Hex,
  deploying: boolean,
  isPqAccount: (addr: Address) => Promise<boolean>,
  isVerifiedMember?: (sender: Address) => Promise<boolean>,
): Promise<CallRefusal | null> {
  const calls = decodeCalls(callData, deploying);
  if (typeof calls === 'string') return calls;
  let member: boolean | undefined;
  // A rule's maxValueWei bounds the SUM of value its calls move in this op, so a batch of
  // capped calls can never move more than one cap (review note on #20).
  const spent = new Map<AllowRule, bigint>();
  for (const call of calls) {
    const rule = rules.find((r) => ruleMatches(r, call, sender));
    if (call.data !== '0x' && call.value !== 0n) {
      if (rule?.maxValueWei === undefined) return 'value_on_contract_call';
      const total = (spent.get(rule) ?? 0n) + call.value;
      if (total > rule.maxValueWei) return 'value_on_contract_call';
      spent.set(rule, total);
    }
    if (!rule) return 'call_not_allowed';
    if (rule.members) {
      member ??= isVerifiedMember ? await isVerifiedMember(sender) : false;
      if (!member) return 'kyc_refused';
    }
    if (rule.nativeTransfer && (isAddressEqual(call.dest, sender) || !(await isPqAccount(call.dest)))) {
      return 'transfer_recipient_not_pq_account';
    }
  }
  return null;
}

/**
 * True when some call of the op matches a `members` rule (the sponsor simulates such an op's
 * execution before paying: a reverted join would still cost the paymaster). Undecodable = false
 * (checkCalls refuses it anyway).
 */
export function usesMemberRule(rules: readonly AllowRule[], sender: Address, callData: Hex, deploying: boolean): boolean {
  const calls = decodeCalls(callData, deploying);
  if (typeof calls === 'string') return false;
  return calls.some((call) => rules.find((r) => ruleMatches(r, call, sender))?.members === true);
}
