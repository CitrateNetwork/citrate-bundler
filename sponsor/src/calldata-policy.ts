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
 * Which rule decides a call does not depend on the order of the list: a rule whose `senders`
 * name the sender is used before a `members` or unscoped rule that matches the same call, and
 * two rules that would decide the same call for the same sender are refused at load.
 *
 * A native-transfer rule may carry `maxValueWei` too (the most value its calls move per op) and
 * MUST carry it when it is scoped to `senders`: a service account that pays out names its amount.
 * `limitPerHour` (optional, 1..10000, only with `senders`) gives those senders their own hourly
 * sponsorship limit instead of SPONSOR_ACCOUNT_LIMIT_PER_HOUR:
 *   { "name": "starter-faucet", "nativeTransfer": true, "senders": ["0x<faucet account>"],
 *     "maxValueWei": "<the claim amount>", "limitPerHour": 120 }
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
  /** Most value the rule's calls move per op (requires `senders` or `members`). */
  maxValueWei?: bigint;
  /** Hourly sponsorship limit of the rule's `senders` (instead of the global per-account one). */
  limitPerHour?: number;
}

export type CallRefusal =
  | 'call_data_not_execute'
  | 'empty_call_data_without_deploy'
  | 'batch_too_large'
  | 'call_not_allowed'
  | 'value_on_contract_call'
  | 'transfer_value_above_cap'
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
  const rules = raw.map((r, i) => parseRule(r, i));
  assertRulesDisjoint(rules);
  return rules;
}

function parseRule(r: unknown, i: number): AllowRule {
  if (typeof r !== 'object' || r === null) throw new Error(`rule ${i}: must be an object`);
  const o = r as Record<string, unknown>;
  if (typeof o.name !== 'string' || o.name.length === 0) throw new Error(`rule ${i}: name required`);
  const keys = Object.keys(o).filter((k) => !['name', 'target', 'selectors', 'nativeTransfer', 'senders', 'members', 'maxValueWei', 'limitPerHour'].includes(k));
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
    if (!senders && !members) {
      throw new Error(`rule ${i}: maxValueWei requires senders or members (only named accounts or verified members move value)`);
    }
    maxValueWei = BigInt(o.maxValueWei);
  }
  let limitPerHour: number | undefined;
  if (o.limitPerHour !== undefined) {
    if (typeof o.limitPerHour !== 'number' || !Number.isInteger(o.limitPerHour) || o.limitPerHour < 1 || o.limitPerHour > 10_000) {
      throw new Error(`rule ${i} (${o.name}): limitPerHour must be an integer from 1 to 10000`);
    }
    if (!senders) throw new Error(`rule ${i} (${o.name}): limitPerHour requires senders (it is the limit of those accounts)`);
    limitPerHour = o.limitPerHour;
  }
  const extras = { ...(maxValueWei ? { maxValueWei } : {}), ...(limitPerHour ? { limitPerHour } : {}) };
  if (o.nativeTransfer === true) {
    if (o.target !== undefined || o.selectors !== undefined) {
      throw new Error(`rule ${i}: a nativeTransfer rule takes no target or selectors`);
    }
    // The sponsor pays the gas of every transfer it admits (lead 2026-12-12), so an unscoped
    // transfer rule (a mis-typed env that dropped "members") fails closed at start-up.
    if (!senders && !members) {
      throw new Error(`rule ${i}: a nativeTransfer rule needs members (KYC-verified senders) or senders`);
    }
    // A sender-scoped transfer rule pays out from a service account: it names the most it moves per op.
    if (senders && maxValueWei === undefined) {
      throw new Error(`rule ${i} (${o.name}): a nativeTransfer rule with senders needs maxValueWei (the most value one op moves)`);
    }
    return { name: o.name, nativeTransfer: true, ...(senders ? { senders } : {}), ...(members ? { members } : {}), ...extras };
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
    ...extras,
  };
}

/** What both rules would match, or null when no call matches both shapes. */
function sharedShape(a: AllowRule, b: AllowRule): string | null {
  if (a.nativeTransfer || b.nativeTransfer) return a.nativeTransfer && b.nativeTransfer ? 'a native transfer' : null;
  // "self" is the sender, a fixed target is a contract: the same call only when both say the same.
  const sameTarget =
    a.target === 'self' || b.target === 'self' ? a.target === b.target : !!a.target && !!b.target && isAddressEqual(a.target, b.target);
  if (!sameTarget) return null;
  const sel = (a.selectors ?? []).find((s) => (b.selectors ?? []).includes(s));
  return sel ? `${sel} on ${a.target}` : null;
}

/**
 * Refuse a list in which two rules would decide the same call for the same sender: which one
 * applies would then depend on their order. A `senders` rule beside a `members` or unscoped rule
 * is not such a pair (the `senders` rule is used for its senders, the other for everyone else).
 */
export function assertRulesDisjoint(rules: readonly AllowRule[]): void {
  for (let i = 0; i < rules.length; i++) {
    for (let j = i + 1; j < rules.length; j++) {
      const a = rules[i] as AllowRule;
      const b = rules[j] as AllowRule;
      const shape = sharedShape(a, b);
      if (!shape) continue;
      let who: string | null = null;
      if (a.senders && b.senders) {
        const shared = a.senders.find((s) => b.senders?.some((t) => isAddressEqual(s, t)));
        if (shared) who = `sender ${shared}`;
      } else if (!a.senders && !b.senders) {
        who = 'every sender';
      }
      if (who) {
        throw new Error(
          `rules "${a.name}" and "${b.name}" both match ${shape} for ${who}: one would hide the other. ` +
            'Give them different selectors, targets or senders, or merge them.',
        );
      }
    }
  }
}

/**
 * The rule that decides a call: the one whose `senders` name the sender, else the `members` or
 * unscoped one. A loaded list has at most one of each for any call (assertRulesDisjoint), so the
 * answer does not depend on the order of the list.
 */
function pickRule(rules: readonly AllowRule[], call: Call, sender: Address): AllowRule | undefined {
  const hits = rules.filter((r) => ruleMatches(r, call, sender));
  return hits.find((r) => r.senders) ?? hits[0];
}

/**
 * Whether a rule names `sender` in its `senders`, and the hourly limit those rules give it (the
 * largest, when several name it and set one).
 */
export function senderLimitPerHour(rules: readonly AllowRule[], sender: Address): { named: boolean; limitPerHour?: number } {
  const naming = rules.filter((r) => r.senders?.some((s) => isAddressEqual(s, sender)));
  if (naming.length === 0) return { named: false };
  const limits = naming.flatMap((r) => (r.limitPerHour === undefined ? [] : [r.limitPerHour]));
  return limits.length === 0 ? { named: true } : { named: true, limitPerHour: Math.max(...limits) };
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
    const rule = pickRule(rules, call, sender);
    if (call.data !== '0x' && call.value !== 0n) {
      if (rule?.maxValueWei === undefined) return 'value_on_contract_call';
      const total = (spent.get(rule) ?? 0n) + call.value;
      if (total > rule.maxValueWei) return 'value_on_contract_call';
      spent.set(rule, total);
    }
    if (!rule) return 'call_not_allowed';
    if (rule.nativeTransfer && rule.maxValueWei !== undefined) {
      const total = (spent.get(rule) ?? 0n) + call.value;
      if (total > rule.maxValueWei) return 'transfer_value_above_cap';
      spent.set(rule, total);
    }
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
  return calls.some((call) => pickRule(rules, call, sender)?.members === true);
}
