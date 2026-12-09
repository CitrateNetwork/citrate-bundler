/**
 * What a sponsored op may do (sponsorship policy rule 2): the PQAccount's callData must be
 * `execute(dest, value, data)` or `executeBatch(dest[], value[], data[])` and EVERY call in it
 * must match an allow-list rule:
 *
 *   { "name": "account-setup",   "target": "self",     "selectors": ["0x..."] }  // rotate, cancelRecovery
 *   { "name": "membership-mint", "target": "0x<addr>", "selectors": ["0x..."] }  // MemberSBTv2 mint
 *   { "name": "transfer",        "nativeTransfer": true }                         // value, empty data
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
}

export type CallRefusal =
  | 'call_data_not_execute'
  | 'empty_call_data_without_deploy'
  | 'batch_too_large'
  | 'call_not_allowed'
  | 'value_on_contract_call'
  | 'transfer_recipient_not_pq_account';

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
    const keys = Object.keys(o).filter((k) => !['name', 'target', 'selectors', 'nativeTransfer'].includes(k));
    if (keys.length > 0) throw new Error(`rule ${i}: unknown field ${keys[0]}`);
    if (o.nativeTransfer === true) {
      if (o.target !== undefined || o.selectors !== undefined) {
        throw new Error(`rule ${i}: a nativeTransfer rule takes no target or selectors`);
      }
      return { name: o.name, nativeTransfer: true };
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
    return { name: o.name, target, selectors };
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
 */
export async function checkCalls(
  rules: readonly AllowRule[],
  sender: Address,
  callData: Hex,
  deploying: boolean,
  isPqAccount: (addr: Address) => Promise<boolean>,
): Promise<CallRefusal | null> {
  const calls = decodeCalls(callData, deploying);
  if (typeof calls === 'string') return calls;
  for (const call of calls) {
    if (call.data !== '0x' && call.value !== 0n) return 'value_on_contract_call';
    const rule = rules.find((r) => ruleMatches(r, call, sender));
    if (!rule) return 'call_not_allowed';
    if (rule.nativeTransfer && (isAddressEqual(call.dest, sender) || !(await isPqAccount(call.dest)))) {
      return 'transfer_recipient_not_pq_account';
    }
  }
  return null;
}
