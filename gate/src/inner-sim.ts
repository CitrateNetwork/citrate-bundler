/**
 * Sponsored-op guards before the bundler (STARK-SOAK rehearsal findings F4/F5, 2026-12-10):
 *
 * F4: the chain's fee-exempt simulation checks only the outer handleOps call, so a UserOp whose
 *     INNER call reverts (e.g. MemberSBTv2 NullifierUsed) is still included and the paymaster pays
 *     for it (~0.02 SALT per failed mint at 1 gwei). The gate therefore simulates the op's
 *     execution phase by eth_call before relaying a sponsored op, and drops it when that reverts:
 *     - a deployed sender: eth_call FROM the EntryPoint TO the sender with the op's callData (what
 *       the EntryPoint's inner call does; needs chain#646, G-19: nodes refuse eth_call from a
 *       contract until then);
 *     - a first-op deploy (no code yet): each call of the account's execute / executeBatch, eth_call
 *       FROM the sender (msg.sender is the same as when the account makes the call).
 *     Gas = the op's callGasLimit plus the intrinsic cost of the call's data (the node charges it
 *     inside a top-level eth_call; the EntryPoint's inner call does not pay it), so an op that
 *     would run out of gas is dropped too. Never above GATE_SIMULATION_GAS_CAP (the node's ceiling).
 * F5: a STARK mint uses ~19.97M gas (op actualGasUsed; 19.3M outer) and is declared at about 25M;
 *     the block ceiling is 30M and the bundler's handleOps limit 29M. Every sponsored op's total
 *     gas (verification + call + preVerification + paymaster verification + postOp) must be at
 *     most GATE_MAX_SPONSORED_OP_GAS (default 28M, lead 2026-12-14), so one mint always fits one
 *     bundle and one block. The same numbers: sponsor/src/config.ts, DEPLOY.md "Mint gas settings".
 */
import { decodeFunctionData, type Hex } from 'viem';

const EXEC_ABI = [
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

export const DEFAULT_MAX_SPONSORED_OP_GAS = 28_000_000n;
/** The producer's block gas limit: no op may ever be capped at or above it. */
export const BLOCK_GAS_LIMIT = 30_000_000n;
/** The bundler's maxBundleGas (BUNDLER_MAX_BUNDLE_GAS; compose hands it over as GATE_BUNDLE_GAS_LIMIT). */
export const DEFAULT_BUNDLE_GAS_LIMIT = 29_000_000n;
/** Fixed gas the bundler gives a handleOps over its ops' limits, and the EntryPoint's own per-op overhead. */
export const BUNDLE_GAS_OVERHEAD = 100_000n;
export const INNER_GAS_OVERHEAD = 10_000n;

const ceilDiv = (a: bigint, b: bigint): bigint => (a + b - 1n) / b;

/**
 * The handleOps gas limit the bundler gives a bundle of one op at `opGasCap` whose whole budget
 * is its call (the worst case): the cap, the overheads, and the two 1/64ths the EntryPoint keeps
 * back around the inner call. The same arithmetic as ext/packages/utils/src/CitrateGas.ts
 * (citrateBundleGasNeed); a cap whose figure is above the block ceiling can never be included.
 */
export function oneOpBundleGas(opGasCap: bigint): bigint {
  const inner = opGasCap + INNER_GAS_OVERHEAD;
  const reserve = ceilDiv(ceilDiv(inner * 64n, 63n) * 64n, 63n) + 2n - inner;
  return BUNDLE_GAS_OVERHEAD + opGasCap + INNER_GAS_OVERHEAD + reserve;
}

/**
 * Gas the account can hand the call it makes: an account forwards at most 63/64 of what it has
 * (and it has at most the op's callGasLimit). The account's own cost before the call is not
 * taken off (it grows with the call's data; no fixed figure is right), so this stays an upper
 * bound, a tighter one.
 */
export function firstOpInnerGas(callGasLimit: bigint): bigint {
  return (callGasLimit * 63n) / 64n;
}

/** The node's ceiling on the gas one eth_call may name (default of GATE_SIMULATION_GAS_CAP). */
export const DEFAULT_SIMULATION_GAS_CAP = 50_000_000n;
/** EVM intrinsic gas: a transaction (or top-level eth_call) before data, and per data byte. */
export const TX_BASE_GAS = 21_000n;
export const ZERO_BYTE_GAS = 4n;
export const NONZERO_BYTE_GAS = 16n;

/** Intrinsic gas of a top-level call carrying `data` (0x hex). */
export function intrinsicGas(data: string): bigint {
  let zero = 0n;
  const bytes = BigInt(Math.max(0, (data.length - 2) / 2));
  for (let i = 2; i < data.length; i += 2) {
    if (data.charCodeAt(i) === 48 && data.charCodeAt(i + 1) === 48) zero += 1n;
  }
  return TX_BASE_GAS + zero * ZERO_BYTE_GAS + (bytes - zero) * NONZERO_BYTE_GAS;
}

/** Gas named on the simulation of one inner call: its limit plus the data's intrinsic cost, capped. */
export function simulationGas(callGasLimit: bigint, data: string, cap: bigint = DEFAULT_SIMULATION_GAS_CAP): bigint {
  const g = callGasLimit + intrinsicGas(data);
  return g > cap ? cap : g;
}
const SIM_TIMEOUT_MS = 10_000;

export type SimVerdict = { ok: true } | { ok: false; kind: 'revert'; reason: string } | { ok: false; kind: 'unavailable'; reason: string };

interface SimOp {
  sender?: unknown;
  factory?: unknown;
  callData?: unknown;
  callGasLimit?: unknown;
  verificationGasLimit?: unknown;
  preVerificationGas?: unknown;
  paymasterVerificationGasLimit?: unknown;
  paymasterPostOpGasLimit?: unknown;
}

const qty = (v: unknown): bigint | null => (typeof v === 'string' && /^0x[0-9a-fA-F]{1,64}$/.test(v) ? BigInt(v) : null);

/** Total gas the op may use; null when a field is missing or malformed. */
export function sponsoredOpGas(op: SimOp): bigint | null {
  const parts = [op.verificationGasLimit, op.callGasLimit, op.preVerificationGas, op.paymasterVerificationGasLimit, op.paymasterPostOpGasLimit].map(qty);
  if (parts.some((p) => p === null)) return null;
  return (parts as bigint[]).reduce((a, b) => a + b, 0n);
}

async function ethCall(rpcUrl: string, call: Record<string, string>): Promise<SimVerdict> {
  let body: { result?: unknown; error?: { code?: number; message?: string } };
  try {
    const res = await fetch(rpcUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_call', params: [call, 'latest'] }),
      signal: AbortSignal.timeout(SIM_TIMEOUT_MS),
    });
    body = (await res.json()) as typeof body;
  } catch (e) {
    return { ok: false, kind: 'unavailable', reason: `chain unreachable: ${(e as Error).message}` };
  }
  if (body.error) {
    const msg = String(body.error.message ?? '');
    if (body.error.code === 3 || /revert/i.test(msg)) return { ok: false, kind: 'revert', reason: msg.slice(0, 200) };
    return { ok: false, kind: 'unavailable', reason: msg.slice(0, 200) };
  }
  return { ok: true };
}

/** Simulate the op's execution phase (see the header). */
export async function simulateInnerCalls(
  rpcUrl: string,
  entryPoint: string,
  op: SimOp,
  gasCap: bigint = DEFAULT_SIMULATION_GAS_CAP,
): Promise<SimVerdict> {
  const sender = typeof op.sender === 'string' ? op.sender : '';
  const callData = typeof op.callData === 'string' ? op.callData : '0x';
  const gas = qty(op.callGasLimit);
  if (!/^0x[0-9a-fA-F]{40}$/.test(sender) || gas === null) return { ok: false, kind: 'unavailable', reason: 'op not simulable' };
  if (callData === '0x') return { ok: true };
  const gasHex = (data: string, callGas: bigint = gas): string => `0x${simulationGas(callGas, data, gasCap).toString(16)}`;
  const deploys = typeof op.factory === 'string' && op.factory !== '0x' && op.factory !== '';
  if (!deploys) return ethCall(rpcUrl, { from: entryPoint, to: sender, data: callData, gas: gasHex(callData) });
  let calls: { to: string; value: bigint; data: Hex }[];
  try {
    const d = decodeFunctionData({ abi: EXEC_ABI, data: callData as Hex });
    calls =
      d.functionName === 'execute'
        ? [{ to: d.args[0], value: d.args[1], data: d.args[2] }]
        : d.args[0].map((to, i) => ({ to, value: d.args[1][i] ?? 0n, data: d.args[2][i] ?? '0x' }));
  } catch {
    return { ok: false, kind: 'unavailable', reason: 'a first-op deploy whose callData is not execute/executeBatch' };
  }
  for (const c of calls) {
    const v = await ethCall(rpcUrl, { from: sender, to: c.to, data: c.data, gas: gasHex(c.data, firstOpInnerGas(gas)), value: `0x${c.value.toString(16)}` });
    if (!v.ok) return v;
  }
  return { ok: true };
}
