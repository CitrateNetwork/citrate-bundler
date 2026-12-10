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
 *     Gas = the op's callGasLimit, so an op that would run out of gas is dropped too.
 * F5: a STARK mint uses ~19.97M gas (op actualGasUsed; 19.3M outer); the producer block limit is 30M and maxBundleGas 25M. Every
 *     sponsored op's total gas (verification + call + preVerification + paymaster verification +
 *     postOp) must be at most GATE_MAX_SPONSORED_OP_GAS (default 24M, lead 2026-12-10: a real mint
 *     uses ~19.97M and Core's estimate margins declare ~22M), so one mint always fits
 *     one bundle and one block.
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

export const DEFAULT_MAX_SPONSORED_OP_GAS = 24_000_000n;
/** The producer's block gas limit: no op may ever be capped at or above it. */
export const BLOCK_GAS_LIMIT = 30_000_000n;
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
export async function simulateInnerCalls(rpcUrl: string, entryPoint: string, op: SimOp): Promise<SimVerdict> {
  const sender = typeof op.sender === 'string' ? op.sender : '';
  const callData = typeof op.callData === 'string' ? op.callData : '0x';
  const gas = qty(op.callGasLimit);
  if (!/^0x[0-9a-fA-F]{40}$/.test(sender) || gas === null) return { ok: false, kind: 'unavailable', reason: 'op not simulable' };
  if (callData === '0x') return { ok: true };
  const gasHex = `0x${gas.toString(16)}`;
  const deploys = typeof op.factory === 'string' && op.factory !== '0x' && op.factory !== '';
  if (!deploys) return ethCall(rpcUrl, { from: entryPoint, to: sender, data: callData, gas: gasHex });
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
    const v = await ethCall(rpcUrl, { from: sender, to: c.to, data: c.data, gas: gasHex, value: `0x${c.value.toString(16)}` });
    if (!v.ok) return v;
  }
  return { ok: true };
}
