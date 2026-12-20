/**
 * The chain's transaction-size rule as the gate must see it (citrate-chain#627, tx_size):
 * a UserOp reaches the chain inside `EntryPoint.handleOps`. The bundler sends a large op ALONE
 * (patches/bundler-single-large-op.patch), so an op is admitted only if its single-op
 * handleOps calldata is at most MAX_TX_DATA_BYTES, or at most MAX_LARGE_TX_DATA_BYTES and
 * EXACTLY the PQAccount-wrapped membership mint (`isWrappedMint`, a port of the chain's
 * `is_wrapped_mint`, checked against the chain's shared vectors). Applies to every op,
 * self-paid or sponsored: anything else would be refused by the chain and stall the bundler.
 */
export const MAX_TX_DATA_BYTES = 128 * 1024;
export const MAX_LARGE_TX_DATA_BYTES = 960 * 1024;
export const MAX_WRAPPED_INIT_CODE_BYTES = 4 * 1024;
export const MAX_WRAPPED_PAYMASTER_DATA_BYTES = 8 * 1024;
export const MAX_WRAPPED_SIGNATURE_BYTES = 16 * 1024;

const HANDLE_OPS = '765e827f';
const EXECUTE = 'b61d27f6';
const MINT_V2 = '0c8e0e23';
/** MemberSBTv2.reprove(uint256,(bytes,bytes,bytes)): admitted as large only with `largeReprove`
 * (the chain's re-proof rule is active for the next block: reprove-activation.ts). */
export const REPROVE = 'c2f397d9';

export interface OpLike {
  sender?: unknown;
  nonce?: unknown;
  factory?: unknown;
  factoryData?: unknown;
  callData?: unknown;
  callGasLimit?: unknown;
  verificationGasLimit?: unknown;
  preVerificationGas?: unknown;
  maxFeePerGas?: unknown;
  maxPriorityFeePerGas?: unknown;
  paymaster?: unknown;
  paymasterVerificationGasLimit?: unknown;
  paymasterPostOpGasLimit?: unknown;
  paymasterData?: unknown;
  signature?: unknown;
}

const hexBody = (v: unknown): string => {
  if (typeof v !== 'string' || v === '' || v === '0x') return '';
  if (!/^0x([0-9a-fA-F]{2})*$/.test(v)) throw new Error('not even-length hex');
  return v.slice(2).toLowerCase();
};
const word = (n: bigint | number): string => BigInt(n).toString(16).padStart(64, '0');
const quantity = (v: unknown): bigint => (typeof v === 'string' && /^0x[0-9a-fA-F]+$/.test(v) ? BigInt(v) : 0n);
const tail = (body: string): string => word(body.length / 2) + body + '0'.repeat((64 - (body.length % 64)) % 64);

/** The single-op `handleOps([op], beneficiary)` calldata (hex, 0x-prefixed) for an RPC v0.7 op. */
export function handleOpsCalldata(op: OpLike): string {
  const factory = hexBody(op.factory);
  const initCode = factory ? factory + hexBody(op.factoryData) : '';
  const paymaster = hexBody(op.paymaster);
  const pm = paymaster
    ? paymaster +
      quantity(op.paymasterVerificationGasLimit).toString(16).padStart(32, '0') +
      quantity(op.paymasterPostOpGasLimit).toString(16).padStart(32, '0') +
      hexBody(op.paymasterData)
    : '';
  const tails = [initCode, hexBody(op.callData), pm, hexBody(op.signature)].map(tail);
  let off = 9 * 32;
  const offs: number[] = [];
  for (const t of tails) {
    offs.push(off);
    off += t.length / 2;
  }
  const sender = hexBody(op.sender).padStart(64, '0');
  const packed = (hi: unknown, lo: unknown) => ((quantity(hi) << 128n) | quantity(lo)).toString(16).padStart(64, '0');
  const tuple =
    sender +
    word(quantity(op.nonce)) +
    word(offs[0]!) +
    word(offs[1]!) +
    packed(op.verificationGasLimit, op.callGasLimit) +
    word(quantity(op.preVerificationGas)) +
    packed(op.maxPriorityFeePerGas, op.maxFeePerGas) +
    word(offs[2]!) +
    word(offs[3]!) +
    tails.join('');
  return `0x${HANDLE_OPS}${word(0x40)}${'0'.repeat(64)}${word(1)}${word(0x20)}${tuple}`;
}

// ── strict canonical reader (byte offsets into the hex body) ──
function uintAt(d: string, at: number): number | null {
  const w = d.slice(at * 2, at * 2 + 64);
  if (w.length !== 64 || !/^0{48}/.test(w)) return null;
  const n = Number.parseInt(w.slice(48), 16);
  return Number.isSafeInteger(n) ? n : null;
}
function addrAt(d: string, at: number): string | null {
  const w = d.slice(at * 2, at * 2 + 64);
  return w.length === 64 && /^0{24}/.test(w) ? w.slice(24) : null;
}
/** A canonical `bytes` tail at `at`: [data hex, offset past its zero padding] or null. */
function bytesAt(d: string, at: number): [string, number] | null {
  const len = uintAt(d, at);
  if (len === null) return null;
  const start = at + 32;
  const end = start + len;
  const padded = start + Math.ceil(len / 32) * 32;
  if (d.length < padded * 2) return null;
  if (!/^0*$/.test(d.slice(end * 2, padded * 2))) return null;
  return [d.slice(start * 2, end * 2), padded];
}

function isExecuteMint(call: string, mint: string, inner: readonly string[]): boolean {
  if (call.slice(0, 8) !== EXECUTE) return false;
  if (addrAt(call, 4) !== mint || uintAt(call, 36) !== 0 || uintAt(call, 68) !== 0x60) return false;
  const b = bytesAt(call, 100);
  return b !== null && b[1] * 2 === call.length && inner.includes(b[0].slice(0, 8));
}

/**
 * citrate-chain tx_size::is_wrapped_mint over handleOps calldata (hex). `largeReprove` also admits
 * a wrapped MemberSBTv2.reprove (tx_size::is_wrapped_membership_proof with the rule): pass true
 * only once the next block is at or above the chain's activation height, or the chain refuses
 * the bundle.
 */
export function isWrappedMint(dataHex: string, mintAddr: string, largeReprove = false): boolean {
  let d: string;
  try {
    d = hexBody(dataHex);
  } catch {
    return false;
  }
  const mint = mintAddr.slice(2).toLowerCase();
  if (d.slice(0, 8) !== HANDLE_OPS) return false;
  if (addrAt(d, 36) === null || uintAt(d, 4) !== 0x40 || uintAt(d, 68) !== 1 || uintAt(d, 100) !== 0x20) return false;
  const T = 132;
  if (addrAt(d, T) === null || d.length < (T + 64) * 2) return false;
  const parts: [number, number][] = [
    [2, MAX_WRAPPED_INIT_CODE_BYTES],
    [3, Number.MAX_SAFE_INTEGER],
    [7, MAX_WRAPPED_PAYMASTER_DATA_BYTES],
    [8, MAX_WRAPPED_SIGNATURE_BYTES],
  ];
  let cursor = 9 * 32;
  let call = '';
  for (const [slot, limit] of parts) {
    if (uintAt(d, T + slot * 32) !== cursor) return false;
    const b = bytesAt(d, T + cursor);
    if (b === null || b[0].length / 2 > limit) return false;
    if (slot === 3) call = b[0];
    cursor = b[1] - T;
  }
  return (T + cursor) * 2 === d.length && isExecuteMint(call, mint, largeReprove ? [MINT_V2, REPROVE] : [MINT_V2]);
}

export interface SizeVerdict {
  ok: boolean;
  bytes: number;
  reason?: string;
}

/** Whether `op`'s single-op handleOps transaction passes the chain's size rule. */
export function opSizeVerdict(op: OpLike, mintContract: string | null | undefined, largeReprove = false): SizeVerdict {
  let data: string;
  try {
    data = handleOpsCalldata(op);
  } catch {
    return { ok: false, bytes: 0, reason: 'malformed op' };
  }
  const bytes = (data.length - 2) / 2;
  if (bytes <= MAX_TX_DATA_BYTES) return { ok: true, bytes };
  if (bytes > MAX_LARGE_TX_DATA_BYTES) return { ok: false, bytes, reason: 'op over the chain size cap' };
  if (!mintContract) return { ok: false, bytes, reason: 'op over the chain size cap (no mint contract configured)' };
  return isWrappedMint(data, mintContract, largeReprove)
    ? { ok: true, bytes }
    : { ok: false, bytes, reason: 'op over the chain size cap and not exactly a membership mint' };
}
