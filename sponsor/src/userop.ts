/**
 * ERC-4337 v0.7 UserOperation in the unpacked JSON-RPC form (what the
 * eth-infinitism bundler and ERC-7677 paymaster services exchange), parsed
 * strictly, and its packing into the on-chain `PackedUserOperation` the
 * EntryPoint and Tok1bVerifyingPaymaster see.
 *
 * Every field is checked for shape here so later code never sees a malformed
 * value: addresses are 20 bytes, quantities fit their on-chain widths
 * (uint128 gas limits and fees, uint256 nonce and preVerificationGas), and
 * byte strings are even-length hex with a size cap.
 */
import { concat, getAddress, isAddress, pad, toHex, type Address, type Hex } from 'viem';

/** Largest initCode/callData the service will look at (a Config V2 initCode is far smaller). */
export const MAX_BYTES_FIELD = 16 * 1024;
/**
 * Largest callData of a STARK membership mint op (owner round 8 item 5): the chain's
 * 960 KiB large-input cap (citrate-chain#627). Only admitted for the mint shape (sponsor.ts).
 */
export const MAX_MINT_CALL_DATA_BYTES = 960 * 1024;
/** The chain's caps on a handleOps transaction (citrate-chain#627 tx_size). */
export const MAX_TX_DATA_BYTES = 128 * 1024;
export const MAX_LARGE_TX_DATA_BYTES = 960 * 1024;
/** The chain's bounds on a wrapped mint's other parts (#627); initCode applies to every op. */
export const MAX_INIT_CODE_BYTES = 4 * 1024;
export const MAX_SIGNATURE_BYTES = 16 * 1024;
/** Tok1bVerifyingPaymaster paymasterAndData: 20 + 16 + 16 + 6 + 6 + 1952 + 3309. */
export const TOK1B_PAYMASTER_AND_DATA_BYTES = 5325;

/**
 * Bytes of the single-op `handleOps([op], beneficiary)` calldata the bundler sends for an op
 * with these part sizes (selector, head, array, offset, the 9-word tuple head, 4 padded tails).
 */
export function wholeOpBytes(p: { initCode: number; callData: number; paymasterAndData: number; signature: number }): number {
  const padded = (n: number) => 32 + Math.ceil(n / 32) * 32;
  return 4 + 64 + 32 + 32 + 9 * 32 + padded(p.initCode) + padded(p.callData) + padded(p.paymasterAndData) + padded(p.signature);
}

/** Gas of a transaction, or a top-level eth_call, before any data (EVM intrinsic). */
export const TX_BASE_GAS = 21_000n;
/** Gas per zero / non-zero byte of transaction data (EIP-2028). */
export const ZERO_BYTE_GAS = 4n;
export const NONZERO_BYTE_GAS = 16n;

/**
 * Intrinsic gas of a top-level call carrying `data`. The node charges it inside an eth_call, and
 * the EntryPoint's inner call does not pay it, so a simulation of an inner call with the op's
 * callGasLimit must add it (for a membership mint it is about 10M of the gas).
 */
export function intrinsicGas(data: Hex): bigint {
  let zero = 0n;
  const bytes = BigInt((data.length - 2) / 2);
  for (let i = 2; i < data.length; i += 2) {
    if (data.charCodeAt(i) === 48 && data.charCodeAt(i + 1) === 48) zero += 1n;
  }
  return TX_BASE_GAS + zero * ZERO_BYTE_GAS + (bytes - zero) * NONZERO_BYTE_GAS;
}

/**
 * Gas the account can hand the call it makes: an account forwards at most 63/64 of what it has
 * (and it has at most the op's callGasLimit). The account's own cost before the call is not
 * taken off (it grows with the call's data; no fixed figure is right), so a first-op simulation
 * stays an upper bound, a tighter one.
 */
export function firstOpInnerGas(callGasLimit: bigint): bigint {
  return (callGasLimit * 63n) / 64n;
}

export interface RpcUserOp {
  sender: Address;
  nonce: bigint;
  factory: Address | null;
  factoryData: Hex;
  callData: Hex;
  callGasLimit: bigint;
  verificationGasLimit: bigint;
  preVerificationGas: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}

export interface PackedUserOp {
  sender: Address;
  nonce: bigint;
  initCode: Hex;
  callData: Hex;
  accountGasLimits: Hex;
  preVerificationGas: bigint;
  gasFees: Hex;
  paymasterAndData: Hex;
  signature: Hex;
}

export class UserOpError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UserOpError';
  }
}

const U128 = (1n << 128n) - 1n;
const U256 = (1n << 256n) - 1n;

function quantity(v: unknown, name: string, max: bigint): bigint {
  if (typeof v !== 'string' || !/^0x[0-9a-fA-F]{1,64}$/.test(v)) {
    throw new UserOpError(`${name} must be a 0x hex quantity`);
  }
  const n = BigInt(v);
  if (n > max) throw new UserOpError(`${name} is out of range`);
  return n;
}

function bytes(v: unknown, name: string, max = MAX_BYTES_FIELD): Hex {
  if (v === undefined || v === null) return '0x';
  if (typeof v !== 'string') throw new UserOpError(`${name} must be 0x-prefixed even-length hex`);
  // Size before the regex: never run a pattern over an over-long string.
  if ((v.length - 2) / 2 > max) throw new UserOpError(`${name} is too large`);
  if (!/^0x([0-9a-fA-F]{2})*$/.test(v)) {
    throw new UserOpError(`${name} must be 0x-prefixed even-length hex`);
  }
  return v.toLowerCase() as Hex;
}

function address(v: unknown, name: string): Address {
  if (typeof v !== 'string' || !isAddress(v, { strict: false })) {
    throw new UserOpError(`${name} must be a 20-byte address`);
  }
  return getAddress(v);
}

/** Parse the unpacked v0.7 RPC form. Paymaster fields and the signature are ignored (we set them). */
export function parseRpcUserOp(raw: unknown, opts: { maxCallData?: number } = {}): RpcUserOp {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new UserOpError('userOp must be an object');
  }
  const o = raw as Record<string, unknown>;
  if ('initCode' in o || 'paymasterAndData' in o) {
    throw new UserOpError('use the v0.7 unpacked form (factory/factoryData, paymaster/paymasterData)');
  }
  const hasFactory = o.factory !== undefined && o.factory !== null && o.factory !== '0x';
  const factory = hasFactory ? address(o.factory, 'factory') : null;
  const factoryData = bytes(o.factoryData, 'factoryData');
  if (!hasFactory && factoryData !== '0x') throw new UserOpError('factoryData without factory');
  if (hasFactory && factoryData === '0x') throw new UserOpError('factory without factoryData');
  const op: RpcUserOp = {
    sender: address(o.sender, 'sender'),
    nonce: quantity(o.nonce, 'nonce', U256),
    factory,
    factoryData,
    callData: bytes(o.callData, 'callData', opts.maxCallData ?? MAX_BYTES_FIELD),
    callGasLimit: quantity(o.callGasLimit, 'callGasLimit', U128),
    verificationGasLimit: quantity(o.verificationGasLimit, 'verificationGasLimit', U128),
    preVerificationGas: quantity(o.preVerificationGas, 'preVerificationGas', U256),
    maxFeePerGas: quantity(o.maxFeePerGas, 'maxFeePerGas', U128),
    maxPriorityFeePerGas: quantity(o.maxPriorityFeePerGas, 'maxPriorityFeePerGas', U128),
  };
  if (op.maxPriorityFeePerGas > op.maxFeePerGas) {
    throw new UserOpError('maxPriorityFeePerGas exceeds maxFeePerGas');
  }
  return op;
}

function u128pair(hi: bigint, lo: bigint): Hex {
  return pad(toHex((hi << 128n) | lo), { size: 32 });
}

/** The 52-byte head of paymasterAndData: paymaster | verification gas (16) | postOp gas (16). */
export function paymasterHead(paymaster: Address, pmVerificationGas: bigint, pmPostOpGas: bigint): Hex {
  if (pmVerificationGas > U128 || pmPostOpGas > U128) throw new UserOpError('paymaster gas out of range');
  return concat([
    getAddress(paymaster),
    pad(toHex(pmVerificationGas), { size: 16 }),
    pad(toHex(pmPostOpGas), { size: 16 }),
  ]).toLowerCase() as Hex;
}

/** Pack for the EntryPoint (the signature is irrelevant to the sponsor digest; left empty). */
export function packUserOp(op: RpcUserOp, paymasterAndData: Hex): PackedUserOp {
  return {
    sender: op.sender,
    nonce: op.nonce,
    initCode: op.factory ? (concat([op.factory, op.factoryData]).toLowerCase() as Hex) : '0x',
    callData: op.callData,
    accountGasLimits: u128pair(op.verificationGasLimit, op.callGasLimit),
    preVerificationGas: op.preVerificationGas,
    gasFees: u128pair(op.maxPriorityFeePerGas, op.maxFeePerGas),
    paymasterAndData,
    signature: '0x',
  };
}

/**
 * EntryPoint v0.7 `_getRequiredPrefund`: the most the EntryPoint can take from the
 * paymaster deposit for this op (it is also the `maxCost` the paymaster's cap sees).
 */
export function maxCostWei(op: RpcUserOp, pmVerificationGas: bigint, pmPostOpGas: bigint): bigint {
  const gas =
    op.verificationGasLimit + op.callGasLimit + pmVerificationGas + pmPostOpGas + op.preVerificationGas;
  return gas * op.maxFeePerGas;
}
