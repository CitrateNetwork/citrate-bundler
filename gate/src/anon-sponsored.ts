/**
 * Anonymous admission for SPONSORED UserOps of block-0-factory PQAccounts
 * (owner decision 2026-12-09T20:09Z, lane BUNDLER-GATE).
 *
 * A caller with no API key is admitted only when ALL of these hold, every one decided from chain
 * state or by arithmetic over the op, never from what the client claims; any doubt refuses:
 *
 *  1. per-IP anonymous limit with exponential lockout (before any chain work);
 *  2. the op names OUR entry point and OUR Tok1bVerifyingPaymaster, with the exact paymasterData
 *     length (validity window, ML-DSA-65 sponsor key and signature);
 *  3. the PINNED factory's on-chain `implementation()` is the PINNED implementation;
 *  4. the sender is a block-0-factory PQAccount (account-origin.ts, the sponsor's own rule):
 *     - first-op deploy: factory == pinned factory, factoryData is exactly createAccount(cfg,
 *       userSalt), CREATE2(factory, salt, clone(IMPL)) == sender, no code at sender yet;
 *     - deployed account: a creation proof (cfg, userSalt) whose CREATE2 address is the sender,
 *       and the code at the sender is the clone runtime of IMPL. The proof comes from the
 *       `x-citrate-pq-account-creation` header or from the gate's own memo of an earlier proof it
 *       verified (a CREATE2 match is a fact about the address, true forever, and is re-checked
 *       every time it is used);
 *  5. the sponsor rules approved THIS op: eth_sendUserOperation asks the paymaster itself, by
 *     eth_call `validatePaymasterUserOp(op, 0, maxCost)` from the EntryPoint, which checks the
 *     pause flag, the length, maxCost against maxCostPerOp, keccak(pk) == sponsorPkHash and the
 *     ML-DSA-65 signature (precompile 0x0123) over sponsorDigest(op); the signature-failed bit
 *     must be clear and the validity window must be open at the latest block's time. The
 *     sponsor service signs only after its allow-list, caps, budget and per-account limits pass,
 *     so a valid signature IS the sponsor rules' approval of this exact op.
 *     eth_estimateUserOperationGas carries the ERC-7677 stub (zero signature), so for it the
 *     embedded key must be the on-chain sponsor key and the paymaster must not be paused;
 *  6. per-account (sender) limit with exponential lockout, counted only for ops that passed 1-5,
 *     so nobody can lock a member out with junk ops naming the member's address.
 *
 * Read-only lookups a member wallet needs (receipts, op by hash, entry points, chain id) are
 * admitted anonymously under the gate's general per-IP limit. Every other method, and every op
 * that fails a rule above, still needs a bk_ API key.
 *
 * Why this is safe on a bundler running --unsafe (BUN-B-001): ERC-7562 exists to stop unknown
 * validation code from behaving differently on chain than in simulation. Here every validation
 * entity is known code: the pinned factory, a clone of the pinned PQAccount implementation and
 * our paymaster; the paymaster's deposit spend is bounded by the sponsor's caps and budget.
 */
import {
  concat,
  decodeAbiParameters,
  encodeFunctionData,
  getAddress,
  isAddress,
  isAddressEqual,
  keccak256,
  pad,
  toHex,
  type Address,
  type Hex,
} from 'viem';

import { checkAccountOrigin, decodeCreateAccount, type AccountCreation, type OriginRefusal } from './account-origin.js';
import { hitAnonRate, type AnonLimitsRedis } from './anon-limits.js';

export interface AnonSponsoredConfig {
  /** Pinned block-0 PQAccountFactory (book:contracts.PQAccountFactory). */
  factory: Address;
  /** Pinned PQAccount implementation (the factory's implementation()). */
  implementation: Address;
  accountLimitPerHour: number;
  ipLimitPerMinute: number;
  backoffBaseSec: number;
  backoffMaxSec: number;
}

/** Methods carrying a UserOp that may be admitted anonymously. */
export const ANON_OP_METHODS: ReadonlySet<string> = new Set(['eth_sendUserOperation', 'eth_estimateUserOperationGas']);
/** Read-only lookups a member wallet needs around a sponsored op. */
export const ANON_READ_METHODS: ReadonlySet<string> = new Set([
  'eth_getUserOperationReceipt',
  'eth_getUserOperationByHash',
  'eth_supportedEntryPoints',
  'eth_chainId',
]);

export const CREATION_HEADER = 'x-citrate-pq-account-creation';
/** Tok1bVerifyingPaymaster paymasterData after the 52-byte head: window 12 + pk 1952 + sig 3309. */
const PM_DATA_BYTES = 12 + 1952 + 3309;
const PK_BYTES = 1952;
const MAX_PROOF_BYTES = 16 * 1024;
const CHAIN_CALL_TIMEOUT_MS = 5_000;
const U48 = (1n << 48n) - 1n;
const U128 = (1n << 128n) - 1n;
const U256 = (1n << 256n) - 1n;
const SIG_FAILED_MASK = (1n << 160n) - 1n;

export type AnonRefusal =
  | OriginRefusal
  | 'entry_point_not_ours'
  | 'malformed_op'
  | 'not_sponsored'
  | 'creation_proof_malformed'
  | 'factory_implementation_mismatch'
  | 'sponsor_key_mismatch'
  | 'sponsor_signature_invalid'
  | 'sponsorship_window_closed'
  | 'sponsorship_not_yet_valid'
  | 'paymaster_refused'
  | 'chain_unavailable'
  | 'rate_limited_ip'
  | 'rate_limited_account';

export type AnonVerdict =
  | { ok: true; kind: 'deploy' | 'account' | 'read'; sender?: Address }
  | { ok: false; reason: AnonRefusal; sender?: string; retryAfterSec?: number };

export const PACKED_USER_OP_COMPONENTS = [
  { name: 'sender', type: 'address' },
  { name: 'nonce', type: 'uint256' },
  { name: 'initCode', type: 'bytes' },
  { name: 'callData', type: 'bytes' },
  { name: 'accountGasLimits', type: 'bytes32' },
  { name: 'preVerificationGas', type: 'uint256' },
  { name: 'gasFees', type: 'bytes32' },
  { name: 'paymasterAndData', type: 'bytes' },
  { name: 'signature', type: 'bytes' },
] as const;

export const PAYMASTER_VALIDATE_ABI = [
  {
    type: 'function',
    name: 'validatePaymasterUserOp',
    stateMutability: 'view',
    inputs: [
      { name: 'op', type: 'tuple', components: PACKED_USER_OP_COMPONENTS },
      { name: 'userOpHash', type: 'bytes32' },
      { name: 'maxCost', type: 'uint256' },
    ],
    outputs: [
      { name: 'context', type: 'bytes' },
      { name: 'validationData', type: 'uint256' },
    ],
  },
] as const;

const VIEW_ABI = [
  { type: 'function', name: 'implementation', stateMutability: 'view', inputs: [], outputs: [{ type: 'address' }] },
  { type: 'function', name: 'sponsorPkHash', stateMutability: 'view', inputs: [], outputs: [{ type: 'bytes32' }] },
  { type: 'function', name: 'paused', stateMutability: 'view', inputs: [], outputs: [{ type: 'bool' }] },
] as const;

interface AnonOp {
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
  paymaster: Address | null;
  pmVerificationGasLimit: bigint;
  pmPostOpGasLimit: bigint;
  paymasterData: Hex;
  signature: Hex;
}

class Malformed extends Error {}

function quantity(v: unknown, max: bigint): bigint {
  if (typeof v !== 'string' || !/^0x[0-9a-fA-F]{1,64}$/.test(v)) throw new Malformed();
  const n = BigInt(v);
  if (n > max) throw new Malformed();
  return n;
}

function bytes(v: unknown): Hex {
  if (v === undefined || v === null) return '0x';
  if (typeof v !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(v)) throw new Malformed();
  return v.toLowerCase() as Hex;
}

function address(v: unknown): Address {
  if (typeof v !== 'string' || !isAddress(v, { strict: false })) throw new Malformed();
  return getAddress(v);
}

/** Strict parse of the v0.7 unpacked RPC form, paymaster fields and signature included. */
function parseOp(raw: unknown): AnonOp {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) throw new Malformed();
  const o = raw as Record<string, unknown>;
  if ('initCode' in o || 'paymasterAndData' in o) throw new Malformed();
  const present = (v: unknown) => v !== undefined && v !== null && v !== '0x';
  const factory = present(o.factory) ? address(o.factory) : null;
  const factoryData = bytes(o.factoryData);
  if ((factory === null) !== (factoryData === '0x')) throw new Malformed();
  const paymaster = present(o.paymaster) ? address(o.paymaster) : null;
  return {
    sender: address(o.sender),
    nonce: quantity(o.nonce, U256),
    factory,
    factoryData,
    callData: bytes(o.callData),
    callGasLimit: quantity(o.callGasLimit, U128),
    verificationGasLimit: quantity(o.verificationGasLimit, U128),
    preVerificationGas: quantity(o.preVerificationGas, U256),
    maxFeePerGas: quantity(o.maxFeePerGas, U128),
    maxPriorityFeePerGas: quantity(o.maxPriorityFeePerGas, U128),
    paymaster,
    pmVerificationGasLimit: paymaster ? quantity(o.paymasterVerificationGasLimit, U128) : 0n,
    pmPostOpGasLimit: paymaster ? quantity(o.paymasterPostOpGasLimit, U128) : 0n,
    paymasterData: bytes(o.paymasterData),
    signature: bytes(o.signature),
  };
}

const u128pair = (hi: bigint, lo: bigint): Hex => pad(toHex((hi << 128n) | lo), { size: 32 });

function packOp(op: AnonOp) {
  return {
    sender: op.sender,
    nonce: op.nonce,
    initCode: op.factory ? (concat([op.factory, op.factoryData]) as Hex) : ('0x' as Hex),
    callData: op.callData,
    accountGasLimits: u128pair(op.verificationGasLimit, op.callGasLimit),
    preVerificationGas: op.preVerificationGas,
    gasFees: u128pair(op.maxPriorityFeePerGas, op.maxFeePerGas),
    paymasterAndData: concat([
      op.paymaster as Address,
      pad(toHex(op.pmVerificationGasLimit), { size: 16 }),
      pad(toHex(op.pmPostOpGasLimit), { size: 16 }),
      op.paymasterData,
    ]),
    signature: op.signature,
  };
}

/** EntryPoint v0.7 `_getRequiredPrefund`: the maxCost the paymaster's cap sees. */
function maxCostWei(op: AnonOp): bigint {
  return (
    (op.verificationGasLimit + op.callGasLimit + op.pmVerificationGasLimit + op.pmPostOpGasLimit + op.preVerificationGas) *
    op.maxFeePerGas
  );
}

class ChainRevert extends Error {}
class ChainDown extends Error {}

export interface AnonRedis extends AnonLimitsRedis {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, ...args: unknown[]): Promise<unknown>;
}

export interface AnonGateDeps {
  config: AnonSponsoredConfig;
  chainRpcUrl: string;
  paymaster: Address;
  entryPoint: Address;
  redis: AnonRedis;
  now?: () => number;
}

const MEMO_PREFIX = 'bundler:anon:creation:';

export function createAnonGate(deps: AnonGateDeps) {
  const { config, chainRpcUrl, redis } = deps;
  const paymaster = getAddress(deps.paymaster);
  const entryPoint = getAddress(deps.entryPoint);
  const now = deps.now ?? Date.now;
  /** The factory's implementation is immutable: one good read is enough for the process. */
  let implementationVerified = false;

  async function rpc(method: string, params: unknown[]): Promise<unknown> {
    let body: { result?: unknown; error?: { message?: string } };
    try {
      const res = await fetch(chainRpcUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
        signal: AbortSignal.timeout(CHAIN_CALL_TIMEOUT_MS),
      });
      body = (await res.json()) as typeof body;
    } catch {
      throw new ChainDown();
    }
    if (body.error) {
      const msg = String(body.error.message ?? '');
      if (method === 'eth_call' && /revert/i.test(msg)) throw new ChainRevert(msg);
      throw new ChainDown();
    }
    return body.result;
  }

  async function ethCall(to: Address, data: Hex, from?: Address): Promise<Hex> {
    const out = await rpc('eth_call', [{ to, data, ...(from ? { from } : {}) }, 'latest']);
    if (typeof out !== 'string' || !/^0x([0-9a-fA-F]{2})+$/.test(out)) throw new ChainDown();
    return out as Hex;
  }

  async function getCode(a: Address): Promise<Hex> {
    const v = await rpc('eth_getCode', [a, 'latest']);
    if (typeof v !== 'string' || !/^0x[0-9a-fA-F]*$/.test(v)) throw new ChainDown();
    return v.toLowerCase() as Hex;
  }

  async function latestTimestamp(): Promise<bigint> {
    const b = (await rpc('eth_getBlockByNumber', ['latest', false])) as { timestamp?: unknown } | null;
    if (!b || typeof b.timestamp !== 'string' || !/^0x[0-9a-fA-F]{1,16}$/.test(b.timestamp)) throw new ChainDown();
    return BigInt(b.timestamp);
  }

  async function readMemo(sender: Address): Promise<AccountCreation | null> {
    try {
      const v = await redis.get(MEMO_PREFIX + sender.toLowerCase());
      return v ? decodeCreateAccount(v as Hex) : null;
    } catch {
      return null;
    }
  }

  async function writeMemo(sender: Address, factoryData: Hex): Promise<void> {
    try {
      await redis.set(MEMO_PREFIX + sender.toLowerCase(), factoryData);
    } catch {
      // Only a convenience: the next op from this account brings its proof again.
    }
  }

  async function verdict(method: string, params: unknown, ip: string, proofHeader: string | undefined): Promise<AnonVerdict> {
    if (ANON_READ_METHODS.has(method)) return { ok: true, kind: 'read' };

    const ipHit = await hitAnonRate(
      redis,
      'ip',
      ip,
      { limit: config.ipLimitPerMinute, windowSec: 60, backoffBaseSec: config.backoffBaseSec, backoffMaxSec: config.backoffMaxSec },
      now(),
    );
    if (!ipHit.ok) return { ok: false, reason: 'rate_limited_ip', retryAfterSec: ipHit.retryAfterSec };

    if (!Array.isArray(params) || params.length < 2) return { ok: false, reason: 'malformed_op' };
    const ep = params[1];
    if (typeof ep !== 'string' || !isAddress(ep, { strict: false }) || !isAddressEqual(ep as Address, entryPoint)) {
      return { ok: false, reason: 'entry_point_not_ours' };
    }
    let op: AnonOp;
    try {
      op = parseOp(params[0]);
    } catch {
      return { ok: false, reason: 'malformed_op' };
    }
    const sender = op.sender;
    if (!op.paymaster || !isAddressEqual(op.paymaster, paymaster) || (op.paymasterData.length - 2) / 2 !== PM_DATA_BYTES) {
      return { ok: false, reason: 'not_sponsored', sender };
    }

    let proof: AccountCreation | null = null;
    let proofData: Hex | null = null;
    if (proofHeader !== undefined) {
      const h = proofHeader.trim();
      if (h.length > 2 + 2 * MAX_PROOF_BYTES || !/^0x([0-9a-fA-F]{2})+$/.test(h)) {
        return { ok: false, reason: 'creation_proof_malformed', sender };
      }
      proof = decodeCreateAccount(h as Hex);
      if (!proof) return { ok: false, reason: 'creation_proof_malformed', sender };
      proofData = h.toLowerCase() as Hex;
    }

    try {
      if (!implementationVerified) {
        const out = await ethCall(config.factory, encodeFunctionData({ abi: VIEW_ABI, functionName: 'implementation' }));
        const [impl] = decodeAbiParameters([{ type: 'address' }], out);
        if (!isAddressEqual(impl, config.implementation)) return { ok: false, reason: 'factory_implementation_mismatch', sender };
        implementationVerified = true;
      }

      const creation = op.factory !== null ? null : (proof ?? (await readMemo(sender)));
      const origin = await checkAccountOrigin(
        { factory: config.factory, implementation: config.implementation, getCode },
        { sender, factory: op.factory, factoryData: op.factoryData },
        creation,
      );
      if (origin) return { ok: false, reason: origin, sender };

      const pk = `0x${op.paymasterData.slice(2 + 24, 2 + 24 + 2 * PK_BYTES)}` as Hex;
      if (method === 'eth_estimateUserOperationGas') {
        const [hashOut, pausedOut] = await Promise.all([
          ethCall(paymaster, encodeFunctionData({ abi: VIEW_ABI, functionName: 'sponsorPkHash' })),
          ethCall(paymaster, encodeFunctionData({ abi: VIEW_ABI, functionName: 'paused' })),
        ]);
        const [onChainHash] = decodeAbiParameters([{ type: 'bytes32' }], hashOut);
        const [paused] = decodeAbiParameters([{ type: 'bool' }], pausedOut);
        if (paused) return { ok: false, reason: 'paymaster_refused', sender };
        if (keccak256(pk).toLowerCase() !== onChainHash.toLowerCase()) return { ok: false, reason: 'sponsor_key_mismatch', sender };
      } else {
        const data = encodeFunctionData({
          abi: PAYMASTER_VALIDATE_ABI,
          functionName: 'validatePaymasterUserOp',
          args: [packOp(op), pad('0x00', { size: 32 }), maxCostWei(op)],
        });
        const out = await ethCall(paymaster, data, entryPoint);
        const [, validationData] = decodeAbiParameters(
          [{ type: 'bytes' }, { type: 'uint256' }],
          out,
        );
        if ((validationData & SIG_FAILED_MASK) !== 0n) return { ok: false, reason: 'sponsor_signature_invalid', sender };
        const validUntil = (validationData >> 160n) & U48;
        const validAfter = (validationData >> 208n) & U48;
        const t = await latestTimestamp();
        if (validUntil !== 0n && t >= validUntil) return { ok: false, reason: 'sponsorship_window_closed', sender };
        if (t < validAfter) return { ok: false, reason: 'sponsorship_not_yet_valid', sender };
      }
    } catch (e) {
      if (e instanceof ChainRevert) return { ok: false, reason: 'paymaster_refused', sender };
      return { ok: false, reason: 'chain_unavailable', sender };
    }

    const acct = await hitAnonRate(
      redis,
      'account',
      sender.toLowerCase(),
      { limit: config.accountLimitPerHour, windowSec: 3600, backoffBaseSec: config.backoffBaseSec, backoffMaxSec: config.backoffMaxSec },
      now(),
    );
    if (!acct.ok) return { ok: false, reason: 'rate_limited_account', sender, retryAfterSec: acct.retryAfterSec };

    if (op.factory !== null) await writeMemo(sender, op.factoryData);
    else if (proofData !== null) await writeMemo(sender, proofData);
    return { ok: true, kind: op.factory !== null ? 'deploy' : 'account', sender };
  }

  return { verdict };
}

export type AnonGate = ReturnType<typeof createAnonGate>;
