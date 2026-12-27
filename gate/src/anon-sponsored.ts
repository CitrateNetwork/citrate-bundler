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
 *  6. sends only (REVIEWER-C3 C3-2): one charge per DISTINCT sponsor approval. The account
 *     signature is not in sponsorDigest, so a seen sponsored op can be resent with junk
 *     signature bytes; such a resend is never charged to the member again, an exact duplicate
 *     is dropped before the bundler, and the resends of one approval are capped. The first
 *     sight of an approval is charged to the per-account limit with exponential lockout, after
 *     1-5, so only a NEW sponsor approval (which an attacker cannot mint for a member) moves
 *     the member's bucket.
 *
 * Estimates (REVIEWER-C3 C3-1) never touch the per-account send bucket: they have their own
 * per-IP limit (with lockout, the caller's own) and a per-(IP, sender) window without lockout.
 * The creation-proof memo (C3-3) is written only for an admitted SEND, with a TTL and a size cap.
 *
 * Read-only lookups (lead decision 2026-12-09): eth_supportedEntryPoints and eth_chainId are
 * keyless; eth_getUserOperationReceipt and eth_getUserOperationByHash are keyless only for the
 * hashes of ops admitted through this path (tracked with a TTL). Every other method, and every
 * op that fails a rule above, still needs a bk_ API key.
 *
 * Why this is safe on a bundler running --unsafe (BUN-B-001): ERC-7562 exists to stop unknown
 * validation code from behaving differently on chain than in simulation. Here every validation
 * entity is known code: the pinned factory, a clone of the pinned PQAccount implementation and
 * our paymaster; the paymaster's deposit spend is bounded by the sponsor's caps and budget.
 */
import { chainRpcPost, type RpcReply } from './chain-rpc.js';
import {
  concat,
  decodeAbiParameters,
  encodeAbiParameters,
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
import { DEFAULT_SIMULATION_GAS_CAP, simulationGas } from './inner-sim.js';
import { hitAnonRate, hitWindow, ipBucket, type AnonLimitsRedis } from './anon-limits.js';

export interface AnonSponsoredConfig {
  /** Pinned block-0 PQAccountFactory (book:contracts.PQAccountFactory). */
  factory: Address;
  /** Pinned PQAccount implementation (the factory's implementation()). */
  implementation: Address;
  accountLimitPerHour: number;
  ipLimitPerMinute: number;
  /** Keyless estimates: own per-IP limit (lockout applies to the caller's IP only). */
  estimateIpLimitPerMinute: number;
  /** Keyless estimates per (caller IP bucket, sender) per minute; never locks out. */
  estimateSenderLimitPerMinute: number;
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
/** Lookups keyless only for hashes this path admitted (lead decision 2026-12-09). */
const TRACKED_READ_METHODS: ReadonlySet<string> = new Set(['eth_getUserOperationReceipt', 'eth_getUserOperationByHash']);
/** How long a keyless-admitted userOpHash stays readable without a key. */
export const OP_HASH_TTL_SEC = 7 * 24 * 3600;
/** Creation-proof memo lifetime, refreshed on use (C3-3). */
export const MEMO_TTL_SEC = 30 * 24 * 3600;
/** Most resends of one sponsor approval with other account signatures (C3-2). */
export const MAX_APPROVAL_RESENDS = 3;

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
  | 'rate_limited_account'
  | 'rate_limited_estimate_ip'
  | 'rate_limited_estimate_sender'
  | 'duplicate_op'
  | 'approval_resend_limit'
  | 'approval_not_charged'
  | 'limiter_unavailable'
  | 'op_hash_not_keyless';

export interface AdmittedSend {
  /** Whole signed operation for deduplication. */
  opKey: Hex;
  /** v0.7 EntryPoint hash for public lookups. The account signature is excluded. */
  userOpHash: Hex;
  /** The bounded, unique attempt index assigned by the approval limiter. */
  attempt: number;
}

export type AnonVerdict =
  | { ok: true; kind: 'deploy' | 'account' | 'read'; sender?: Address; send?: AdmittedSend }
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
  del(key: string): Promise<number>;
}

export interface AnonGateDeps {
  config: AnonSponsoredConfig;
  chainRpcUrl: string;
  paymaster: Address;
  entryPoint: Address;
  redis: AnonRedis;
  now?: () => number;
  /** Upper bound on the gas named on the paymaster check (the gate's simulation cap). */
  simulationGasCap?: bigint;
}

const MEMO_PREFIX = 'bundler:anon:creation:';
const OPHASH_PREFIX = 'bundler:anon:ophash:';
const APPROVAL_PREFIX = 'bundler:anon:approval:';
const OPSEEN_PREFIX = 'bundler:anon:opseen:';
const RESENDS_PREFIX = 'bundler:anon:resends:';

/** Tok1bVerifyingPaymaster.sponsorDigest(op), offline (same layout as sponsor/src/paymaster.ts). */
function sponsorDigestOf(p: ReturnType<typeof packOp>, chainId: bigint, pm: Address): Hex {
  const prefix = `0x${p.paymasterAndData.slice(2, 2 + 2 * 64)}` as Hex;
  return keccak256(
    encodeAbiParameters(
      [
        { type: 'address' },
        { type: 'uint256' },
        { type: 'bytes32' },
        { type: 'bytes32' },
        { type: 'bytes32' },
        { type: 'uint256' },
        { type: 'bytes32' },
        { type: 'bytes32' },
        { type: 'uint256' },
        { type: 'address' },
      ],
      [
        p.sender,
        p.nonce,
        keccak256(p.initCode),
        keccak256(p.callData),
        p.accountGasLimits,
        p.preVerificationGas,
        p.gasFees,
        keccak256(prefix),
        chainId,
        pm,
      ],
    ),
  );
}

// EntryPoint v0.7 getUserOpHash. Use the same packed bytes as validatePaymasterUserOp,
// including the entire paymasterAndData (unlike the sponsor digest), never a caller-supplied
// hash or one returned by the upstream. The account signature is excluded by the protocol.
function entryPointHash(p: ReturnType<typeof packOp>, chainId: bigint, entryPoint: Address): Hex {
  const inner = keccak256(encodeAbiParameters(
    [
      { type: 'address' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'bytes32' },
      { type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'bytes32' },
    ],
    [p.sender, p.nonce, keccak256(p.initCode), keccak256(p.callData),
      p.accountGasLimits, p.preVerificationGas, p.gasFees, keccak256(p.paymasterAndData)],
  ));
  return keccak256(encodeAbiParameters(
    [{ type: 'bytes32' }, { type: 'address' }, { type: 'uint256' }],
    [inner, entryPoint, chainId],
  ));
}

// Attempt zero retains the original Redis key, including previously admitted hashes.
// Other account signatures share an EntryPoint hash. Separate slots let an explicit
// rejection revoke its own grant without touching a concurrent or earlier admission.
function receiptKey(hash: string, attempt: number): string {
  return OPHASH_PREFIX + hash.toLowerCase() + (attempt === 0 ? '' : ':' + attempt);
}

/** Identity of the whole op as the bundler sees it, account signature included. */
function opIdentity(p: ReturnType<typeof packOp>): Hex {
  return keccak256(encodeAbiParameters([{ type: 'tuple', components: PACKED_USER_OP_COMPONENTS }], [p]));
}

export function createAnonGate(deps: AnonGateDeps) {
  const { config, chainRpcUrl, redis } = deps;
  const paymaster = getAddress(deps.paymaster);
  const entryPoint = getAddress(deps.entryPoint);
  const now = deps.now ?? Date.now;
  const simulationGasCap = deps.simulationGasCap ?? DEFAULT_SIMULATION_GAS_CAP;
  /** The factory's implementation is immutable: one good read is enough for the process. */
  let implementationVerified = false;
  let chainIdCache: bigint | null = null;

  async function chainId(): Promise<bigint> {
    if (chainIdCache !== null) return chainIdCache;
    const v = await rpc('eth_chainId', []);
    if (typeof v !== 'string' || !/^0x[0-9a-fA-F]{1,16}$/.test(v)) throw new ChainDown();
    chainIdCache = BigInt(v);
    return chainIdCache;
  }

  async function rpc(method: string, params: unknown[]): Promise<unknown> {
    let body: RpcReply;
    try {
      body = await chainRpcPost(chainRpcUrl, method, params, CHAIN_CALL_TIMEOUT_MS);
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

  async function ethCall(to: Address, data: Hex, from?: Address, gas?: bigint): Promise<Hex> {
    const out = await rpc('eth_call', [{ to, data, ...(from ? { from } : {}), ...(gas !== undefined ? { gas: toHex(gas) } : {}) }, 'latest']);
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
      const key = MEMO_PREFIX + sender.toLowerCase();
      const v = await redis.get(key);
      if (!v) return null;
      await redis.expire(key, MEMO_TTL_SEC);
      return decodeCreateAccount(v as Hex);
    } catch {
      return null;
    }
  }

  /** C3-3: only for an admitted send, bounded in size, with a TTL. */
  async function writeMemo(sender: Address, factoryData: Hex): Promise<void> {
    if ((factoryData.length - 2) / 2 > MAX_PROOF_BYTES) return;
    try {
      await redis.set(MEMO_PREFIX + sender.toLowerCase(), factoryData, 'EX', MEMO_TTL_SEC);
    } catch {
      // Only a convenience: the next op from this account brings its proof again.
    }
  }

  async function verdict(method: string, params: unknown, ip: string, proofHeader: string | undefined): Promise<AnonVerdict> {
    if (TRACKED_READ_METHODS.has(method)) {
      const h = Array.isArray(params) && params.length === 1 ? params[0] : undefined;
      if (typeof h !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(h)) return { ok: false, reason: 'op_hash_not_keyless' };
      try {
        const slots = await Promise.all(Array.from({ length: MAX_APPROVAL_RESENDS + 1 },
          (_, attempt) => redis.get(receiptKey(h, attempt))));
        if (!slots.includes('1')) return { ok: false, reason: 'op_hash_not_keyless' };
      } catch {
        return { ok: false, reason: 'limiter_unavailable' };
      }
      return { ok: true, kind: 'read' };
    }
    if (ANON_READ_METHODS.has(method)) return { ok: true, kind: 'read' };

    const estimate = method === 'eth_estimateUserOperationGas';
    const ipId = ipBucket(ip);
    const ipHit = await hitAnonRate(
      redis,
      estimate ? 'est_ip' : 'ip',
      ipId,
      {
        limit: estimate ? config.estimateIpLimitPerMinute : config.ipLimitPerMinute,
        windowSec: 60,
        backoffBaseSec: config.backoffBaseSec,
        backoffMaxSec: config.backoffMaxSec,
      },
      now(),
    );
    if (!ipHit.ok) {
      return { ok: false, reason: estimate ? 'rate_limited_estimate_ip' : 'rate_limited_ip', retryAfterSec: ipHit.retryAfterSec };
    }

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

    let approval: Hex | null = null;
    let opKey: Hex | null = null;
    let approvalTtl = 60;
    let userOpHash: Hex | null = null;
    let attempt = 0;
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
      if (estimate) {
        const [hashOut, pausedOut] = await Promise.all([
          ethCall(paymaster, encodeFunctionData({ abi: VIEW_ABI, functionName: 'sponsorPkHash' })),
          ethCall(paymaster, encodeFunctionData({ abi: VIEW_ABI, functionName: 'paused' })),
        ]);
        const [onChainHash] = decodeAbiParameters([{ type: 'bytes32' }], hashOut);
        const [paused] = decodeAbiParameters([{ type: 'bool' }], pausedOut);
        if (paused) return { ok: false, reason: 'paymaster_refused', sender };
        if (keccak256(pk).toLowerCase() !== onChainHash.toLowerCase()) return { ok: false, reason: 'sponsor_key_mismatch', sender };
      } else {
        const packed = packOp(op);
        const data = encodeFunctionData({
          abi: PAYMASTER_VALIDATE_ABI,
          functionName: 'validatePaymasterUserOp',
          args: [packed, pad('0x00', { size: 32 }), maxCostWei(op)],
        });
        // The gas is named: the node charges this call's own data (a STARK mint's ~620 KB) before
        // any code runs, and its default for an unnamed gas (1M) is below that.
        const out = await ethCall(paymaster, data, entryPoint, simulationGas(op.pmVerificationGasLimit, data, simulationGasCap));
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
        const network = await chainId();
        approval = sponsorDigestOf(packed, network, paymaster);
        userOpHash = entryPointHash(packed, network, entryPoint);
        opKey = opIdentity(packed);
        // Keep the dedupe records until the sponsorship can no longer validate (+1 min), bounded.
        const left = validUntil === 0n ? 86_400n : validUntil - t + 60n;
        approvalTtl = Number(left < 60n ? 60n : left > 86_400n ? 86_400n : left);
      }
    } catch (e) {
      if (e instanceof ChainRevert) return { ok: false, reason: 'paymaster_refused', sender };
      return { ok: false, reason: 'chain_unavailable', sender };
    }

    const kind = op.factory !== null ? 'deploy' : 'account';
    if (estimate) {
      // C3-1: never the member's send bucket, never a lockout; scoped to the caller's IP bucket.
      const w = await hitWindow(redis, 'est_sender', `${ipId}:${sender.toLowerCase()}`, config.estimateSenderLimitPerMinute, 60, now());
      if (!w.ok) {
        return {
          ok: false,
          reason: w.reason === 'limiter_unavailable' ? 'limiter_unavailable' : 'rate_limited_estimate_sender',
          sender,
          retryAfterSec: w.retryAfterSec,
        };
      }
      return { ok: true, kind, sender };
    }

    // C3-2: charge per distinct sponsor approval; drop exact duplicates; cap resends.
    // REVIEWER-C3 on #25: each first-sight decision is one atomic SET NX, and an approval moves
    // pending -> charged | refused; it is never deleted. Only a CHARGED approval may have uncharged
    // resends (other account signatures); a pending or refused one refuses every other copy for the
    // window, so concurrent copies can never get past the per-account limit.
    if (approval === null || opKey === null || userOpHash === null) return { ok: false, reason: 'chain_unavailable', sender };
    const opSeenKey = OPSEEN_PREFIX + opKey;
    const approvalKey = APPROVAL_PREFIX + approval;
    try {
      if ((await redis.set(opSeenKey, '1', 'EX', approvalTtl, 'NX')) !== 'OK') return { ok: false, reason: 'duplicate_op', sender };
      const firstSight = (await redis.set(approvalKey, 'pending', 'EX', approvalTtl, 'NX')) === 'OK';
      if (firstSight) {
        const acct = await hitAnonRate(
          redis,
          'account',
          sender.toLowerCase(),
          { limit: config.accountLimitPerHour, windowSec: 3600, backoffBaseSec: config.backoffBaseSec, backoffMaxSec: config.backoffMaxSec },
          now(),
        );
        await redis.set(approvalKey, acct.ok ? 'charged' : 'refused', 'EX', approvalTtl, 'XX');
        if (!acct.ok) return { ok: false, reason: 'rate_limited_account', sender, retryAfterSec: acct.retryAfterSec };
      } else {
        if ((await redis.get(approvalKey)) !== 'charged') return { ok: false, reason: 'approval_not_charged', sender };
        const resends = await redis.incr(RESENDS_PREFIX + approval);
        if (resends === 1) await redis.expire(RESENDS_PREFIX + approval, approvalTtl);
        if (resends > MAX_APPROVAL_RESENDS) return { ok: false, reason: 'approval_resend_limit', sender };
        attempt = resends;
      }
    } catch {
      return { ok: false, reason: 'limiter_unavailable', sender };
    }

    if (op.factory !== null) await writeMemo(sender, op.factoryData);
    else if (proofData !== null) await writeMemo(sender, proofData);
    return { ok: true, kind, sender, send: { opKey, userOpHash, attempt } };
  }

  /** The bundler refused the op: the same bytes may be sent again (the approval stays charged). */
  async function release(opKey: string): Promise<void> {
    try {
      await redis.del(OPSEEN_PREFIX + opKey);
    } catch {
      // The op stays a duplicate until its TTL: fail safe.
    }
  }

  // Commit the keyless admission before crossing the upstream boundary, after all
  // checks. Uncertain delivery (including a gate restart) must retain both records.
  // NX prevents us from taking ownership of an existing or legacy admission.
  async function reserveLookup(send: AdmittedSend): Promise<boolean> {
    try {
      return await redis.set(receiptKey(send.userOpHash, send.attempt), '1', 'EX', OP_HASH_TTL_SEC, 'NX') === 'OK';
    } catch {
      return false;
    }
  }

  async function refused(send: AdmittedSend): Promise<boolean> {
    try {
      await redis.del(receiptKey(send.userOpHash, send.attempt));
      await release(send.opKey);
      return true;
    } catch {
      // Keep duplicate protection if cleanup failed. The marker expires with its TTL.
      return false;
    }
  }

  return { verdict, release, reserveLookup, refused };
}

export type AnonGate = ReturnType<typeof createAnonGate>;
