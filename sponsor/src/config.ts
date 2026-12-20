/**
 * Sponsorship service configuration. Fail closed: any missing or malformed value refuses the
 * boot, in every environment (there is no "dev mode" that signs with a partial policy).
 *
 * Amounts are SALT in wei (18 decimals) and come only from here (supply-scale rule
 * 2026-11-30: one place per amount; nothing is hard-coded in the policy code).
 *
 * The sponsor key is a FILE path (PAYMASTER_SPONSOR_SEED_FILE), never a value in env.
 */
import { getAddress, isAddress, type Address } from 'viem';

import { parseAllowRules, type AllowRule } from './calldata-policy.js';

/** MemberSBTv2.mintByAttestor(address,bytes32). */
export const MINT_BY_ATTESTOR_SELECTOR = '0xcf0c16a7';
/**
 * Gas one attestor mint op may need, before the paymaster's own: 1.5M call gas (anvil with the
 * real contracts measured ~1.2-1.5M, citrate-identity#87) + 1M account verification (ML-DSA-65
 * through 0x0123 + the EIP-191 co-signature) + 100k pre-verification.
 */
export const ATTESTOR_MIN_OP_GAS = 1_500_000n + 1_000_000n + 100_000n;

/** The attestor PQAccount's sponsorship profile (lead decision 2026-12-09T12:39:58Z (3)). */
export interface AttestorProfile {
  account: Address;
  limitPerHour: number;
  maxCostPerOpWei: bigint;
  maxFeePerGasWei: bigint;
}
import { DEFAULT_READ_CALL_GAS, isPrivateHost, type PqTlsMode } from './chain.js';

/**
 * Mint gas numbers (one place; the same numbers are in the gate, the bundler entrypoint and
 * DEPLOY.md "Mint gas settings"). The node refuses a transaction above BLOCK_GAS_CEILING, the
 * bundler sends one handleOps of at most 29M, so one sponsored op may carry at most 28M.
 */
export const BLOCK_GAS_CEILING = 30_000_000;
export const DEFAULT_MAX_OP_GAS = 28_000_000;
/** The bundler's maxBundleGas (BUNDLER_MAX_BUNDLE_GAS; compose hands it over as SPONSOR_BUNDLE_GAS_LIMIT). */
export const DEFAULT_BUNDLE_GAS_LIMIT = 29_000_000;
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
/** Paymaster verification gas of an ordinary op, and of a membership mint (its ~630 KB callData is hashed by the paymaster). */
export const DEFAULT_PM_VERIFICATION_GAS = 150_000;
export const DEFAULT_PM_VERIFICATION_GAS_MINT = 1_250_000;
export const MIN_PM_VERIFICATION_GAS = 50_000;
export const MAX_PM_VERIFICATION_GAS = 2_000_000;
import { MEMBER_MINT_SELECTOR, MEMBER_REPROVE_SELECTOR } from './kyc-check.js';
import { parseActivationHeight } from './reprove-activation.js';

export interface SponsorConfig {
  production: boolean;
  port: number;
  chainId: bigint;
  rpcUrl: string;
  rpcTls: PqTlsMode;
  rpcAllowPlaintextLocal: boolean;
  paymaster: Address;
  entryPoint: Address;
  factory: Address;
  implementation: Address;
  seedFile: string;
  allowRules: AllowRule[];
  dailyBudgetWei: bigint;
  depositFloorWei: bigint;
  maxCostPerOpWei: bigint;
  /** SPONSOR_PM_VERIFICATION_GAS: paymaster verification gas of every op but a membership mint. */
  pmVerificationGas: bigint;
  /**
   * SPONSOR_PM_VERIFICATION_GAS_MINT: paymaster verification gas of a membership mint
   * (execute(SPONSOR_MINT_CONTRACT, 0, mint(...))). The paymaster hashes the op's whole callData,
   * so a mint needs far more than an ordinary op; never below pmVerificationGas.
   */
  pmVerificationGasMint: bigint;
  pmPostOpGas: bigint;
  /** SPONSOR_READ_CALL_GAS: gas named on every eth_call (at most the node's RPC gas cap). */
  readCallGas: bigint;
  validitySec: number;
  /** Optional: refuse to sign when the chain clock is further than this from the host clock. */
  maxChainClockDriftSec: number | null;
  redisUrl: string;
  trustedProxies: string[];
  accountLimitPerHour: number;
  ipLimitPerMinute: number;
  backoffBaseSec: number;
  backoffMaxSec: number;
  stateCacheMs: number;
  /** MemberSBTv2 (SPONSOR_MINT_CONTRACT): the only target whose mint callData may exceed 16 KiB. */
  mintContract: Address | null;
  /**
   * Owner decision 2026-12-09: identity's GET /membership/kyc-status (kyc-check.ts) and the FILE
   * holding the sponsor's service secret for it. Required when any rule allows member mints.
   */
  kycStatusUrl: string | null;
  kycSecretFile: string | null;
  /**
   * SPONSOR_MAX_OP_GAS (STARK-SOAK F5): the most total gas (verification + call +
   * preVerification + paymaster gas) one sponsored op may carry. Default DEFAULT_MAX_OP_GAS (28M,
   * lead 2026-12-14): a membership mint is declared at about 25M; the bundler's handleOps limit is
   * 29M and the block ceiling 30M (one capped op plus the handleOps overhead fits).
   */
  maxOpGas: bigint;
  /** SPONSOR_BUNDLE_GAS_LIMIT: the bundler's maxBundleGas; the per-op cap may not be above it. */
  bundleGasLimit: bigint;
  /** Set only with SPONSOR_ATTESTOR_ACCOUNT; its own limit and cap, everyone else the global ones. */
  attestor: AttestorProfile | null;
  /**
   * SPONSOR_REPROVE_ACTIVATION_HEIGHT: the chain's TOK1B height from which a wrapped
   * MemberSBTv2.reprove may be as large as a mint (citrate-chain
   * hardening::TOK1B_MEMBERSHIP_REPROVE_HEIGHT). Null (unset): never. Active once the next block
   * is at or above it, as the node's mempool admits it.
   */
  reproveActivationHeight: bigint | null;
}

export type SponsorEnv = Record<string, string | undefined>;

export function loadConfig(env: SponsorEnv): SponsorConfig {
  const errors: string[] = [];
  const production = env.NODE_ENV === 'production' || env.CITRATE_ENV === 'production';

  const str = (k: string): string => {
    const v = (env[k] ?? '').trim();
    if (!v) errors.push(`${k} is required`);
    return v;
  };
  const addr = (k: string): Address => {
    const v = str(k);
    if (v && !isAddress(v, { strict: false })) errors.push(`${k} must be a 20-byte 0x address`);
    if (/^0x0{40}$/i.test(v)) errors.push(`${k} must not be the zero address`);
    return (v && isAddress(v, { strict: false }) ? getAddress(v) : '0x0000000000000000000000000000000000000000') as Address;
  };
  const wei = (k: string): bigint => {
    const v = str(k);
    if (v && !/^[0-9]{1,40}$/.test(v)) {
      errors.push(`${k} must be a decimal amount in wei`);
      return 0n;
    }
    const n = v ? BigInt(v) : 0n;
    if (v && n === 0n) errors.push(`${k} must be greater than zero`);
    return n;
  };
  const int = (k: string, dflt: number, min: number, max: number): number => {
    const raw = (env[k] ?? '').trim();
    if (!raw) return dflt;
    if (!/^[0-9]+$/.test(raw) || Number(raw) < min || Number(raw) > max) {
      errors.push(`${k} must be an integer in [${min}, ${max}]`);
      return dflt;
    }
    return Number(raw);
  };
  const bool = (k: string): boolean => {
    const raw = (env[k] ?? '').trim();
    if (raw && raw !== 'true' && raw !== 'false') errors.push(`${k} must be true or false`);
    return raw === 'true';
  };

  const reproveHeight = (): bigint | null => {
    // The old operator switch (never deployed) is refused: the chain height decides.
    if ((env.SPONSOR_LARGE_REPROVE ?? '').trim() !== '') {
      errors.push('SPONSOR_LARGE_REPROVE is replaced by SPONSOR_REPROVE_ACTIVATION_HEIGHT (the chain height from which a wrapped reprove is large)');
    }
    try {
      return parseActivationHeight(env.SPONSOR_REPROVE_ACTIVATION_HEIGHT, 'SPONSOR_REPROVE_ACTIVATION_HEIGHT') ?? null;
    } catch (e) {
      errors.push((e as Error).message);
      return null;
    }
  };

  const chainIdRaw = str('PAYMASTER_CHAIN_ID');
  if (chainIdRaw && !/^[1-9][0-9]{0,18}$/.test(chainIdRaw)) errors.push('PAYMASTER_CHAIN_ID must be a positive integer');
  const tlsRaw = (env.PAYMASTER_RPC_TLS ?? 'required').trim();
  if (tlsRaw !== 'required' && tlsRaw !== 'preferred') errors.push('PAYMASTER_RPC_TLS must be required or preferred');
  const rpcAllowPlaintextLocal = bool('PAYMASTER_RPC_ALLOW_PLAINTEXT_LOCAL');
  if (production && tlsRaw !== 'required') errors.push('PAYMASTER_RPC_TLS must be required in production');
  if (production && rpcAllowPlaintextLocal) errors.push('PAYMASTER_RPC_ALLOW_PLAINTEXT_LOCAL is refused in production');
  const rpcUrl = str('PAYMASTER_RPC_URL');

  let allowRules: AllowRule[] = [];
  const rulesRaw = str('SPONSOR_ALLOW_RULES');
  if (rulesRaw) {
    try {
      allowRules = parseAllowRules(rulesRaw);
    } catch (e) {
      errors.push((e as Error).message);
    }
  }

  const cfg: SponsorConfig = {
    production,
    port: int('SPONSOR_PORT', 3002, 1, 65535),
    chainId: chainIdRaw && /^[1-9][0-9]{0,18}$/.test(chainIdRaw) ? BigInt(chainIdRaw) : 0n,
    rpcUrl,
    rpcTls: tlsRaw === 'preferred' ? 'preferred' : 'required',
    rpcAllowPlaintextLocal,
    paymaster: addr('PAYMASTER_ADDRESS'),
    entryPoint: addr('PAYMASTER_ENTRY_POINT'),
    factory: addr('PQ_ACCOUNT_FACTORY'),
    implementation: addr('PQ_ACCOUNT_IMPLEMENTATION'),
    seedFile: str('PAYMASTER_SPONSOR_SEED_FILE'),
    allowRules,
    dailyBudgetWei: wei('SPONSOR_DAILY_BUDGET_WEI'),
    depositFloorWei: wei('SPONSOR_DEPOSIT_FLOOR_WEI'),
    maxCostPerOpWei: wei('SPONSOR_MAX_COST_PER_OP_WEI'),
    pmVerificationGas: BigInt(int('SPONSOR_PM_VERIFICATION_GAS', DEFAULT_PM_VERIFICATION_GAS, MIN_PM_VERIFICATION_GAS, MAX_PM_VERIFICATION_GAS)),
    pmVerificationGasMint: BigInt(
      int('SPONSOR_PM_VERIFICATION_GAS_MINT', DEFAULT_PM_VERIFICATION_GAS_MINT, MIN_PM_VERIFICATION_GAS, MAX_PM_VERIFICATION_GAS),
    ),
    readCallGas: BigInt(int('SPONSOR_READ_CALL_GAS', Number(DEFAULT_READ_CALL_GAS), 1_000_000, Number(DEFAULT_READ_CALL_GAS))),
    pmPostOpGas: BigInt(int('SPONSOR_PM_POSTOP_GAS', 0, 0, 1_000_000)),
    validitySec: int('SPONSOR_VALIDITY_SEC', 600, 60, 3600),
    maxChainClockDriftSec: (env.SPONSOR_MAX_CHAIN_CLOCK_DRIFT_SEC ?? '').trim()
      ? int('SPONSOR_MAX_CHAIN_CLOCK_DRIFT_SEC', 0, 1, 30 * 86_400)
      : null,
    redisUrl: str('SPONSOR_REDIS_URL'),
    trustedProxies: (env.SPONSOR_TRUSTED_PROXIES ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    accountLimitPerHour: int('SPONSOR_ACCOUNT_LIMIT_PER_HOUR', 10, 1, 10_000),
    ipLimitPerMinute: int('SPONSOR_IP_LIMIT_PER_MINUTE', 30, 1, 10_000),
    backoffBaseSec: int('SPONSOR_BACKOFF_BASE_SEC', 60, 1, 86_400),
    backoffMaxSec: int('SPONSOR_BACKOFF_MAX_SEC', 86_400, 1, 7 * 86_400),
    stateCacheMs: int('SPONSOR_STATE_CACHE_MS', 15_000, 0, 300_000),
    attestor: null,
    reproveActivationHeight: reproveHeight(),
    mintContract: (env.SPONSOR_MINT_CONTRACT ?? '').trim() ? addr('SPONSOR_MINT_CONTRACT') : null,
    kycStatusUrl: (env.SPONSOR_KYC_STATUS_URL ?? '').trim() || null,
    kycSecretFile: (env.SPONSOR_KYC_STATUS_SECRET_FILE ?? '').trim() || null,
    maxOpGas: BigInt(int('SPONSOR_MAX_OP_GAS', DEFAULT_MAX_OP_GAS, 1_000_000, BLOCK_GAS_CEILING - 1)),
    bundleGasLimit: BigInt(int('SPONSOR_BUNDLE_GAS_LIMIT', DEFAULT_BUNDLE_GAS_LIMIT, 1_000_000, BLOCK_GAS_CEILING - 1)),
  };
  // Owner decision 2026-12-09: a member mint is sponsored only after identity's KYC check, so a
  // rule that allows member mints needs the check configured (every environment: fail closed).
  const mintAllowed = allowRules.some((r) => (r.selectors ?? []).some((s) => s.toLowerCase() === MEMBER_MINT_SELECTOR));
  if (mintAllowed) {
    if (!cfg.kycStatusUrl) errors.push('SPONSOR_KYC_STATUS_URL is required when a rule allows member mints (0x0c8e0e23)');
    if (!cfg.kycSecretFile) errors.push('SPONSOR_KYC_STATUS_SECRET_FILE is required when a rule allows member mints (0x0c8e0e23)');
  }
  // MEMBER-TOKEN-064: a member's own re-proof is sponsored only while identity says they are
  // verified and paid, so a rule open to members' re-proofs (no `senders` list, e.g. not the
  // attestor-only rule) needs the same check configured.
  const memberReproveAllowed = allowRules.some((r) => !r.senders && (r.selectors ?? []).some((s) => s.toLowerCase() === MEMBER_REPROVE_SELECTOR));
  if (memberReproveAllowed) {
    if (!cfg.kycStatusUrl) errors.push('SPONSOR_KYC_STATUS_URL is required when a rule allows member re-proofs (0xc2f397d9)');
    if (!cfg.kycSecretFile) errors.push('SPONSOR_KYC_STATUS_SECRET_FILE is required when a rule allows member re-proofs (0xc2f397d9)');
  }
  // PQ-SEND: a `members` rule is decided by the same KYC check (fail closed without it).
  if (allowRules.some((r) => r.members)) {
    if (!cfg.kycStatusUrl) errors.push('SPONSOR_KYC_STATUS_URL is required when a rule is for members');
    if (!cfg.kycSecretFile) errors.push('SPONSOR_KYC_STATUS_SECRET_FILE is required when a rule is for members');
  }
  if (cfg.kycStatusUrl) {
    let u: URL | null = null;
    try {
      u = new URL(cfg.kycStatusUrl);
    } catch {
      errors.push('SPONSOR_KYC_STATUS_URL must be a URL');
    }
    if (u && u.protocol !== 'https:' && !(u.protocol === 'http:' && !production && rpcAllowPlaintextLocal && isPrivateHost(u.hostname))) {
      errors.push('SPONSOR_KYC_STATUS_URL must be https (plain http only for a local devnet, never in production)');
    }
  }
  const attRaw = (env.SPONSOR_ATTESTOR_ACCOUNT ?? '').trim();
  if (attRaw) {
    const account = addr('SPONSOR_ATTESTOR_ACCOUNT');
    const att: AttestorProfile = {
      account,
      limitPerHour: int('SPONSOR_ATTESTOR_LIMIT_PER_HOUR', 600, 1, 10_000),
      maxCostPerOpWei: wei('SPONSOR_ATTESTOR_MAX_COST_PER_OP_WEI'),
      maxFeePerGasWei: wei('SPONSOR_ATTESTOR_MAX_FEE_PER_GAS_WEI'),
    };
    const need = (ATTESTOR_MIN_OP_GAS + cfg.pmVerificationGas + cfg.pmPostOpGas) * att.maxFeePerGasWei;
    if (att.maxFeePerGasWei > 0n && att.maxCostPerOpWei < need) {
      errors.push(`SPONSOR_ATTESTOR_MAX_COST_PER_OP_WEI must cover ${ATTESTOR_MIN_OP_GAS} + paymaster gas at SPONSOR_ATTESTOR_MAX_FEE_PER_GAS_WEI (>= ${need})`);
    }
    if (cfg.dailyBudgetWei > 0n && att.maxCostPerOpWei > cfg.dailyBudgetWei) {
      errors.push('SPONSOR_ATTESTOR_MAX_COST_PER_OP_WEI must not exceed SPONSOR_DAILY_BUDGET_WEI');
    }
    cfg.attestor = att;
  } else {
    for (const k of ['SPONSOR_ATTESTOR_LIMIT_PER_HOUR', 'SPONSOR_ATTESTOR_MAX_COST_PER_OP_WEI', 'SPONSOR_ATTESTOR_MAX_FEE_PER_GAS_WEI']) {
      if ((env[k] ?? '').trim()) errors.push(`${k} is set without SPONSOR_ATTESTOR_ACCOUNT`);
    }
  }
  // mintByAttestor is sponsored only from the attestor account: an unscoped rule (or one scoped
  // to anyone else) would pay for ops MemberSBTv2 reverts.
  for (const r of allowRules) {
    if (!(r.selectors ?? []).includes(MINT_BY_ATTESTOR_SELECTOR)) continue;
    const only = cfg.attestor && r.senders?.length === 1 && r.senders[0]?.toLowerCase() === cfg.attestor.account.toLowerCase();
    if (!only) errors.push(`rule ${r.name}: mintByAttestor may only be allowed with senders = [SPONSOR_ATTESTOR_ACCOUNT]`);
  }
  if (cfg.maxCostPerOpWei > cfg.dailyBudgetWei && cfg.dailyBudgetWei > 0n) {
    errors.push('SPONSOR_MAX_COST_PER_OP_WEI must not exceed SPONSOR_DAILY_BUDGET_WEI');
  }
  if (cfg.backoffBaseSec > cfg.backoffMaxSec) errors.push('SPONSOR_BACKOFF_BASE_SEC must not exceed SPONSOR_BACKOFF_MAX_SEC');
  if (cfg.pmVerificationGasMint < cfg.pmVerificationGas) {
    errors.push('SPONSOR_PM_VERIFICATION_GAS_MINT must not be below SPONSOR_PM_VERIFICATION_GAS');
  }
  if (cfg.maxOpGas > cfg.bundleGasLimit) {
    errors.push(`SPONSOR_MAX_OP_GAS (${cfg.maxOpGas}) is above the bundle limit (${cfg.bundleGasLimit}, BUNDLER_MAX_BUNDLE_GAS): the bundler could never include such an op`);
  } else if (oneOpBundleGas(cfg.maxOpGas) > BigInt(BLOCK_GAS_CEILING)) {
    errors.push(`SPONSOR_MAX_OP_GAS (${cfg.maxOpGas}) cannot fit a block: one op at the cap needs a handleOps of ${oneOpBundleGas(cfg.maxOpGas)} gas, above the ${BLOCK_GAS_CEILING} ceiling`);
  }
  if (errors.length > 0) {
    throw new Error('Refusing to start the paymaster sponsor with unsafe config:\n  - ' + errors.join('\n  - '));
  }
  return cfg;
}

/**
 * The start-up line for the gas settings (the effective numbers). Warnings, said loudly:
 * a per-op cap below what a membership mint declares (Core: 28,000,000) refuses every mint, and
 * a postOp gas above zero is new behaviour at the first deploy whose compose passes it through.
 */
export function gasSettingsReport(cfg: SponsorConfig): { level: 'info' | 'warn'; event: string; fields: Record<string, string> } {
  const fields: Record<string, string> = {
    maxOpGas: cfg.maxOpGas.toString(),
    bundleGasLimit: cfg.bundleGasLimit.toString(),
    blockGasCeiling: String(BLOCK_GAS_CEILING),
    oneOpBundleGas: oneOpBundleGas(cfg.maxOpGas).toString(),
    mintOpGas: String(DEFAULT_MAX_OP_GAS),
    pmVerificationGas: cfg.pmVerificationGas.toString(),
    pmVerificationGasMint: cfg.pmVerificationGasMint.toString(),
    pmPostOpGas: cfg.pmPostOpGas.toString(),
    readCallGas: cfg.readCallGas.toString(),
  };
  const warnings: string[] = [];
  if (cfg.maxOpGas < BigInt(DEFAULT_MAX_OP_GAS)) {
    warnings.push(`SPONSOR_MAX_OP_GAS=${cfg.maxOpGas} is below the ${DEFAULT_MAX_OP_GAS} a membership mint declares: every mint will be refused here (op_gas_above_cap)`);
  }
  if (cfg.pmPostOpGas > 0n) {
    warnings.push(`SPONSOR_PM_POSTOP_GAS=${cfg.pmPostOpGas} is above the default 0 and is signed into every op: check it is meant`);
  }
  if (warnings.length > 0) return { level: 'warn', event: 'sponsor.gas_settings', fields: { ...fields, warning: warnings.join('; ') } };
  return { level: 'info', event: 'sponsor.gas_settings', fields };
}
