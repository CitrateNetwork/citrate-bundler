/**
 * Gate configuration (EW-S1 WP-4 slice B).
 *
 * Same fail-closed posture as citrate-identity's
 * `assertProductionConfig`: in production (NODE_ENV=production) any
 * missing security-relevant value aborts boot with a named error; in
 * dev the gaps degrade to warnings with safe defaults.
 */

import { getAddress, isAddress, type Address } from 'viem';

import type { AnonSponsoredConfig } from './anon-sponsored.js';
import { BLOCK_GAS_LIMIT, DEFAULT_BUNDLE_GAS_LIMIT, DEFAULT_MAX_SPONSORED_OP_GAS, DEFAULT_SIMULATION_GAS_CAP, oneOpBundleGas } from './inner-sim.js';
import { isPrivateHost, type PqTlsMode } from './pq-rpc.js';
import { parseActivationHeight } from './reprove-activation.js';
import type { PaymasterKind } from './precheck.js';

export interface GateConfig {
  /** Port the gate listens on inside the compose network. */
  port: number;
  /** Upstream eth-infinitism bundler JSON-RPC. */
  upstreamUrl: string;
  /** Chain JSON-RPC for paymaster pre-checks + balance gauges. */
  chainRpcUrl: string;
  /**
   * GATE_CHAIN_RPC_TLS: `required` (default; the only production value) offers only the hybrid
   * X25519MLKEM768 TLS group to the chain RPC, so an endpoint without it is refused. `preferred`
   * also offers X25519 (a devnet endpoint that has no hybrid group yet; never in production).
   */
  chainRpcTls: PqTlsMode;
  /** GATE_CHAIN_RPC_ALLOW_PLAINTEXT_LOCAL: plain http to a loopback/private devnet RPC. Refused in production. */
  chainRpcAllowPlaintextLocal: boolean;
  /** Redis URL for API keys + rate-limit counters. */
  redisUrl: string;
  /** CitratePaymaster address (pre-check + deposit gauge). */
  paymaster?: string;
  /** CITRATE_AA_PAYMASTER_KIND: which contract `paymaster` is (absent = citrate). */
  paymasterKind?: PaymasterKind;
  /** EntryPoint v0.7 (deposit lookups). */
  entryPoint?: string;
  /** Bundler operator EOA (balance gauge + low-balance alert). */
  operatorAddress?: string;
  /**
   * Whether an API key is REQUIRED on /rpc. Keyless mode still
   * rate-limits per IP, at the anonymous (lower) limits.
   */
  requireApiKey: boolean;
  /** Per-IP requests per minute (anonymous callers). */
  ipLimitPerMinute: number;
  /** Per-key requests per minute (authenticated callers). */
  keyLimitPerMinute: number;
  /**
   * BUN-B-006: when the chain RPC is unreachable during the paymaster
   * pre-check, skip the check (true) or reject the op (false). Defaults to
   * false (fail closed) — the pre-check is a cost control.
   */
  precheckFailOpen: boolean;
  /** Optional webhook for threshold alerts (Slack/Discord/ntfy-compatible JSON POST). */
  alertWebhookUrl?: string;
  /**
   * GATE_MINT_CONTRACT: the TOK1B MemberSBTv2 (book). The only target of a UserOp whose
   * single-op handleOps may exceed 128 KiB (citrate-chain#627); unset = none may.
   */
  mintContract?: string;
  /**
   * GATE_REPROVE_ACTIVATION_HEIGHT: the chain's TOK1B height from which a wrapped
   * MemberSBTv2.reprove may be as large as a mint (citrate-chain
   * hardening::TOK1B_MEMBERSHIP_REPROVE_HEIGHT). Unset: never. The gate admits one once the next
   * block is at or above it (reprove-activation.ts), as the node's mempool does.
   */
  reproveActivationHeight?: bigint;
  /** Alert when the paymaster's EntryPoint deposit drops below this (wei). */
  paymasterDepositAlertWei: bigint;
  /** Alert when the operator EOA balance drops below this (wei). */
  operatorBalanceAlertWei: bigint;
  /**
   * Socket peers (IPs / CIDRs) whose `X-Real-IP` / `X-Forwarded-For`
   * headers the rate limiter is allowed to trust (BUN-B-009). Any other
   * peer is counted by its raw socket address, so a header spoof from an
   * untrusted origin cannot mint a fresh rate-limit bucket.
   */
  trustedProxies: string[];
  /**
   * PBA-L3b-I04: whether `bk_` keys can be self-minted (auth.citrate.ai
   * self-serve) rather than only operator-issued. Never true while the
   * bundler runs `--unsafe`; `loadConfig` refuses that combination.
   */
  selfServeKeys: boolean;
  /**
   * Owner decision 2026-12-09T20:09Z: anonymous (no API key) admission for SPONSORED UserOps of
   * block-0-factory PQAccounts (anon-sponsored.ts). Undefined = off: every caller needs a key.
   */
  anonSponsored?: AnonSponsoredConfig;
  /**
   * GATE_MAX_SPONSORED_OP_GAS (STARK-SOAK F5): the most total gas one op naming our paymaster may
   * carry (default 28M, lead 2026-12-14: a STARK mint uses ~19.97M and is declared at about 25M;
   * the block ceiling is 30M, the bundler's handleOps limit 29M).
   */
  maxSponsoredOpGas?: bigint;
  /**
   * GATE_SIMULATION_GAS_CAP: the most gas the inner-call simulation names on an eth_call (the
   * node's own ceiling for a call; default 50M).
   */
  simulationGasCap?: bigint;
  /**
   * GATE_BUNDLE_GAS_LIMIT: the bundler's maxBundleGas (compose passes BUNDLER_MAX_BUNDLE_GAS;
   * default 29M). The per-op cap may not be above it.
   */
  bundleGasLimit?: bigint;
}

/**
 * The start-up line for the gas settings (the effective numbers). A per-op cap below what a
 * membership mint declares (Core: 28,000,000) is a warning: the gate would refuse every mint.
 */
export function gasSettingsReport(config: GateConfig): { level: 'info' | 'warn'; msg: string; fields: Record<string, string> } {
  const cap = config.maxSponsoredOpGas ?? DEFAULT_MAX_SPONSORED_OP_GAS;
  const fields = {
    maxSponsoredOpGas: cap.toString(),
    bundleGasLimit: (config.bundleGasLimit ?? DEFAULT_BUNDLE_GAS_LIMIT).toString(),
    blockGasLimit: BLOCK_GAS_LIMIT.toString(),
    simulationGasCap: (config.simulationGasCap ?? DEFAULT_SIMULATION_GAS_CAP).toString(),
    oneOpBundleGas: oneOpBundleGas(cap).toString(),
    mintOpGas: DEFAULT_MAX_SPONSORED_OP_GAS.toString(),
  };
  if (cap < DEFAULT_MAX_SPONSORED_OP_GAS) {
    return {
      level: 'warn',
      msg: `bundler gate gas settings: GATE_MAX_SPONSORED_OP_GAS=${cap} is below the ${DEFAULT_MAX_SPONSORED_OP_GAS} a membership mint declares: every mint will be refused here (op_gas_above_cap)`,
      fields,
    };
  }
  return { level: 'info', msg: 'bundler gate gas settings', fields };
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): GateConfig {
  const isProd = env.NODE_ENV === 'production';
  const problems: string[] = [];

  const redisUrl = env.GATE_REDIS_URL ?? '';
  if (!redisUrl) {
    problems.push('GATE_REDIS_URL is unset (API keys + rate limits need Redis)');
  }
  const paymaster = env.CITRATE_AA_PAYMASTER?.trim();
  if (!paymaster) {
    problems.push(
      'CITRATE_AA_PAYMASTER is unset (paymaster pre-check disabled — sponsored ops will hit the chain blind)',
    );
  }
  // TOK1B soak (owner R7 8b): the block-0 Tok1bVerifyingPaymaster has no registry. A typo
  // must not silently fall back to the CitratePaymaster checks, so an unknown kind refuses
  // the boot in every environment.
  const kindRaw = (env.CITRATE_AA_PAYMASTER_KIND ?? 'citrate').trim();
  if (kindRaw !== 'citrate' && kindRaw !== 'tok1b-verifying') {
    throw new Error(
      `Refusing to start the bundler gate: CITRATE_AA_PAYMASTER_KIND must be citrate or tok1b-verifying (got "${kindRaw}")`,
    );
  }
  const paymasterKind: PaymasterKind = kindRaw;
  const entryPoint = env.BUNDLER_ENTRYPOINT?.trim();
  if (!entryPoint) {
    problems.push('BUNDLER_ENTRYPOINT is unset (deposit gauge disabled)');
  }

  // BUN-B-005: API-key enforcement must be a security-relevant value in the
  // production fail-closed guard, not a silent `?? 'false'` default. The
  // production template ships GATE_REQUIRE_API_KEY=true; but if an operator
  // omits it, the gate would otherwise boot ANONYMOUS on the money path (any
  // client ≤60 req/min into a bundler that may be running --unsafe). We now
  // default it to true and refuse to boot open in production unless the
  // operator has EXPLICITLY accepted the risk with GATE_ALLOW_ANONYMOUS=true
  // (e.g. a safe bundler behind a private ingress). Same shape as the
  // entrypoint's BUN-B-001 boot guard: refuse the dangerous combo, allow a
  // named opt-out.
  const requireApiKey = (env.GATE_REQUIRE_API_KEY ?? 'true') === 'true';
  const allowAnonymous = (env.GATE_ALLOW_ANONYMOUS ?? 'false') === 'true';
  if (isProd && !requireApiKey && !allowAnonymous) {
    problems.push(
      'GATE_REQUIRE_API_KEY=false in production without GATE_ALLOW_ANONYMOUS=true — ' +
        'the /rpc money path would accept anonymous callers. Set ' +
        'GATE_REQUIRE_API_KEY=true, or set GATE_ALLOW_ANONYMOUS=true to accept the risk.',
    );
  }

  // PBA-L3b-I04: self-serve key minting turns "API key required" into an
  // anonymous front door with one extra step, which BUN-B-001 forbids while the
  // bundler runs --unsafe. Unlike the gaps above this is not a dev-mode warning:
  // it is refused in every environment. BUNDLER_UNSAFE mirrors the bundler
  // container's value; unset counts as unsafe (the compose default is true).
  // Anything but an explicit "false" enables self-serve, so a typo fails closed.
  const bundlerUnsafe = (env.BUNDLER_UNSAFE ?? 'true') !== 'false';
  const selfServeKeys = (env.GATE_SELF_SERVE_KEYS ?? 'false') !== 'false';
  if (bundlerUnsafe && selfServeKeys) {
    throw new Error(
      '[PBA-L3b-I04] Refusing to start the bundler gate: GATE_SELF_SERVE_KEYS is on while ' +
        'BUNDLER_UNSAFE is not false. A bk_ key anyone can mint is an anonymous front door ' +
        'to a bundler with no ERC-7562 checking (BUN-B-001). Set GATE_SELF_SERVE_KEYS=false, ' +
        'or run the bundler with BUNDLER_UNSAFE=false.',
    );
  }

  // Chain RPC transport (federation#848 item 1): https with the hybrid X25519MLKEM768 group
  // required. These are refused in EVERY environment when malformed, and in production when
  // they would weaken the transport, so a typo cannot fall back to a classical key exchange.
  const chainRpcUrl = (env.BUNDLER_NETWORK_RPC ?? 'https://rpc.citrate.ai').trim();
  const tlsRaw = (env.GATE_CHAIN_RPC_TLS ?? 'required').trim();
  if (tlsRaw !== 'required' && tlsRaw !== 'preferred') {
    throw new Error(`Refusing to start the bundler gate: GATE_CHAIN_RPC_TLS must be required or preferred (got "${tlsRaw}")`);
  }
  const plaintextRaw = (env.GATE_CHAIN_RPC_ALLOW_PLAINTEXT_LOCAL ?? 'false').trim();
  if (plaintextRaw !== 'true' && plaintextRaw !== 'false') {
    throw new Error(
      `Refusing to start the bundler gate: GATE_CHAIN_RPC_ALLOW_PLAINTEXT_LOCAL must be true or false (got "${plaintextRaw}")`,
    );
  }
  const chainRpcAllowPlaintextLocal = plaintextRaw === 'true';
  let rpcUrl: URL | undefined;
  try {
    rpcUrl = new URL(chainRpcUrl);
  } catch {
    throw new Error('Refusing to start the bundler gate: BUNDLER_NETWORK_RPC is not a URL');
  }
  const plaintextOk = rpcUrl.protocol === 'http:' && chainRpcAllowPlaintextLocal && isPrivateHost(rpcUrl.hostname);
  if (rpcUrl.protocol !== 'https:' && !plaintextOk) {
    throw new Error(
      'Refusing to start the bundler gate: BUNDLER_NETWORK_RPC must be https ' +
        '(plain http only for a loopback or private devnet address with GATE_CHAIN_RPC_ALLOW_PLAINTEXT_LOCAL=true)',
    );
  }
  if (isProd && tlsRaw !== 'required') {
    problems.push('GATE_CHAIN_RPC_TLS must be required in production (the chain RPC hop needs the hybrid X25519MLKEM768 group)');
  }
  if (isProd && chainRpcAllowPlaintextLocal) {
    problems.push('GATE_CHAIN_RPC_ALLOW_PLAINTEXT_LOCAL is refused in production');
  }

  // The wrapped re-proof follows the chain's activation height, not an operator switch: the old
  // GATE_LARGE_REPROVE flag (never deployed) is refused so a stale env cannot mean anything.
  if ((env.GATE_LARGE_REPROVE ?? '').trim() !== '') {
    throw new Error(
      'Refusing to start the bundler gate: GATE_LARGE_REPROVE is replaced by GATE_REPROVE_ACTIVATION_HEIGHT (the chain height from which a wrapped reprove is admitted)',
    );
  }
  let reproveActivationHeight: bigint | undefined;
  try {
    reproveActivationHeight = parseActivationHeight(env.GATE_REPROVE_ACTIVATION_HEIGHT, 'GATE_REPROVE_ACTIVATION_HEIGHT');
  } catch (e) {
    throw new Error(`Refusing to start the bundler gate: ${(e as Error).message}`);
  }

  const capRaw = (env.GATE_MAX_SPONSORED_OP_GAS ?? '').trim();
  const maxSponsoredOpGas = capRaw === '' ? DEFAULT_MAX_SPONSORED_OP_GAS : /^[0-9]{1,9}$/.test(capRaw) ? BigInt(capRaw) : -1n;
  if (maxSponsoredOpGas < 1_000_000n || maxSponsoredOpGas >= BLOCK_GAS_LIMIT) {
    throw new Error(
      `Refusing to start the bundler gate: GATE_MAX_SPONSORED_OP_GAS must be an integer in [1000000, ${BLOCK_GAS_LIMIT - 1n}] (got "${capRaw}")`,
    );
  }
  const bundleRaw = (env.GATE_BUNDLE_GAS_LIMIT ?? '').trim();
  const bundleGasLimit = bundleRaw === '' ? DEFAULT_BUNDLE_GAS_LIMIT : /^[0-9]{1,9}$/.test(bundleRaw) ? BigInt(bundleRaw) : -1n;
  if (bundleGasLimit < 1_000_000n || bundleGasLimit >= BLOCK_GAS_LIMIT) {
    throw new Error(
      `Refusing to start the bundler gate: GATE_BUNDLE_GAS_LIMIT (the bundler's BUNDLER_MAX_BUNDLE_GAS) must be an integer in [1000000, ${BLOCK_GAS_LIMIT - 1n}] (got "${bundleRaw}")`,
    );
  }
  if (maxSponsoredOpGas > bundleGasLimit) {
    throw new Error(
      `Refusing to start the bundler gate: GATE_MAX_SPONSORED_OP_GAS (${maxSponsoredOpGas}) is above the bundle limit (${bundleGasLimit}, BUNDLER_MAX_BUNDLE_GAS): the bundler could never include such an op`,
    );
  }
  if (oneOpBundleGas(maxSponsoredOpGas) > BLOCK_GAS_LIMIT) {
    throw new Error(
      `Refusing to start the bundler gate: GATE_MAX_SPONSORED_OP_GAS (${maxSponsoredOpGas}) cannot fit a block: one op at the cap needs a handleOps of ${oneOpBundleGas(maxSponsoredOpGas)} gas, above the ${BLOCK_GAS_LIMIT} ceiling`,
    );
  }
  const simRaw = (env.GATE_SIMULATION_GAS_CAP ?? '').trim();
  const simulationGasCap = simRaw === '' ? DEFAULT_SIMULATION_GAS_CAP : /^[0-9]{1,9}$/.test(simRaw) ? BigInt(simRaw) : -1n;
  if (simulationGasCap < maxSponsoredOpGas || simulationGasCap > DEFAULT_SIMULATION_GAS_CAP) {
    throw new Error(
      `Refusing to start the bundler gate: GATE_SIMULATION_GAS_CAP must be an integer in [GATE_MAX_SPONSORED_OP_GAS, ${DEFAULT_SIMULATION_GAS_CAP}] (got "${simRaw}")`,
    );
  }
  const anonSponsored = loadAnonSponsored(env, {
    paymaster,
    paymasterKind,
    entryPoint,
  });

  if (isProd && problems.length > 0) {
    throw new Error(
      'Refusing to start the bundler gate in production with unsafe config:\n  - ' +
        problems.join('\n  - '),
    );
  }
  for (const p of problems) {
    // eslint-disable-next-line no-console
    console.warn(`[bundler-gate] config warning: ${p}`);
  }

  return {
    port: intEnv(env.GATE_PORT, 3001),
    upstreamUrl: env.GATE_UPSTREAM_URL ?? 'http://bundler:3000/rpc',
    chainRpcUrl,
    chainRpcTls: tlsRaw,
    chainRpcAllowPlaintextLocal,
    redisUrl: redisUrl || 'redis://localhost:6379',
    ...(paymaster ? { paymaster } : {}),
    ...(env.GATE_MINT_CONTRACT?.trim() ? { mintContract: env.GATE_MINT_CONTRACT.trim() } : {}),
    ...(reproveActivationHeight !== undefined ? { reproveActivationHeight } : {}),
    paymasterKind,
    ...(entryPoint ? { entryPoint } : {}),
    ...(env.BUNDLER_OPERATOR_ADDRESS
      ? { operatorAddress: env.BUNDLER_OPERATOR_ADDRESS.trim() }
      : {}),
    requireApiKey,
    selfServeKeys,
    ...(anonSponsored ? { anonSponsored } : {}),
    maxSponsoredOpGas,
    simulationGasCap,
    bundleGasLimit,
    ipLimitPerMinute: intEnv(env.GATE_IP_LIMIT_PER_MINUTE, 60),
    keyLimitPerMinute: intEnv(env.GATE_KEY_LIMIT_PER_MINUTE, 600),
    precheckFailOpen: (env.GATE_PRECHECK_FAIL_OPEN ?? 'false') === 'true',
    ...(env.GATE_ALERT_WEBHOOK_URL
      ? { alertWebhookUrl: env.GATE_ALERT_WEBHOOK_URL.trim() }
      : {}),
    paymasterDepositAlertWei: bigintEnv(
      env.GATE_PAYMASTER_DEPOSIT_ALERT_WEI,
      // 1 SALT — roughly 10k sponsored ops of headroom at testnet prices.
      10n ** 18n,
    ),
    operatorBalanceAlertWei: bigintEnv(
      env.GATE_OPERATOR_BALANCE_ALERT_WEI,
      10n * 10n ** 18n, // 10 SALT
    ),
    // BUN-B-009: default to the private/loopback ranges the compose network
    // uses, so the shipped Caddy→gate hop (a docker bridge IP) is trusted and
    // its X-Real-IP is honoured, while any non-private direct peer to :3001 is
    // counted by socket address (its forwarded headers are ignored).
    trustedProxies: listEnv(
      env.GATE_TRUSTED_PROXIES,
      ['127.0.0.0/8', '::1/128', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'],
    ),
  };
}

/**
 * GATE_ANON_SPONSORED (owner decision 2026-12-09T20:09Z). Off unless exactly "true"; any other
 * value but "false" refuses the boot. When on, every value the anonymous rule depends on must be
 * pinned, in EVERY environment (a dev-mode warning would leave a half-configured open door):
 * the tok1b-verifying paymaster kind, the paymaster, the entry point, the block-0 factory and its
 * implementation (book:contracts.PQAccountFactory / PQAccount).
 */
function loadAnonSponsored(
  env: NodeJS.ProcessEnv,
  ctx: { paymaster: string | undefined; paymasterKind: PaymasterKind; entryPoint: string | undefined },
): AnonSponsoredConfig | undefined {
  const raw = (env.GATE_ANON_SPONSORED ?? 'false').trim();
  if (raw !== 'true' && raw !== 'false') {
    throw new Error(`Refusing to start the bundler gate: GATE_ANON_SPONSORED must be true or false (got "${raw}")`);
  }
  if (raw === 'false') return undefined;
  const errors: string[] = [];
  const pinned = (k: string, v: string | undefined): Address => {
    const t = (v ?? '').trim();
    if (!t || !isAddress(t, { strict: false }) || /^0x0{40}$/i.test(t)) {
      errors.push(`${k} must be a non-zero 20-byte address`);
      return '0x0000000000000000000000000000000000000000';
    }
    return getAddress(t);
  };
  if (ctx.paymasterKind !== 'tok1b-verifying') {
    errors.push('CITRATE_AA_PAYMASTER_KIND must be tok1b-verifying (sponsorship is the ML-DSA-65 verifying paymaster)');
  }
  pinned('CITRATE_AA_PAYMASTER', ctx.paymaster);
  pinned('BUNDLER_ENTRYPOINT', ctx.entryPoint);
  const factory = pinned('GATE_PQ_ACCOUNT_FACTORY', env.GATE_PQ_ACCOUNT_FACTORY);
  const implementation = pinned('GATE_PQ_ACCOUNT_IMPLEMENTATION', env.GATE_PQ_ACCOUNT_IMPLEMENTATION);
  if (errors.length > 0) {
    throw new Error(
      'Refusing to start the bundler gate: GATE_ANON_SPONSORED=true needs every pin:\n  - ' + errors.join('\n  - '),
    );
  }
  return {
    factory,
    implementation,
    accountLimitPerHour: intEnv(env.GATE_ANON_ACCOUNT_LIMIT_PER_HOUR, 30),
    ipLimitPerMinute: intEnv(env.GATE_ANON_IP_LIMIT_PER_MINUTE, 20),
    estimateIpLimitPerMinute: intEnv(env.GATE_ANON_ESTIMATE_IP_LIMIT_PER_MINUTE, 20),
    estimateSenderLimitPerMinute: intEnv(env.GATE_ANON_ESTIMATE_SENDER_LIMIT_PER_MINUTE, 10),
    backoffBaseSec: intEnv(env.GATE_ANON_BACKOFF_BASE_SEC, 60),
    backoffMaxSec: intEnv(env.GATE_ANON_BACKOFF_MAX_SEC, 3600),
  };
}

function intEnv(v: string | undefined, fallback: number): number {
  const n = v === undefined ? NaN : Number(v);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

function listEnv(v: string | undefined, fallback: string[]): string[] {
  if (v === undefined || v.trim() === '') return fallback;
  return v
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function bigintEnv(v: string | undefined, fallback: bigint): bigint {
  if (v === undefined || v.trim() === '') return fallback;
  try {
    const n = BigInt(v.trim());
    return n >= 0n ? n : fallback;
  } catch {
    return fallback;
  }
}
