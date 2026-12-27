/**
 * The bundler gate HTTP server (EW-S1 WP-4 slice B).
 *
 * Sits between Caddy and the eth-infinitism bundler:
 *
 *   POST /rpc      → API-key check (item 12), or, with no key, the
 *                    anonymous rule for sponsored block-0 PQAccount ops
 *                    (anon-sponsored.ts) → per-IP/per-key rate limit
 *                    (item 13) → paymaster pre-check on
 *                    eth_sendUserOperation (item 14) → proxy upstream.
 *   GET  /metrics  → Prometheus exposition (R3 gate).
 *   GET  /healthz  → composite health: upstream bundler + Redis.
 *
 * Every request emits one structured-JSON log line.
 */

import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { Redis } from 'ioredis';

import { gasSettingsReport, loadConfig, type GateConfig } from './config.js';
import { validateApiKey, type RedisLike } from './apikeys.js';
import { checkRateLimit, type RateLimitRedis } from './ratelimit.js';
import { precheckUserOp, type RpcUserOpLike } from './precheck.js';
import { chainRpcPost, setChainRpcPolicy } from './chain-rpc.js';
import { createGateMetrics, type Metrics } from './metrics.js';
import { AlertWatcher } from './alerts.js';
import { isTrustedProxy } from './netmatch.js';
import { log } from './log.js';
import { opSizeVerdict, type OpLike } from './op-size.js';
import { createReproveClock, type ReproveClock } from './reprove-activation.js';
import { DEFAULT_MAX_SPONSORED_OP_GAS, simulateInnerCalls, sponsoredOpGas } from './inner-sim.js';
import { ANON_OP_METHODS, ANON_READ_METHODS, CREATION_HEADER, createAnonGate, type AdmittedSend, type AnonGate } from './anon-sponsored.js';

/**
 * BUN-B-012: the gate proxies *any* JSON-RPC method to the upstream bundler,
 * so the privileged `debug_bundler_*` family (mempool dumping, forced bundle
 * submission, reputation whitelisting, bundling halt) was reachable by any
 * caller the moment an upstream default flips. We now enforce an explicit
 * allow-list of the public ERC-4337 methods at the edge and reject everything
 * else with -32601, independent of upstream behaviour.
 */
const ALLOWED_METHODS = new Set<string>([
  'eth_sendUserOperation',
  'eth_estimateUserOperationGas',
  'eth_getUserOperationByHash',
  'eth_getUserOperationReceipt',
  'eth_supportedEntryPoints',
  'eth_chainId',
  'web3_clientVersion',
]);

/** Rate-limit refusals of the keyless rule: metric bucket and message. */
const ANON_LIMIT_LABELS: Partial<Record<string, { bucket: string; text: string }>> = {
  rate_limited_ip: { bucket: 'anon_ip', text: 'per-IP' },
  rate_limited_account: { bucket: 'anon_account', text: 'per-account' },
  rate_limited_estimate_ip: { bucket: 'anon_estimate_ip', text: 'estimate per-IP' },
  rate_limited_estimate_sender: { bucket: 'anon_estimate_sender', text: 'estimate per-sender' },
};

/** BUN-B-014: bound every outbound call so a slow/wedged peer cannot pin a handler. */
const UPSTREAM_TIMEOUT_MS = 30_000;
const CHAIN_PROBE_TIMEOUT_MS = 5_000;
/** BUN-B-008: at most one upstream health probe per this window. */
const HEALTH_CACHE_MS = 5_000;

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: number | string | null;
  method?: string;
  params?: unknown[];
}

export interface GateDeps {
  config: GateConfig;
  redis: RedisLike &
    RateLimitRedis & {
      ping(): Promise<string>;
      get(key: string): Promise<string | null>;
      set(key: string, value: string, ...args: unknown[]): Promise<unknown>;
      ttl(key: string): Promise<number>;
      del(key: string): Promise<number>;
    };
  metrics: Metrics;
  /** The wrapped re-proof activation (default: from config + eth_blockNumber); tests inject one. */
  reproveClock?: ReproveClock;
}

export const MAX_BODY_BYTES = 256 * 1024;
/**
 * Owner round 8 item 5: a member's STARK mint UserOp is ~1.3 MB of JSON. Bodies over
 * MAX_BODY_BYTES are read up to this size and forwarded only for the two methods that carry
 * a UserOp; every other method keeps MAX_BODY_BYTES.
 */
export const MAX_LARGE_BODY_BYTES = 3 * 1024 * 1024;
const LARGE_BODY_METHODS = new Set(['eth_sendUserOperation', 'eth_estimateUserOperationGas']);

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = chunk as Buffer;
    size += buf.length;
    if (size > MAX_LARGE_BODY_BYTES) throw new Error('payload too large');
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function respondJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(payload);
}

function rpcError(
  res: ServerResponse,
  id: number | string | null,
  code: number,
  message: string,
): void {
  respondJson(res, 200, { jsonrpc: '2.0', id, error: { code, message } });
}

/**
 * BUN-B-009: derive the rate-limit identity. `X-Real-IP` / `X-Forwarded-For`
 * are client-controllable, so they are trusted ONLY when the direct socket
 * peer is a configured trusted proxy (the compose-network Caddy hop). For any
 * other peer — a second ingress, a future `ports:` mapping, a direct
 * connection to :3001 — the raw socket address is used, so a header spoof
 * cannot mint a fresh bucket per request. When a trusted proxy forwards
 * multiple hops in X-Forwarded-For, the RIGHT-most (nearest, least
 * attacker-controllable) hop is taken rather than the left-most.
 */
function clientIp(req: IncomingMessage, trustedProxies: string[]): string {
  const socketIp = req.socket.remoteAddress ?? 'unknown';
  if (!isTrustedProxy(socketIp, trustedProxies)) {
    return socketIp;
  }
  const real = req.headers['x-real-ip'];
  if (typeof real === 'string' && real.length > 0) return real.trim();
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) {
    const hops = fwd.split(',').map((h) => h.trim()).filter((h) => h.length > 0);
    const rightmost = hops[hops.length - 1];
    if (rightmost) return rightmost;
  }
  return socketIp;
}

function bearerToken(req: IncomingMessage): string | undefined {
  const auth = req.headers.authorization;
  if (typeof auth !== 'string') return undefined;
  const m = /^Bearer\s+(.+)$/i.exec(auth.trim());
  return m?.[1]?.trim();
}

// Only a matching, well-formed validation refusal is safe to release. An HTTP
// error, internal error, malformed reply or unexpected hash leaves delivery unknown.
function sendOutcome(body: string, id: JsonRpcRequest['id'], send: AdmittedSend): 'accepted' | 'refused' | 'unknown' {
  try {
    const reply = JSON.parse(body);
    if (reply?.jsonrpc !== '2.0' || reply.id !== id) return 'unknown';
    if (!('error' in reply) && typeof reply.result === 'string' && /^0x[0-9a-fA-F]{64}$/.test(reply.result) &&
        reply.result.toLowerCase() === send.userOpHash) {
      return 'accepted';
    }
    const code = reply.error?.code;
    if (!('result' in reply) && typeof reply.error?.message === 'string' && Number.isInteger(code) &&
        (code === -32602 || (code <= -32500 && code >= -32508))) return 'refused';
  } catch {
    // A partial response does not tell us whether the operation was accepted.
  }
  return 'unknown';
}

/** Build the request handler (exported so tests drive it without sockets). */
export function createGateHandler(deps: GateDeps) {
  const { config, redis, metrics } = deps;

  // The chain's wrapped re-proof rule (citrate-chain tx_size): a large wrapped reprove is admitted
  // once the next block is at or above GATE_REPROVE_ACTIVATION_HEIGHT. Tests inject a clock.
  const reprove: ReproveClock =
    deps.reproveClock ??
    createReproveClock({
      height: config.reproveActivationHeight,
      blockNumber: async () => {
        const r = await chainRpcPost(config.chainRpcUrl, 'eth_blockNumber', [], CHAIN_PROBE_TIMEOUT_MS);
        if (r.error || typeof r.result !== 'string' || !/^0x[0-9a-fA-F]{1,16}$/.test(r.result)) {
          throw new Error(String(r.error?.message ?? 'eth_blockNumber returned no quantity'));
        }
        return BigInt(r.result);
      },
      onError: (e) => log('warn', 'reprove clock: chain tip unreadable (large reprove refused)', { error: String(e) }),
    });

  // Owner decision 2026-12-09T20:09Z: built only when GATE_ANON_SPONSORED pinned everything
  // (config.ts refuses the boot otherwise), so a half-configured anonymous path cannot exist.
  const anon: AnonGate | undefined =
    config.anonSponsored && config.paymaster && config.entryPoint
      ? createAnonGate({
          config: config.anonSponsored,
          chainRpcUrl: config.chainRpcUrl,
          paymaster: config.paymaster as `0x${string}`,
          entryPoint: config.entryPoint as `0x${string}`,
          redis,
          ...(config.simulationGasCap !== undefined ? { simulationGasCap: config.simulationGasCap } : {}),
        })
      : undefined;

  // BUN-B-008: /healthz is unauthenticated and (per Caddyfile) public, and
  // each probe costs one upstream JSON-RPC round-trip + one Redis PING. Cache
  // the composite result so a flood of concurrent GETs collapses to at most
  // one real probe per HEALTH_CACHE_MS window instead of amplifying 1:2 load
  // onto the money path. A single in-flight promise deduplicates the thundering
  // herd within a window.
  let healthCache: { at: number; redis: boolean; upstream: boolean } | undefined;
  let healthInFlight: Promise<{ redis: boolean; upstream: boolean }> | undefined;

  async function probeHealth(): Promise<{ redis: boolean; upstream: boolean }> {
    let redisOk = false;
    let upstreamOk = false;
    try {
      redisOk = (await redis.ping()) === 'PONG';
    } catch {
      redisOk = false;
    }
    try {
      const r = await fetch(config.upstreamUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId' }),
        signal: AbortSignal.timeout(CHAIN_PROBE_TIMEOUT_MS),
      });
      upstreamOk = r.ok;
    } catch {
      upstreamOk = false;
    }
    return { redis: redisOk, upstream: upstreamOk };
  }

  async function health(): Promise<{ redis: boolean; upstream: boolean }> {
    const now = Date.now();
    if (healthCache && now - healthCache.at < HEALTH_CACHE_MS) {
      return { redis: healthCache.redis, upstream: healthCache.upstream };
    }
    if (!healthInFlight) {
      healthInFlight = probeHealth().then((r) => {
        healthCache = { at: Date.now(), ...r };
        healthInFlight = undefined;
        return r;
      });
    }
    return healthInFlight;
  }

  return async function handle(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    const started = Date.now();

    if (req.method === 'GET' && req.url === '/healthz') {
      const { redis: redisOk, upstream: upstreamOk } = await health();
      metrics.setGauge('bundler_gate_up', redisOk && upstreamOk ? 1 : 0);
      respondJson(res, redisOk && upstreamOk ? 200 : 503, {
        status: redisOk && upstreamOk ? 'ok' : 'degraded',
        redis: redisOk,
        upstream: upstreamOk,
      });
      return;
    }

    if (req.method === 'GET' && req.url === '/metrics') {
      res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4' });
      res.end(metrics.render());
      return;
    }

    // CB-04(a): ERC-4337 clients and the documented verify curls POST to the
    // JSON-RPC root (`/`); the gate's canonical path is `/rpc`. Accept both so
    // the advertised endpoint and `/rpc` behave identically.
    if (req.method !== 'POST' || (req.url !== '/rpc' && req.url !== '/')) {
      respondJson(res, 404, { error: 'not_found' });
      return;
    }

    let raw: string;
    try {
      raw = await readBody(req);
    } catch {
      rpcError(res, null, -32600, 'payload too large');
      return;
    }
    const large = Buffer.byteLength(raw) > MAX_BODY_BYTES;
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      if (large) rpcError(res, null, -32600, 'payload too large');
      else rpcError(res, null, -32700, 'parse error');
      return;
    }
    if (large && (Array.isArray(parsed) || !LARGE_BODY_METHODS.has(String((parsed as JsonRpcRequest)?.method)))) {
      rpcError(res, null, -32600, 'payload too large');
      return;
    }
    // ── Batch guard (BUN-B-002) ────────────────────────────────────
    // A JSON-RPC batch (top-level array) makes `rpc.method` undefined, so
    // the method allow-list + paymaster pre-check below would be skipped and
    // the raw array proxied verbatim to an upstream that loops over every
    // element — relaying sponsored ops the pre-check would reject and turning
    // one rate-limit tick into up to ~3400 upstream ops. The gate polices one
    // JSON-RPC operation per request; batch bodies are refused so the gate's
    // policy view can never diverge from the upstream's execution view
    // (invariant: rate-limit debits == operations forwarded).
    if (Array.isArray(parsed)) {
      metrics.inc('bundler_gate_requests_total', { method: 'batch', outcome: 'rejected' });
      log('warn', 'batch request rejected', {
        ip: clientIp(req, config.trustedProxies),
        count: parsed.length,
      });
      rpcError(
        res,
        null,
        -32600,
        'batch requests are not supported; send one JSON-RPC operation per request',
      );
      return;
    }
    const rpc = parsed as JsonRpcRequest;
    const id = rpc.id ?? null;
    const method = rpc.method ?? 'unknown';
    const ip = clientIp(req, config.trustedProxies);

    // ── Method allow-list (BUN-B-012) ──────────────────────────────
    // Reject anything outside the public ERC-4337 surface at the edge, so the
    // upstream `debug_bundler_*` family can never be reached through the gate
    // regardless of the upstream's own default. Checked before the paymaster
    // pre-check but after body parsing so the reject is a clean JSON-RPC error.
    if (!ALLOWED_METHODS.has(method)) {
      metrics.inc('bundler_gate_requests_total', { method: 'other', outcome: 'rejected' });
      log('warn', 'method not allowed', { ip, method });
      rpcError(res, id, -32601, `method ${method} is not supported by this gate`);
      return;
    }

    // ── API key (item 12) ──────────────────────────────────────────
    // A presented key is always judged as a key: an invalid one is refused and never falls
    // through to the anonymous rule. With no key, the anonymous rule (anon-sponsored.ts) is the
    // only way in, for the methods it covers, and it is decided after the per-IP limit below.
    const key = bearerToken(req);
    let keyValid = false;
    let anonymous = false;
    if (key !== undefined) {
      keyValid = await validateApiKey(redis, key);
      if (!keyValid) {
        metrics.inc('bundler_gate_unauthorized_total');
        log('warn', 'invalid api key', { ip, method });
        rpcError(res, id, -32001, 'invalid API key');
        return;
      }
    } else if (config.requireApiKey) {
      if (anon && (ANON_OP_METHODS.has(method) || ANON_READ_METHODS.has(method))) {
        anonymous = true;
      } else {
        metrics.inc('bundler_gate_unauthorized_total');
        log('warn', 'missing api key', { ip, method });
        rpcError(res, id, -32001, 'API key required (Authorization: Bearer bk_…)');
        return;
      }
    }

    // ── Rate limits (item 13) ──────────────────────────────────────
    const ipLimit = await checkRateLimit(redis, 'ip', ip, config.ipLimitPerMinute);
    if (!ipLimit.allowed) {
      metrics.inc('bundler_gate_rate_limited_total', { bucket: 'ip' });
      log('warn', 'rate limited', { ip, method, bucket: 'ip', used: ipLimit.used });
      rpcError(res, id, -32005, 'rate limit exceeded (per-IP)');
      return;
    }
    if (keyValid && key !== undefined) {
      const keyLimit = await checkRateLimit(
        redis,
        'key',
        key.slice(0, 16), // bucket by key prefix; full key never indexes Redis
        config.keyLimitPerMinute,
      );
      if (!keyLimit.allowed) {
        metrics.inc('bundler_gate_rate_limited_total', { bucket: 'key' });
        log('warn', 'rate limited', { ip, method, bucket: 'key', used: keyLimit.used });
        rpcError(res, id, -32005, 'rate limit exceeded (per-key)');
        return;
      }
    }

    // ── Chain size rule (REVIEWER-C2 on #19; citrate-chain#627) ────
    // Every op, self-paid or sponsored, must fit the chain's rule as the single-op bundle
    // the bundler will send; otherwise the chain refuses the bundle.
    if (method === 'eth_sendUserOperation' || method === 'eth_estimateUserOperationGas') {
      const sizeOp = (rpc.params?.[0] ?? {}) as OpLike;
      let v = opSizeVerdict(sizeOp, config.mintContract ?? null, false);
      // Only an op the re-proof rule would admit reads the chain tip.
      if (!v.ok && opSizeVerdict(sizeOp, config.mintContract ?? null, true).ok && (await reprove.active())) {
        v = opSizeVerdict(sizeOp, config.mintContract ?? null, true);
      }
      if (!v.ok) {
        metrics.inc('bundler_gate_requests_total', { method, outcome: 'rejected' });
        log('warn', 'op size reject', { ip, bytes: v.bytes, reason: v.reason });
        rpcError(res, id, -32602, `op size: ${v.reason ?? 'refused'}`);
        return;
      }
    }

    // ── Anonymous rule (owner decision 2026-12-09T20:09Z) ──────────
    let send: AdmittedSend | undefined;
    if (anonymous && anon) {
      const proof = req.headers[CREATION_HEADER];
      const v = await anon.verdict(method, rpc.params, ip, typeof proof === 'string' ? proof : undefined);
      if (!v.ok) {
        const limit = ANON_LIMIT_LABELS[v.reason];
        if (limit) {
          metrics.inc('bundler_gate_rate_limited_total', { bucket: limit.bucket });
        } else {
          metrics.inc('bundler_gate_unauthorized_total');
        }
        metrics.inc('bundler_gate_anon_refused_total', { reason: v.reason });
        log('warn', 'anonymous refused', { ip, method, sender: v.sender, reason: v.reason });
        if (limit) {
          rpcError(res, id, -32005, `rate limit exceeded (anonymous ${limit.text}); retry after ${v.retryAfterSec ?? 60}s`);
        } else if (v.reason === 'duplicate_op' || v.reason === 'approval_resend_limit' || v.reason === 'approval_not_charged') {
          rpcError(res, id, -32602, `anonymous op refused: ${v.reason} (this sponsored op was already submitted)`);
        } else {
          rpcError(
            res,
            id,
            -32001,
            `API key required: anonymous access covers only sponsored ops from block-0 PQAccounts (${v.reason})`,
          );
        }
        return;
      }
      metrics.inc('bundler_gate_anon_admitted_total', { method, kind: v.kind });
      send = v.send;
      if (v.kind !== 'read') log('info', 'anonymous admitted', { ip, method, sender: v.sender, kind: v.kind });
    }

    // ── Sponsored-op guards (STARK-SOAK F4/F5) ─────────────────────
    // A sponsored op is paid by our paymaster even when its inner call reverts (the chain's
    // fee-exempt check sees only the outer call): simulate the execution phase and drop reverts.
    // Every sponsored op must fit one bundle and one block.
    if (method === 'eth_sendUserOperation' && config.paymaster && config.paymasterKind === 'tok1b-verifying') {
      const op = (rpc.params?.[0] ?? {}) as Record<string, unknown>;
      const names = typeof op.paymaster === 'string' && op.paymaster.toLowerCase() === config.paymaster.toLowerCase();
      if (names) {
        const drop = async (code: number, message: string, reason: string): Promise<void> => {
          if (anon && send) await anon.release(send.opKey);
          metrics.inc('bundler_gate_sponsored_op_rejects_total', { reason });
          log('warn', 'sponsored op dropped', { ip, sender: op.sender, reason, anonymous });
          rpcError(res, id, code, message);
        };
        const gas = sponsoredOpGas(op);
        const cap = config.maxSponsoredOpGas ?? DEFAULT_MAX_SPONSORED_OP_GAS;
        if (gas === null || gas > cap) {
          return drop(-32602, `sponsored op gas ${gas ?? 'unknown'} is above the per-op cap ${cap}`, 'gas_cap');
        }
        const sim = await simulateInnerCalls(config.chainRpcUrl, config.entryPoint ?? '', op, config.simulationGasCap);
        if (!sim.ok && sim.kind === 'revert') {
          return drop(-32521, `the op's inner call reverts in simulation; not relayed (the paymaster would pay for it): ${sim.reason}`, 'inner_revert');
        }
        if (!sim.ok) {
          if (anonymous) return drop(-32001, `API key required: anonymous access covers only sponsored ops that simulate (simulation_unavailable)`, 'simulation_unavailable');
          // Keyed operators (attestor, FL) keep their path while the node cannot simulate (G-19);
          // the sponsor simulates every mint before it signs.
          metrics.inc('bundler_gate_sponsored_op_rejects_total', { reason: 'simulation_unavailable_keyed_passed' });
          log('warn', 'sponsored op not simulable; keyed caller relayed', { ip, sender: op.sender, reason: sim.reason });
        }
      }
    }

    // ── Paymaster pre-check (item 14) ──────────────────────────────
    if (method === 'eth_sendUserOperation' && config.paymaster) {
      const op = (rpc.params?.[0] ?? {}) as RpcUserOpLike;
      const check = await precheckUserOp(
        {
          chainRpcUrl: config.chainRpcUrl,
          paymaster: config.paymaster,
          kind: config.paymasterKind ?? 'citrate',
          ...(config.entryPoint ? { entryPoint: config.entryPoint } : {}),
          failOpen: config.precheckFailOpen,
        },
        op,
      );
      if (!check.ok) {
        if (anon && send) await anon.release(send.opKey);
        metrics.inc('bundler_gate_precheck_rejects_total');
        log('warn', 'paymaster precheck reject', { ip, sender: op.sender, reason: check.reason });
        rpcError(res, id, -32002, `paymaster precheck: ${check.reason}`);
        return;
      }
      if (check.reason) {
        log('warn', 'paymaster precheck degraded', { reason: check.reason });
      }
    }

    if (anonymous && method === 'eth_sendUserOperation') {
      if (!anon || !send || !(await anon.reserveLookup(send))) {
        if (anon && send) await anon.release(send.opKey);
        metrics.inc('bundler_gate_sponsored_op_rejects_total', { reason: 'receipt_store_unavailable' });
        rpcError(res, id, -32003, 'receipt tracking unavailable; operation not relayed');
        return;
      }
    }

    // ── Proxy upstream ─────────────────────────────────────────────
    try {
      const upstream = await fetch(config.upstreamUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: raw,
        signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
      });
      const body = await upstream.text();
      if (anon && send) {
        const result = upstream.ok ? sendOutcome(body, id, send) : 'unknown';
        if (result === 'unknown') {
          metrics.inc('bundler_gate_upstream_errors_total');
          rpcError(res, id, -32003, 'operation delivery uncertain; check the receipt before any retry');
          return;
        }
        if (result === 'refused' && !(await anon.refused(send))) {
          metrics.inc('bundler_gate_anon_refused_total', { reason: 'receipt_cleanup_failed' });
        }
      }
      metrics.inc('bundler_gate_requests_total', {
        method,
        outcome: upstream.ok ? 'ok' : `http_${upstream.status}`,
      });
      log('info', 'rpc', {
        ip,
        method,
        status: upstream.status,
        ms: Date.now() - started,
        authed: keyValid,
        anonymous,
      });
      res.writeHead(upstream.status, { 'content-type': 'application/json' });
      res.end(body);
    } catch (err) {
      // Sending may have succeeded before the socket closed. Keep both the
      // receipt authorization and the original signed-operation duplicate guard.
      metrics.inc('bundler_gate_upstream_errors_total');
      log('error', 'upstream unreachable', { method, ...(send ? {} : { err: String(err) }) });
      rpcError(res, id, -32003, send ? 'operation delivery uncertain; check the receipt before any retry' : 'bundler upstream unreachable');
    }
  };
}

// ── boot ────────────────────────────────────────────────────────────

export function main(): void {
  const config = loadConfig();
  // Every chain read in the gate shares this transport policy (chain-rpc.ts).
  setChainRpcPolicy({ tls: config.chainRpcTls, allowPlaintextLocal: config.chainRpcAllowPlaintextLocal });
  const redis = new Redis(config.redisUrl);
  const metrics = createGateMetrics();

  const watcher = new AlertWatcher({
    chainRpcUrl: config.chainRpcUrl,
    ...(config.paymaster ? { paymaster: config.paymaster } : {}),
    ...(config.entryPoint ? { entryPoint: config.entryPoint } : {}),
    ...(config.operatorAddress ? { operatorAddress: config.operatorAddress } : {}),
    paymasterDepositAlertWei: config.paymasterDepositAlertWei,
    operatorBalanceAlertWei: config.operatorBalanceAlertWei,
    ...(config.alertWebhookUrl ? { alertWebhookUrl: config.alertWebhookUrl } : {}),
    metrics,
  });
  watcher.start();

  const handler = createGateHandler({ config, redis, metrics });
  const server = createServer((req, res) => {
    void handler(req, res).catch((err) => {
      log('error', 'handler crash', { err: String(err) });
      if (!res.headersSent) respondJson(res, 500, { error: 'internal' });
    });
  });
  // BUN-B-014: cap how long a client may hold a connection open sending its
  // request, so a slow-loris style upload cannot pin handlers indefinitely.
  server.requestTimeout = 30_000;
  server.headersTimeout = 15_000;
  server.listen(config.port, () => {
    log('info', 'bundler gate listening', {
      port: config.port,
      upstream: config.upstreamUrl,
      requireApiKey: config.requireApiKey,
      chainRpcTls: config.chainRpcTls,
    });
    const gas = gasSettingsReport(config);
    log(gas.level, gas.msg, gas.fields);
  });
}

// ESM entry check.
if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}
