/**
 * The paymaster sponsorship HTTP service (citrate-bundler compose service `sponsor`, behind
 * Caddy at https://<BUNDLER_HOST>/paymaster).
 *
 *   POST /          JSON-RPC 2.0: pm_getPaymasterStubData, pm_getPaymasterData (ERC-7677),
 *                   pm_supportedEntryPoints. Nothing else (-32601).
 *   GET  /healthz   200 when the service can sponsor: RPC reachable on the right chain, the
 *                   paymaster live with OUR key hash and entry point, deposit >= floor, factory
 *                   implementation == the pinned one, Redis up, budget left. 503 otherwise.
 *                   Reports public facts only (addresses, key hash, amounts).
 *
 * Client IP: the socket address, or X-Real-IP only when the socket peer is a trusted proxy
 * (SPONSOR_TRUSTED_PROXIES; Caddy on the compose network). Never X-Forwarded-For.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';

import { type ChainReader } from './chain.js';
import { type SponsorConfig } from './config.js';
import { budgetUsedWei, type LimitsRedis } from './limits.js';
import { type Logger } from './log.js';
import { isTrustedProxy } from './netmatch.js';
import { ERR_INTERNAL, SponsorError, type Sponsor } from './sponsor.js';
import { type SponsorKey } from './sponsor-key.js';

const MAX_BODY_BYTES = 64 * 1024;
/**
 * A body over MAX_BODY_BYTES is read up to this size and accepted only for the two pm_
 * methods (a STARK mint op is ~1.3 MB of JSON; sponsor.ts admits its callData only in the
 * mint shape). Owner round 8 item 5.
 */
export const MAX_LARGE_BODY_BYTES = 3 * 1024 * 1024;
const LARGE_BODY_METHODS = new Set(['pm_getPaymasterStubData', 'pm_getPaymasterData']);

export interface ServerDeps {
  config: SponsorConfig;
  sponsor: Sponsor;
  chain: ChainReader;
  key: SponsorKey;
  redis: LimitsRedis & { ping(): Promise<string> };
  log: Logger;
  now?: () => number;
}

export function clientIp(req: IncomingMessage, trusted: string[]): string {
  const peer = req.socket.remoteAddress ?? 'unknown';
  if (isTrustedProxy(peer, trusted)) {
    const real = req.headers['x-real-ip'];
    if (typeof real === 'string' && real.trim() && real.length <= 64) return real.trim();
  }
  return peer;
}

function send(res: ServerResponse, status: number, body: unknown): void {
  const s = JSON.stringify(body);
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(s);
}

function readBody(req: IncomingMessage): Promise<string | null> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let done = false;
    req.on('data', (c: Buffer) => {
      size += c.length;
      if (size > MAX_LARGE_BODY_BYTES) {
        if (!done) {
          done = true;
          resolve(null);
        }
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!done) {
        done = true;
        resolve(Buffer.concat(chunks).toString('utf8'));
      }
    });
    req.on('error', () => {
      if (!done) {
        done = true;
        resolve(null);
      }
    });
  });
}

export async function health(deps: ServerDeps): Promise<{ ok: boolean; checks: Record<string, unknown> }> {
  const { config, chain, key, redis } = deps;
  const checks: Record<string, unknown> = { sponsorPkHash: key.publicKeyHash, paymaster: config.paymaster };
  let ok = true;
  try {
    const chainId = await chain.chainId();
    checks.chainId = chainId.toString();
    if (chainId !== config.chainId) ok = false;
    const t = await chain.latestTimestamp();
    const host = BigInt(Math.floor((deps.now ?? Date.now)() / 1000));
    const drift = t > host ? t - host : host - t;
    checks.clockDriftSec = drift.toString();
    if (config.maxChainClockDriftSec !== null && drift > BigInt(config.maxChainClockDriftSec)) ok = false;
    const s = await chain.paymasterState();
    checks.paused = s.paused;
    checks.keyMatches = s.sponsorPkHash.toLowerCase() === key.publicKeyHash.toLowerCase();
    checks.entryPointMatches = s.entryPoint.toLowerCase() === config.entryPoint.toLowerCase();
    checks.deposit = s.deposit.toString();
    checks.depositFloor = config.depositFloorWei.toString();
    checks.depositAboveFloor = s.deposit >= config.depositFloorWei;
    const impl = await chain.factoryImplementation();
    checks.implementationMatches = impl.toLowerCase() === config.implementation.toLowerCase();
    if (s.paused || !checks.keyMatches || !checks.entryPointMatches || !checks.depositAboveFloor || !checks.implementationMatches) {
      ok = false;
    }
  } catch {
    checks.rpc = 'unreachable';
    ok = false;
  }
  try {
    await redis.ping();
    const used = await budgetUsedWei(redis, (deps.now ?? Date.now)());
    checks.budgetUsed = used.toString();
    checks.budgetCap = config.dailyBudgetWei.toString();
    if (used >= config.dailyBudgetWei) ok = false;
  } catch {
    checks.redis = 'unreachable';
    ok = false;
  }
  return { ok, checks };
}

export function createSponsorServer(deps: ServerDeps): Server {
  const { config, sponsor, log } = deps;
  return createServer(async (req, res) => {
    try {
      const path = (req.url ?? '/').split('?')[0];
      if (req.method === 'GET' && path === '/healthz') {
        const h = await health(deps);
        send(res, h.ok ? 200 : 503, { status: h.ok ? 'ok' : 'degraded', ...h.checks });
        return;
      }
      if (req.method !== 'POST' || path !== '/') {
        send(res, 404, { error: 'not found' });
        return;
      }
      const ip = clientIp(req, config.trustedProxies);
      const raw = await readBody(req);
      if (raw === null) {
        send(res, 413, { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'request too large' } });
        return;
      }
      const tooLarge = () => send(res, 413, { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'request too large' } });
      let msg: { id?: unknown; method?: unknown; params?: unknown };
      try {
        msg = JSON.parse(raw) as typeof msg;
      } catch {
        if (Buffer.byteLength(raw) > MAX_BODY_BYTES) {
          tooLarge();
          return;
        }
        send(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } });
        return;
      }
      if (typeof msg !== 'object' || msg === null || Array.isArray(msg)) {
        send(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'one JSON-RPC request per call' } });
        return;
      }
      if (Buffer.byteLength(raw) > MAX_BODY_BYTES && !LARGE_BODY_METHODS.has(String(msg.method))) {
        tooLarge();
        return;
      }
      const id = typeof msg.id === 'number' || typeof msg.id === 'string' ? msg.id : null;
      try {
        let result: unknown;
        if (msg.method === 'pm_getPaymasterStubData') result = await sponsor.stub(msg.params, ip);
        else if (msg.method === 'pm_getPaymasterData') result = await sponsor.sign(msg.params, ip);
        else if (msg.method === 'pm_supportedEntryPoints') result = [config.entryPoint];
        else {
          send(res, 200, { jsonrpc: '2.0', id, error: { code: -32601, message: 'method not found' } });
          return;
        }
        send(res, 200, { jsonrpc: '2.0', id, result });
      } catch (e) {
        const err = e instanceof SponsorError ? e : new SponsorError(ERR_INTERNAL, 'internal_error');
        if (!(e instanceof SponsorError)) log('error', 'sponsor.unhandled', { name: (e as Error)?.name ?? 'unknown' });
        send(res, 200, {
          jsonrpc: '2.0',
          id,
          error: {
            code: err.code,
            message: err.reason,
            ...(err.retryAfterSec !== undefined ? { data: { retryAfterSec: err.retryAfterSec } } : {}),
          },
        });
      }
    } catch {
      if (!res.headersSent) send(res, 500, { error: 'internal' });
    }
  });
}
