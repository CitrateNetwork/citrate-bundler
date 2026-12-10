import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { createServer as createHttpsServer } from 'node:https';
import { type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { toHex } from 'viem';

import { createRpc, isPrivateHost, RpcError } from '../src/chain.js';
import { createLogger } from '../src/log.js';
import { createSponsorServer } from '../src/server.js';
import { createSponsor } from '../src/sponsor.js';
import { CHAIN_ID, ENTRY_POINT, FakeChain, memRedis, rpcOp, testConfig, testKey, KYC_VERIFIED } from './helpers.js';

function startSponsor(envOver: Record<string, string> = {}) {
  const key = testKey();
  const chain = new FakeChain(key);
  const redis = memRedis();
  const config = testConfig({ SPONSOR_TRUSTED_PROXIES: '127.0.0.1', SPONSOR_IP_LIMIT_PER_MINUTE: '2', ...envOver });
  const log = createLogger(() => {});
  const sponsor = createSponsor({ kyc: KYC_VERIFIED, config, key, chain, redis, log });
  const server = createSponsorServer({ config, sponsor, chain, key, redis, log });
  return new Promise<{ url: string; chain: FakeChain; close(): void }>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const port = (server.address() as AddressInfo).port;
      resolve({ url: `http://127.0.0.1:${port}`, chain, close: () => server.close() });
    });
  });
}

async function rpc(url: string, method: string, params: unknown[], headers: Record<string, string> = {}) {
  const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  return (await r.json()) as { result?: unknown; error?: { code: number; message: string; data?: unknown } };
}

describe('HTTP surface', () => {
  it('serves the ERC-7677 methods and refuses everything else', async () => {
    const s = await startSponsor();
    try {
      const ok = await rpc(s.url, 'pm_getPaymasterData', [rpcOp(), ENTRY_POINT, toHex(CHAIN_ID), {}]);
      expect((ok.result as { paymasterData: string }).paymasterData).toMatch(/^0x/);
      expect((await rpc(s.url, 'pm_supportedEntryPoints', [])).result).toEqual([ENTRY_POINT]);
      expect((await rpc(s.url, 'eth_sendUserOperation', [])).error?.code).toBe(-32601);
      const big = await fetch(s.url, { method: 'POST', body: 'x'.repeat(70 * 1024) }).catch(() => null);
      if (big) expect(big.status).toBe(413);
      expect((await fetch(`${s.url}/other`)).status).toBe(404);
    } finally {
      s.close();
    }
  });

  it('counts by X-Real-IP only from a trusted proxy and never by X-Forwarded-For', async () => {
    const s = await startSponsor();
    try {
      const call = (h: Record<string, string>) => rpc(s.url, 'pm_getPaymasterStubData', [rpcOp(), ENTRY_POINT, toHex(CHAIN_ID)], h);
      // 127.0.0.1 is trusted here, so X-Real-IP separates the clients.
      for (let i = 0; i < 2; i++) expect((await call({ 'x-real-ip': '198.51.100.1' })).result).toBeDefined();
      expect((await call({ 'x-real-ip': '198.51.100.1' })).error?.code).toBe(-32005);
      expect((await call({ 'x-real-ip': '198.51.100.2' })).result).toBeDefined();
    } finally {
      s.close();
    }
    const u = await startSponsor({ SPONSOR_TRUSTED_PROXIES: '' });
    try {
      const call = (h: Record<string, string>) => rpc(u.url, 'pm_getPaymasterStubData', [rpcOp(), ENTRY_POINT, toHex(CHAIN_ID)], h);
      await call({ 'x-forwarded-for': '1.1.1.1', 'x-real-ip': '1.1.1.1' });
      await call({ 'x-forwarded-for': '2.2.2.2', 'x-real-ip': '2.2.2.2' });
      // Untrusted peer: both headers ignored, all three count against the socket address.
      expect((await call({ 'x-forwarded-for': '3.3.3.3', 'x-real-ip': '3.3.3.3' })).error?.code).toBe(-32005);
    } finally {
      u.close();
    }
  });

  it('/healthz is 200 when the service can sponsor and 503 otherwise', async () => {
    const s = await startSponsor();
    try {
      const h = await fetch(`${s.url}/healthz`);
      expect(h.status).toBe(200);
      const body = (await h.json()) as Record<string, unknown>;
      expect(body.keyMatches).toBe(true);
      expect(JSON.stringify(body)).not.toMatch(/[0-9a-f]{200}/);
      s.chain.state.paused = true;
      expect((await fetch(`${s.url}/healthz`)).status).toBe(503);
      s.chain.state.paused = false;
      s.chain.state.deposit = 1n;
      expect((await fetch(`${s.url}/healthz`)).status).toBe(503);
      s.chain.state.deposit = 10n ** 19n;
      s.chain.state.sponsorPkHash = testKey(2).publicKeyHash;
      expect((await fetch(`${s.url}/healthz`)).status).toBe(503);
    } finally {
      s.close();
    }
  });
});

describe('outbound RPC transport: hybrid PQ TLS', () => {
  let dir = '';
  let cert = '';
  let key = '';
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'pwf-tls-'));
    // Throwaway self-signed test certificate, generated per run (never committed).
    execFileSync('openssl', [
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
      '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
      '-keyout', join(dir, 'k.pem'), '-out', join(dir, 'c.pem'),
    ], { stdio: 'ignore' });
    cert = readFileSync(join(dir, 'c.pem'), 'utf8');
    key = readFileSync(join(dir, 'k.pem'), 'utf8');
  });
  afterAll(() => {});

  function tlsServer(groups: string) {
    const srv = createHttpsServer({ cert, key, ecdhCurve: groups, minVersion: 'TLSv1.3' }, (req, res) => {
      let b = '';
      req.on('data', (c) => (b += c));
      req.on('end', () => {
        const groupName = (req.socket as unknown as { getEphemeralKeyInfo?: () => { name?: string } }).getEphemeralKeyInfo?.()?.name ?? '';
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ jsonrpc: '2.0', id: JSON.parse(b).id, result: groupName || '0x1' }));
      });
    });
    return new Promise<{ url: string; close(): void }>((resolve) =>
      srv.listen(0, '127.0.0.1', () => resolve({ url: `https://127.0.0.1:${(srv.address() as AddressInfo).port}`, close: () => srv.close() })),
    );
  }

  it('required: completes the handshake only with X25519MLKEM768', async () => {
    const pq = await tlsServer('X25519MLKEM768');
    const classical = await tlsServer('X25519');
    try {
      await expect(createRpc({ url: pq.url, tls: 'required', allowPlaintextLocal: false, ca: cert })('eth_chainId', [])).resolves.toBeDefined();
      await expect(createRpc({ url: classical.url, tls: 'required', allowPlaintextLocal: false, ca: cert })('eth_chainId', [])).rejects.toBeInstanceOf(
        RpcError,
      );
      // preferred falls back to X25519 for a server without the hybrid group (never in production).
      await expect(createRpc({ url: classical.url, tls: 'preferred', allowPlaintextLocal: false, ca: cert })('eth_chainId', [])).resolves.toBeDefined();
    } finally {
      pq.close();
      classical.close();
    }
  });

  it('plain http only for a private devnet address with the explicit flag', () => {
    expect(() => createRpc({ url: 'http://rpc.citrate.ai', tls: 'required', allowPlaintextLocal: true })).toThrow(RpcError);
    expect(() => createRpc({ url: 'http://127.0.0.1:8545', tls: 'required', allowPlaintextLocal: false })).toThrow(RpcError);
    expect(() => createRpc({ url: 'http://127.0.0.1:8545', tls: 'required', allowPlaintextLocal: true })).not.toThrow();
    expect(() => createRpc({ url: 'ftp://x', tls: 'required', allowPlaintextLocal: true })).toThrow(RpcError);
    expect(isPrivateHost('10.1.2.3')).toBe(true);
    expect(isPrivateHost('172.32.0.1')).toBe(false);
    expect(isPrivateHost('8.8.8.8')).toBe(false);
  });
});
