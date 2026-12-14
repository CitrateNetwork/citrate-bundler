/**
 * The gate's chain RPC hop requires the hybrid X25519MLKEM768 TLS group and fails closed
 * (federation#848 item 1).
 *
 * Red first: at the parent commit this file fails (the gate had no transport that could require
 * a group and no setting to refuse). Green: every chain read shares pq-rpc.ts (the sponsor's
 * transport), a classical-only endpoint is refused before any request is sent, and production
 * refuses any weaker setting.
 *
 * No mocks of our logic: the endpoints are real local TLS 1.3 servers, one offering only the
 * hybrid group and one offering only X25519, with a throwaway certificate generated per run.
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync } from 'node:fs';
import { createServer as createHttpsServer } from 'node:https';
import { type AddressInfo } from 'node:net';
import { connect as tlsConnect } from 'node:tls';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { chainRpcPolicy, chainRpcPost, RpcError, setChainRpcPolicy, STRICT_CHAIN_RPC_POLICY } from '../src/chain-rpc.js';
import { loadConfig } from '../src/config.js';
import { simulateInnerCalls } from '../src/inner-sim.js';
import { precheckUserOp, readAccountBalance, readPaymasterDeposit } from '../src/precheck.js';

const here = dirname(fileURLToPath(import.meta.url));
const SRC = join(here, '..', 'src');

const SENDER = '0x5ce327300221659b66323dc344c2275a7da756ff';
const PAYMASTER = '0x96bb6ca3b6a3e2e08a3557dfab6c7a29eb048373';
const ENTRY_POINT = '0x4a86659bdab24dc444c72fbbad4cd83491820e40';
const ONE = `0x${'0'.repeat(63)}1`;

interface TlsRpc {
  url: string;
  /** JSON-RPC requests that reached the handler. */
  requests(): number;
  close(): Promise<void>;
}

/** The key-exchange group a client with Node's default group list negotiates with `url`. */
function negotiatedGroup(url: string): Promise<string> {
  const u = new URL(url);
  return new Promise((resolve, reject) => {
    const s = tlsConnect({ host: u.hostname, port: Number(u.port), ca: cert, minVersion: 'TLSv1.3' }, () => {
      const name = (s.getEphemeralKeyInfo() as { name?: string }).name ?? '';
      s.end();
      resolve(name);
    });
    s.on('error', reject);
  });
}

let cert = '';
let key = '';
let hybrid: TlsRpc;
let classical: TlsRpc;

function tlsRpc(groups: string): Promise<TlsRpc> {
  let n = 0;
  const srv = createHttpsServer({ cert, key, ecdhCurve: groups, minVersion: 'TLSv1.3' }, (req, res) => {
    let b = '';
    req.on('data', (c) => (b += c));
    req.on('end', () => {
      n += 1;
      res.setHeader('content-type', 'application/json');
      // A chain that would say yes to everything: registered sender, funded deposit and balance.
      res.end(JSON.stringify({ jsonrpc: '2.0', id: (JSON.parse(b) as { id: number }).id, result: ONE }));
    });
  });
  return new Promise((resolve) =>
    srv.listen(0, '127.0.0.1', () =>
      resolve({
        url: `https://127.0.0.1:${(srv.address() as AddressInfo).port}`,
        requests: () => n,
        close: () =>
          new Promise<void>((r) => {
            srv.closeAllConnections?.();
            srv.close(() => r());
          }),
      }),
    ),
  );
}

beforeAll(async () => {
  const dir = mkdtempSync(join(tmpdir(), 'gate-tls-'));
  // Throwaway self-signed test certificate, generated per run (never committed).
  execFileSync(
    'openssl',
    [
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
      '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
      '-keyout', join(dir, 'k.pem'), '-out', join(dir, 'c.pem'),
    ],
    { stdio: 'ignore' },
  );
  cert = readFileSync(join(dir, 'c.pem'), 'utf8');
  key = readFileSync(join(dir, 'k.pem'), 'utf8');
  hybrid = await tlsRpc('X25519MLKEM768');
  classical = await tlsRpc('X25519');
});

afterAll(async () => {
  await hybrid?.close();
  await classical?.close();
});

const OP = { sender: SENDER, paymaster: PAYMASTER, paymasterData: '0x00' };
const SIM_OP = { sender: SENDER, callData: '0xdeadbeef', callGasLimit: '0x5208' };

describe('gate chain RPC: hybrid X25519MLKEM768 TLS is required', () => {
  it('fixtures: one endpoint negotiates only the hybrid group, the other only a classical one', async () => {
    expect(await negotiatedGroup(hybrid.url)).toBe('X25519MLKEM768');
    expect(await negotiatedGroup(classical.url)).toBe('X25519');
  });

  it('every chain read completes against an endpoint that offers the hybrid group', async () => {
    setChainRpcPolicy({ tls: 'required', allowPlaintextLocal: false, ca: cert });
    const cfg = { chainRpcUrl: hybrid.url, paymaster: PAYMASTER, entryPoint: ENTRY_POINT };
    expect(await precheckUserOp(cfg, OP)).toEqual({ ok: true });
    expect(await precheckUserOp({ ...cfg, kind: 'tok1b-verifying' }, { ...OP, paymasterData: `0x${'00'.repeat(12 + 1952 + 3309)}` })).toEqual({ ok: true });
    expect(await simulateInnerCalls(hybrid.url, ENTRY_POINT, SIM_OP)).toEqual({ ok: true });
    expect(await readAccountBalance(hybrid.url, SENDER)).toBe(1n);
    expect(await readPaymasterDeposit(cfg)).toBe(1n);
    // precheck 2 reads + tok1b 1 + simulation 1 + balance 1 + deposit 1, all on the endpoint
    // that completes a handshake only with the hybrid group.
    expect(hybrid.requests()).toBe(6);
  });

  it('a classical-only endpoint is refused by every chain read, and no request reaches it', async () => {
    setChainRpcPolicy({ tls: 'required', allowPlaintextLocal: false, ca: cert });
    const cfg = { chainRpcUrl: classical.url, paymaster: PAYMASTER, entryPoint: ENTRY_POINT };

    const pre = await precheckUserOp(cfg, OP);
    expect(pre.ok).toBe(false);
    expect(pre.reason).toMatch(/precheck unavailable/);
    const tok = await precheckUserOp({ ...cfg, kind: 'tok1b-verifying' }, { ...OP, paymasterData: `0x${'00'.repeat(12 + 1952 + 3309)}` });
    expect(tok.ok).toBe(false);

    const sim = await simulateInnerCalls(classical.url, ENTRY_POINT, SIM_OP);
    expect(sim).toMatchObject({ ok: false, kind: 'unavailable' });

    await expect(readAccountBalance(classical.url, SENDER)).rejects.toBeInstanceOf(RpcError);
    await expect(readPaymasterDeposit(cfg)).rejects.toBeInstanceOf(RpcError);
    await expect(chainRpcPost(classical.url, 'eth_chainId', [], 5_000)).rejects.toBeInstanceOf(RpcError);

    // Fail closed means the handshake never completed: the server saw no JSON-RPC request.
    expect(classical.requests()).toBe(0);
  });

  it('the same classical-only endpoint answers only under the explicit non-production "preferred" setting', async () => {
    setChainRpcPolicy({ tls: 'preferred', allowPlaintextLocal: false, ca: cert });
    const before = classical.requests();
    expect(await readAccountBalance(classical.url, SENDER)).toBe(1n);
    expect(classical.requests()).toBe(before + 1);
  });

  it('the default policy is the strict one: no plaintext, hybrid group only', async () => {
    expect(STRICT_CHAIN_RPC_POLICY).toEqual({ tls: 'required', allowPlaintextLocal: false });
    setChainRpcPolicy(STRICT_CHAIN_RPC_POLICY);
    expect(chainRpcPolicy()).toEqual(STRICT_CHAIN_RPC_POLICY);
    await expect(chainRpcPost('http://127.0.0.1:8545', 'eth_chainId', [], 1_000)).rejects.toBeInstanceOf(RpcError);
    await expect(chainRpcPost('http://rpc.citrate.ai', 'eth_chainId', [], 1_000)).rejects.toBeInstanceOf(RpcError);
    const pre = await precheckUserOp({ chainRpcUrl: 'http://127.0.0.1:8545', paymaster: PAYMASTER, entryPoint: ENTRY_POINT }, OP);
    expect(pre.ok).toBe(false);
  });

  it('plaintext is never allowed to a public host, even with the local-devnet setting', async () => {
    setChainRpcPolicy({ tls: 'required', allowPlaintextLocal: true });
    await expect(chainRpcPost('http://rpc.citrate.ai', 'eth_chainId', [], 1_000)).rejects.toBeInstanceOf(RpcError);
  });
});

describe('gate config: the chain RPC transport cannot be weakened in production', () => {
  const prod = {
    NODE_ENV: 'production',
    GATE_REDIS_URL: 'redis://x',
    CITRATE_AA_PAYMASTER: PAYMASTER,
    BUNDLER_ENTRYPOINT: ENTRY_POINT,
  } as NodeJS.ProcessEnv;
  const dev = { ...prod, NODE_ENV: 'test' } as NodeJS.ProcessEnv;

  it('defaults to required, https, no plaintext', () => {
    const c = loadConfig({ ...prod });
    expect(c.chainRpcTls).toBe('required');
    expect(c.chainRpcAllowPlaintextLocal).toBe(false);
    expect(c.chainRpcUrl).toBe('https://rpc.citrate.ai');
  });

  it('production refuses "preferred" and the plaintext-local setting', () => {
    expect(() => loadConfig({ ...prod, GATE_CHAIN_RPC_TLS: 'preferred' })).toThrow(/GATE_CHAIN_RPC_TLS/);
    expect(() =>
      loadConfig({ ...prod, BUNDLER_NETWORK_RPC: 'http://127.0.0.1:8545', GATE_CHAIN_RPC_ALLOW_PLAINTEXT_LOCAL: 'true' }),
    ).toThrow(/GATE_CHAIN_RPC_ALLOW_PLAINTEXT_LOCAL/);
  });

  it('every environment refuses a malformed setting and a plain-http RPC without the explicit local setting', () => {
    for (const env of [prod, dev]) {
      expect(() => loadConfig({ ...env, GATE_CHAIN_RPC_TLS: 'off' })).toThrow(/GATE_CHAIN_RPC_TLS/);
      expect(() => loadConfig({ ...env, GATE_CHAIN_RPC_ALLOW_PLAINTEXT_LOCAL: 'yes' })).toThrow(/GATE_CHAIN_RPC_ALLOW_PLAINTEXT_LOCAL/);
      expect(() => loadConfig({ ...env, BUNDLER_NETWORK_RPC: 'http://127.0.0.1:8545' })).toThrow(/BUNDLER_NETWORK_RPC/);
      expect(() => loadConfig({ ...env, BUNDLER_NETWORK_RPC: 'http://rpc.citrate.ai', GATE_CHAIN_RPC_ALLOW_PLAINTEXT_LOCAL: 'true' })).toThrow(
        /BUNDLER_NETWORK_RPC/,
      );
      expect(() => loadConfig({ ...env, BUNDLER_NETWORK_RPC: 'not a url' })).toThrow(/BUNDLER_NETWORK_RPC/);
    }
  });

  it('a devnet may use "preferred" or a private plain-http RPC only outside production', () => {
    expect(loadConfig({ ...dev, GATE_CHAIN_RPC_TLS: 'preferred' }).chainRpcTls).toBe('preferred');
    const c = loadConfig({ ...dev, BUNDLER_NETWORK_RPC: 'http://10.0.0.5:8545', GATE_CHAIN_RPC_ALLOW_PLAINTEXT_LOCAL: 'true' });
    expect(c.chainRpcAllowPlaintextLocal).toBe(true);
  });
});

describe('tripwires: one transport for the chain RPC', () => {
  const sources = readdirSync(SRC).filter((f) => f.endsWith('.ts'));
  const read = (f: string) => readFileSync(join(SRC, f), 'utf8');

  it('no gate source reaches the chain RPC through the global fetch', () => {
    // fetch stays only for the two non-chain hops: the upstream bundler on the compose network
    // (server.ts) and the operator's alert webhook (alerts.ts).
    const withFetch = sources.filter((f) => read(f).includes('fetch(')).sort();
    expect(withFetch).toEqual(['alerts.ts', 'server.ts']);
    for (const f of withFetch) expect(read(f)).not.toMatch(/fetch\(\s*(config\.|args\.|this\.args\.)?chainRpcUrl/);
  });

  it('only chain-rpc.ts builds a transport, and the chain readers all use it', () => {
    const builders = sources.filter((f) => f !== 'pq-rpc.ts' && read(f).includes('createRpcPost(')).sort();
    expect(builders).toEqual(['chain-rpc.ts']);
    for (const f of ['precheck.ts', 'inner-sim.ts', 'anon-sponsored.ts']) expect(read(f)).toContain('chainRpcPost(');
  });

  it('every chain method a gate source sends goes through chainRpcPost or the client built on it', () => {
    // Method names also appear in allow-lists and comparisons; a SEND is a call whose first or
    // third argument is the method literal. Any new one must be one of these two shapes.
    const code = (f: string) =>
      read(f)
        .split('\n')
        .filter((l) => !/^\s*(\*|\/\/|\/\*)/.test(l))
        .join('\n');
    const sends: string[] = [];
    for (const f of sources.filter((x) => x !== 'pq-rpc.ts' && x !== 'chain-rpc.ts')) {
      for (const m of code(f).match(/[A-Za-z_.]+\((?:\s*[A-Za-z_.]+,)?\s*'eth_(?:call|getCode|getBalance|chainId|getBlockByNumber|getLogs|getTransactionReceipt|getTransactionCount|estimateGas|gasPrice|sendRawTransaction)'/g) ?? []) {
        sends.push(`${f}: ${m.replace(/\s+/g, ' ')}`);
      }
    }
    expect(sends.length).toBeGreaterThanOrEqual(7);
    for (const s of sends) expect(s).toMatch(/: (chainRpcPost\((rpcUrl|chainRpcUrl), |rpc\()'eth_/);
    // The one local client in anon-sponsored.ts is chainRpcPost with the configured URL.
    expect(read('anon-sponsored.ts')).toContain('body = await chainRpcPost(chainRpcUrl, method, params, CHAIN_CALL_TIMEOUT_MS);');
  });

  it('gate/src/pq-rpc.ts is byte-identical to sponsor/src/pq-rpc.ts', () => {
    const sponsor = readFileSync(join(here, '..', '..', 'sponsor', 'src', 'pq-rpc.ts'), 'utf8');
    expect(read('pq-rpc.ts')).toBe(sponsor);
    expect(sponsor).toContain("ecdhCurve: opts.tls === 'required' ? PQ_GROUP : `${PQ_GROUP}:X25519`");
    expect(sponsor).toContain("minVersion: 'TLSv1.3'");
  });

  it('the gate image and CI run a Node with the hybrid group (24)', () => {
    const dockerfile = readFileSync(join(here, '..', 'Dockerfile'), 'utf8');
    const froms = dockerfile.split('\n').filter((l) => l.startsWith('FROM '));
    expect(froms.length).toBe(2);
    for (const l of froms) expect(l.startsWith('FROM node:24-alpine')).toBe(true);
    const ci = readFileSync(join(here, '..', '..', '.github', 'workflows', 'ci.yml'), 'utf8');
    const gateJob = ci.slice(ci.indexOf('working-directory: gate'), ci.indexOf('js-sponsor:'));
    expect(gateJob).toContain("node-version: '24'");
  });
});
