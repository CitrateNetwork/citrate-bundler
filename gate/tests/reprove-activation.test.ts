/**
 * The chain's wrapped re-proof rule (citrate-chain tx_size, owner decision 2026-12-20 "consensus
 * fix in rc.3"): from a fixed TOK1B activation height a PQAccount-wrapped MemberSBTv2.reprove gets
 * the large-input cap. The gate admits a large wrapped reprove once the next block (tip + 1) is at
 * or above GATE_REPROVE_ACTIVATION_HEIGHT, as the node's mempool does, and fails closed when the
 * tip cannot be read. Real local upstream server; ioredis-mock; injected clock for the handler.
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import RedisMock from 'ioredis-mock';

import { loadConfig, type GateConfig } from '../src/config.js';
import { createGateHandler } from '../src/server.js';
import { createGateMetrics } from '../src/metrics.js';
import { createReproveClock, parseActivationHeight, reproveActiveAt, type ReproveClock } from '../src/reprove-activation.js';

const H = 2_400_000n;

describe('activation height parsing and the pure rule', () => {
  it('parses a positive decimal height; empty = unset; anything else throws', () => {
    expect(parseActivationHeight(undefined, 'X')).toBeUndefined();
    expect(parseActivationHeight('  ', 'X')).toBeUndefined();
    expect(parseActivationHeight('2400000', 'X')).toBe(H);
    for (const bad of ['0', '-5', '1e6', '0x1b7740', 'soon', '1800000.0']) expect(() => parseActivationHeight(bad, 'X'), bad).toThrow(/X/);
  });

  it('inclusive at the height; never without one', () => {
    expect(reproveActiveAt(undefined, 10n ** 9n)).toBe(false);
    expect(reproveActiveAt(H, H - 1n)).toBe(false);
    expect(reproveActiveAt(H, H)).toBe(true);
    expect(reproveActiveAt(H, H + 1n)).toBe(true);
  });
});

describe('createReproveClock', () => {
  it('reads tip + 1 against the height, caches the tip, and fails closed', async () => {
    let tip: bigint | null = H - 2n;
    let reads = 0;
    let t = 0;
    const clock = createReproveClock({
      height: H,
      now: () => t,
      cacheMs: 5_000,
      blockNumber: async () => {
        reads += 1;
        if (tip === null) throw new Error('down');
        return tip;
      },
    });
    expect(await clock.active()).toBe(false); // next block H - 1
    tip = H - 1n;
    expect(await clock.active()).toBe(false); // cached
    expect(reads).toBe(1);
    t = 5_000;
    expect(await clock.active()).toBe(true); // next block H
    expect(reads).toBe(2);
    tip = null;
    t = 10_000;
    expect(await clock.active()).toBe(false); // unreadable: refused
    tip = H + 100n;
    t = 10_001; // a failed read is not cached
    expect(await clock.active()).toBe(true);
  });

  it('with no height it never reads the chain', async () => {
    let reads = 0;
    const clock = createReproveClock({ height: undefined, blockNumber: async () => ((reads += 1), H * 2n) });
    expect(await clock.active()).toBe(false);
    expect(reads).toBe(0);
  });
});

describe('gate config', () => {
  const env = (over: Record<string, string>) => ({
    NODE_ENV: 'test',
    GATE_REDIS_URL: 'redis://localhost:6379',
    BUNDLER_NETWORK_RPC: 'https://rpc.citrate.ai',
    ...over,
  });
  it('reads GATE_REPROVE_ACTIVATION_HEIGHT and refuses the old switch', () => {
    expect(loadConfig(env({})).reproveActivationHeight).toBeUndefined();
    expect(loadConfig(env({ GATE_REPROVE_ACTIVATION_HEIGHT: '2400000' })).reproveActivationHeight).toBe(H);
    expect(() => loadConfig(env({ GATE_REPROVE_ACTIVATION_HEIGHT: 'soon' }))).toThrow(/GATE_REPROVE_ACTIVATION_HEIGHT/);
    expect(() => loadConfig(env({ GATE_LARGE_REPROVE: 'true' }))).toThrow(/GATE_LARGE_REPROVE is replaced/);
  });
});

// ── The handler: a large wrapped reprove goes upstream only while the clock says active ──
const MINT = '0x' + '5b'.repeat(20);
const w = (n: number) => n.toString(16).padStart(64, '0');
const call = (selector: string, dest: string, value: number, n: number) => {
  const inner = selector + 'ab'.repeat(n);
  return `0xb61d27f6${dest.slice(2).padStart(64, '0')}${w(value)}${w(0x60)}${w(inner.length / 2)}${inner}${'0'.repeat((64 - (inner.length % 64)) % 64)}`;
};
const op = (callData: string) => ({
  sender: '0x' + '11'.repeat(20),
  nonce: '0x1',
  callData,
  callGasLimit: '0x1',
  verificationGasLimit: '0x1',
  preVerificationGas: '0x1',
  maxFeePerGas: '0x1',
  maxPriorityFeePerGas: '0x1',
  signature: '0x',
});

let upstream: Server;
let gate: Server;
let gateUrl = '';
let active = false;
let clockReads = 0;
const forwarded: string[] = [];

beforeAll(async () => {
  upstream = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      forwarded.push(body.method);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: '0x' + 'ab'.repeat(32) }));
    });
  });
  await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => r()));
  const config = {
    port: 0,
    upstreamUrl: `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`,
    chainRpcUrl: 'http://127.0.0.1:9',
    chainRpcTls: 'required',
    chainRpcAllowPlaintextLocal: true,
    redisUrl: 'redis://mock',
    paymaster: null,
    entryPoint: '0x4a86659bdab24dc444c72fbbad4cd83491820e40',
    requireApiKey: false,
    ipLimitPerMinute: 600,
    keyLimitPerMinute: 600,
    precheckFailOpen: false,
    paymasterDepositAlertWei: 0n,
    operatorBalanceAlertWei: 0n,
    trustedProxies: [],
    selfServeKeys: false,
    mintContract: MINT,
    reproveActivationHeight: H,
  } as unknown as GateConfig;
  const reproveClock: ReproveClock = {
    async active() {
      clockReads += 1;
      return active;
    },
  };
  const handler = createGateHandler({ config, redis: new RedisMock() as never, metrics: createGateMetrics(), reproveClock });
  gate = createServer((req, res) => void handler(req, res));
  await new Promise<void>((r) => gate.listen(0, '127.0.0.1', () => r()));
  gateUrl = `http://127.0.0.1:${(gate.address() as AddressInfo).port}/rpc`;
});

afterAll(async () => {
  for (const s of [gate, upstream]) await new Promise<void>((r) => s.close(() => r()));
});

async function send(callData: string) {
  const r = await fetch(gateUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_sendUserOperation', params: [op(callData), '0x4a86659bdab24dc444c72fbbad4cd83491820e40'] }),
  });
  return (await r.json()) as { result?: unknown; error?: { code: number; message: string } };
}

describe('gate handler: large wrapped reprove', () => {
  const reprove = call('c2f397d9', MINT, 0, 622_038);

  it('refused before the height', async () => {
    active = false;
    const r = await send(reprove);
    expect(r.error?.code).toBe(-32602);
    expect(r.error?.message).toMatch(/size/);
  });

  it('forwarded from the height', async () => {
    active = true;
    const before = forwarded.length;
    const r = await send(reprove);
    expect(r.error).toBeUndefined();
    expect(forwarded.length).toBe(before + 1);
  });

  it('look-alikes stay refused from the height, and never read the clock', async () => {
    active = true;
    const reads = clockReads;
    for (const cd of [call('c2f397d9', '0x' + '33'.repeat(20), 0, 622_038), call('c2f397d9', MINT, 1, 622_038), call('c2f397d8', MINT, 0, 622_038)]) {
      const r = await send(cd);
      expect(r.error?.code).toBe(-32602);
    }
    expect(clockReads).toBe(reads);
  });

  it('a wrapped mint never reads the clock', async () => {
    active = false;
    const reads = clockReads;
    const r = await send(call('0c8e0e23', MINT, 0, 622_038));
    expect(r.error).toBeUndefined();
    expect(clockReads).toBe(reads);
  });
});
