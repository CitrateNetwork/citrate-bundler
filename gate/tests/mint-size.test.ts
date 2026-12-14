/**
 * Owner round 8 item 5: a member's STARK membership mint is a UserOp of about 630 KB (a
 * 622 KB proof inside execute(MemberSBTv2, 0, mint(...))), about 1.3 MB of JSON. The gate
 * accepts bodies up to MAX_LARGE_BODY_BYTES only for the two methods that carry a UserOp;
 * every other method keeps the 256 KiB cap. Real local upstream server; ioredis-mock.
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import RedisMock from 'ioredis-mock';

import { createGateHandler, MAX_BODY_BYTES, MAX_LARGE_BODY_BYTES } from '../src/server.js';
import { createGateMetrics } from '../src/metrics.js';
import type { GateConfig } from '../src/config.js';

let upstream: Server;
let gate: Server;
let gateUrl = '';
const seen: string[] = [];

beforeAll(async () => {
  upstream = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      seen.push(`${body.method}:${Buffer.concat(chunks).length}`);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: '0x' + 'ab'.repeat(32) }));
    });
  });
  await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => r()));
  const config: GateConfig = {
    port: 0,
    upstreamUrl: `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`,
    chainRpcUrl: 'http://127.0.0.1:9',
    chainRpcTls: 'required',
    chainRpcAllowPlaintextLocal: true,
    redisUrl: 'redis://mock',
    paymaster: null,
    entryPoint: '0x4a86659bdab24dc444c72fbbad4cd83491820e40',
    requireApiKey: false,
    ipLimitPerMinute: 60,
    keyLimitPerMinute: 600,
    precheckFailOpen: false,
    paymasterDepositAlertWei: 0n,
    operatorBalanceAlertWei: 0n,
    trustedProxies: [],
    selfServeKeys: false,
    mintContract: MINT,
  } as unknown as GateConfig;
  const handler = createGateHandler({ config, redis: new RedisMock() as never, metrics: createGateMetrics() });
  gate = createServer((req, res) => void handler(req, res));
  await new Promise<void>((r) => gate.listen(0, '127.0.0.1', () => r()));
  gateUrl = `http://127.0.0.1:${(gate.address() as AddressInfo).port}/rpc`;
});

afterAll(async () => {
  for (const s of [gate, upstream]) await new Promise<void>((r) => s.close(() => r()));
});

const MINT = '0x' + '5b'.repeat(20);
const w = (n: number) => n.toString(16).padStart(64, '0');
/** execute(MINT, 0, mint(...)) with an n-byte proof stand-in: the chain's wrapped-mint shape. */
const mintCall = (n: number) => {
  const inner = '0c8e0e23' + 'ab'.repeat(n);
  return `0xb61d27f6${MINT.slice(2).padStart(64, '0')}${w(0)}${w(0x60)}${w(inner.length / 2)}${inner}${'0'.repeat((64 - (inner.length % 64)) % 64)}`;
};
const op = (callDataBytes: number) => ({
  sender: '0x' + '11'.repeat(20),
  nonce: '0x1',
  callData: mintCall(callDataBytes),
  callGasLimit: '0x1',
  verificationGasLimit: '0x1',
  preVerificationGas: '0x1',
  maxFeePerGas: '0x1',
  maxPriorityFeePerGas: '0x1',
  signature: '0x',
});

async function post(method: string, params: unknown[]) {
  const r = await fetch(gateUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  return (await r.json()) as { result?: unknown; error?: { code: number; message: string } };
}

describe('large bodies only for UserOp methods', () => {
  it('pins the caps: 256 KiB normally, 3 MiB for a mint-sized UserOp', () => {
    expect(MAX_BODY_BYTES).toBe(256 * 1024);
    expect(MAX_LARGE_BODY_BYTES).toBe(3 * 1024 * 1024);
  });

  it('forwards a ~1.3 MB eth_sendUserOperation and eth_estimateUserOperationGas', async () => {
    for (const m of ['eth_sendUserOperation', 'eth_estimateUserOperationGas']) {
      const r = await post(m, [op(640_000), '0x4a86659bdab24dc444c72fbbad4cd83491820e40']);
      expect(r.error, m).toBeUndefined();
    }
    expect(seen.filter((s) => s.startsWith('eth_sendUserOperation')).length).toBe(1);
  });

  it('refuses a large op that is not the wrapped-mint shape, even self-paid (the chain would refuse its bundle)', async () => {
    const r = await post('eth_sendUserOperation', [{ ...op(10), callData: '0x' + 'ab'.repeat(300_000) }, '0x4a86659bdab24dc444c72fbbad4cd83491820e40']);
    expect(r.error?.code).toBe(-32602);
    expect(r.error?.message).toMatch(/size/);
  });

  it('refuses a large body for any other method, and anything over 3 MiB', async () => {
    const r = await post('eth_getUserOperationReceipt', ['0x' + 'ab'.repeat(200_000)]);
    expect(r.error?.message).toMatch(/too large/);
    const huge = await post('eth_sendUserOperation', [op(1_700_000), '0x4a86659bdab24dc444c72fbbad4cd83491820e40']).catch(() => null);
    if (huge) expect(huge.error?.message).toMatch(/too large/);
  });
});
