/**
 * The TOK1B block-0 Tok1bVerifyingPaymaster (owner R7 8b) is not the CitratePaymaster: it has no
 * `isRegistered` registry and no category byte. Its paymasterData is exactly
 * validUntil (6) | validAfter (6) | ML-DSA-65 pk (1952) | signature (3309) = 5273 bytes, and the
 * sponsorship decision is the sponsor service's (sponsor/). The gate pre-check for this kind
 * only refuses ops that are certain to fail: a wrong paymasterData length, or no EntryPoint
 * deposit. It must never call `isRegistered` (the call reverts on this contract, which would
 * refuse every sponsored op).
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { loadConfig } from '../src/config.js';
import { precheckUserOp } from '../src/precheck.js';

const PAYMASTER = '0x9a70000000000000000000000000000000000001';
const ENTRY_POINT = '0x0000000071727de22e5e9d8baf0edac6f37da032';
const SENDER = '0x5ce327300221659b66323dc344c2275a7da756ff';
const TOK1B_DATA = `0x${'11'.repeat(12)}${'22'.repeat(1952)}${'33'.repeat(3309)}`;

let chain: { server: Server; url: string };
let deposit = 10n ** 18n;
const calls: string[] = [];

beforeAll(async () => {
  chain = await new Promise((resolve) => {
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const data: string = body.params?.[0]?.data ?? '';
        calls.push(data.slice(0, 10));
        res.writeHead(200, { 'content-type': 'application/json' });
        if (data.startsWith('0xc3c5a547')) {
          // isRegistered does not exist on the TOK1B paymaster: the call reverts.
          res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, error: { code: 3, message: 'execution reverted' } }));
          return;
        }
        res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: `0x${deposit.toString(16).padStart(64, '0')}` }));
      });
    });
    server.listen(0, '127.0.0.1', () => resolve({ server, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}` }));
  });
});

afterAll(() => chain.server.close());

const cfg = () => ({ chainRpcUrl: chain.url, paymaster: PAYMASTER, entryPoint: ENTRY_POINT, kind: 'tok1b-verifying' as const });

describe('paymaster precheck: TOK1B verifying paymaster', () => {
  it('passes a well-formed sponsored op without asking for a registry', async () => {
    calls.length = 0;
    deposit = 10n ** 18n;
    const r = await precheckUserOp(cfg(), { sender: SENDER, paymaster: PAYMASTER, paymasterData: TOK1B_DATA });
    expect(r).toEqual({ ok: true });
    expect(calls).not.toContain('0xc3c5a547');
    expect(calls).toContain('0x70a08231');
  });

  it('refuses a wrong paymasterData length (the contract would revert)', async () => {
    for (const d of ['0x00', `${TOK1B_DATA}00`, TOK1B_DATA.slice(0, -2)]) {
      const r = await precheckUserOp(cfg(), { sender: SENDER, paymaster: PAYMASTER, paymasterData: d });
      expect(r.ok).toBe(false);
      expect(r.reason).toMatch(/5273 bytes/);
    }
  });

  it('refuses when the paymaster has no EntryPoint deposit', async () => {
    deposit = 0n;
    const r = await precheckUserOp(cfg(), { sender: SENDER, paymaster: PAYMASTER, paymasterData: TOK1B_DATA });
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/no EntryPoint deposit/);
    deposit = 10n ** 18n;
  });

  it('the CitratePaymaster kind stays the default and unchanged', async () => {
    const r = await precheckUserOp(
      { chainRpcUrl: chain.url, paymaster: PAYMASTER, entryPoint: ENTRY_POINT },
      { sender: SENDER, paymaster: PAYMASTER, paymasterData: TOK1B_DATA },
    );
    expect(r.ok).toBe(false);
  });
});

describe('config: CITRATE_AA_PAYMASTER_KIND', () => {
  const base = { GATE_REDIS_URL: 'redis://x', CITRATE_AA_PAYMASTER: PAYMASTER, BUNDLER_ENTRYPOINT: ENTRY_POINT };
  it('defaults to citrate and accepts tok1b-verifying', () => {
    expect(loadConfig({ ...base }).paymasterKind).toBe('citrate');
    expect(loadConfig({ ...base, CITRATE_AA_PAYMASTER_KIND: 'tok1b-verifying' }).paymasterKind).toBe('tok1b-verifying');
  });
  it('refuses an unknown kind in every environment', () => {
    expect(() => loadConfig({ ...base, CITRATE_AA_PAYMASTER_KIND: 'tok1b' })).toThrow(/CITRATE_AA_PAYMASTER_KIND/);
  });
});
