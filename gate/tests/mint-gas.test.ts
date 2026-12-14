/**
 * Mint gas settings at the gate (DEPLOY.md "Mint gas settings"): the per-op cap is 28M by default
 * (lead 2026-12-14), and the inner-call simulation names the op's callGasLimit plus the intrinsic
 * cost of the call's data, never above GATE_SIMULATION_GAS_CAP.
 */
import { readFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { resolve } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { encodeFunctionData, type Hex } from 'viem';

import { gasSettingsReport, loadConfig } from '../src/config.js';
import {
  BLOCK_GAS_LIMIT,
  DEFAULT_MAX_SPONSORED_OP_GAS,
  DEFAULT_BUNDLE_GAS_LIMIT,
  DEFAULT_SIMULATION_GAS_CAP,
  firstOpInnerGas,
  intrinsicGas,
  oneOpBundleGas,
  simulateInnerCalls,
  simulationGas,
} from '../src/inner-sim.js';

const BASE = { GATE_REDIS_URL: 'redis://r' };
const ENTRY_POINT = '0x0000000071727de22e5e9d8baf0edac6f37da032';
const SENDER = '0x00000000000000000000000000000000000000aa';
const SBT = '0x5b70000000000000000000000000000000000001';
const EXEC_ABI = [
  { type: 'function', name: 'execute', stateMutability: 'nonpayable', inputs: [{ name: 'dest', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'data', type: 'bytes' }], outputs: [] },
] as const;
/** About 630 KB of mint data: one byte in sixteen zero. */
const PROOF = ('0x0c8e0e23' + ('ab'.repeat(15) + '00').repeat((630 * 1024) / 16)) as Hex;

describe('gate gas defaults', () => {
  it('names the numbers: 28M per op, 30M block, 50M per simulated call', () => {
    expect(DEFAULT_MAX_SPONSORED_OP_GAS).toBe(28_000_000n);
    expect(BLOCK_GAS_LIMIT).toBe(30_000_000n);
    expect(DEFAULT_SIMULATION_GAS_CAP).toBe(50_000_000n);
    const c = loadConfig(BASE);
    expect(c.maxSponsoredOpGas).toBe(28_000_000n);
    expect(c.simulationGasCap).toBe(50_000_000n);
  });

  it('GATE_SIMULATION_GAS_CAP is a setting between the per-op cap and the node ceiling', () => {
    expect(loadConfig({ ...BASE, GATE_SIMULATION_GAS_CAP: '40000000' }).simulationGasCap).toBe(40_000_000n);
    expect(() => loadConfig({ ...BASE, GATE_SIMULATION_GAS_CAP: '27999999' })).toThrow(/GATE_SIMULATION_GAS_CAP/);
    expect(() => loadConfig({ ...BASE, GATE_SIMULATION_GAS_CAP: '50000001' })).toThrow(/GATE_SIMULATION_GAS_CAP/);
    expect(() => loadConfig({ ...BASE, GATE_SIMULATION_GAS_CAP: 'max' })).toThrow(/GATE_SIMULATION_GAS_CAP/);
  });
});

describe('the per-op cap is held against the bundle limit and the block ceiling at start', () => {
  it('defaults agree: cap 28M, bundle limit 29M, block 30M', () => {
    expect(DEFAULT_BUNDLE_GAS_LIMIT).toBe(29_000_000n);
    expect(loadConfig(BASE).bundleGasLimit).toBe(29_000_000n);
  });

  it('the handleOps limit of one op at the cap: cap + overhead + what the EntryPoint keeps back', () => {
    // 28M + 100k + 10k + two 1/64ths of (28M + 10k): fits the 30M block
    const g = oneOpBundleGas(28_000_000n);
    expect(g).toBeGreaterThan(28_000_000n + 110_000n + (28_010_000n * 2n) / 64n);
    expect(g).toBeLessThan(BLOCK_GAS_LIMIT);
    // the same figure as the bundler computes for an op whose whole budget is its call
    expect(g).toBe(29_006_267n);
    expect(oneOpBundleGas(29_000_000n)).toBeGreaterThan(BLOCK_GAS_LIMIT);
  });

  it('refuses a cap above the bundle limit, and a cap whose one-op bundle cannot fit a block', () => {
    expect(() => loadConfig({ ...BASE, GATE_MAX_SPONSORED_OP_GAS: '29000001' })).toThrow(/GATE_MAX_SPONSORED_OP_GAS .* above the bundle limit/);
    expect(() => loadConfig({ ...BASE, GATE_MAX_SPONSORED_OP_GAS: '28500000', GATE_BUNDLE_GAS_LIMIT: '28000000' })).toThrow(/above the bundle limit/);
    expect(() => loadConfig({ ...BASE, GATE_MAX_SPONSORED_OP_GAS: '29000000' })).toThrow(/cannot fit a block/);
    expect(loadConfig({ ...BASE, GATE_MAX_SPONSORED_OP_GAS: '28900000' }).maxSponsoredOpGas).toBe(28_900_000n);
  });

  it('refuses a bundle limit at or above the block ceiling, or one that is not a number', () => {
    expect(() => loadConfig({ ...BASE, GATE_BUNDLE_GAS_LIMIT: '30000000' })).toThrow(/GATE_BUNDLE_GAS_LIMIT/);
    expect(() => loadConfig({ ...BASE, GATE_BUNDLE_GAS_LIMIT: 'big' })).toThrow(/GATE_BUNDLE_GAS_LIMIT/);
    expect(loadConfig({ ...BASE, GATE_BUNDLE_GAS_LIMIT: '29500000' }).bundleGasLimit).toBe(29_500_000n);
  });

  it('compose hands the gate the bundler\'s own bundle limit (one name in the host settings)', () => {
    const compose = readFileSync(resolve(__dirname, '..', '..', 'docker-compose.yml'), 'utf8');
    expect(compose).toContain('GATE_BUNDLE_GAS_LIMIT: ${BUNDLER_MAX_BUNDLE_GAS:-29000000}');
  });
});

describe('the gas settings are said at start', () => {
  it('one line with the effective numbers', () => {
    const r = gasSettingsReport(loadConfig(BASE));
    expect(r.level).toBe('info');
    expect(r.fields).toEqual({
      maxSponsoredOpGas: '28000000',
      bundleGasLimit: '29000000',
      blockGasLimit: '30000000',
      simulationGasCap: '50000000',
      oneOpBundleGas: '29006267',
      mintOpGas: '28000000',
    });
  });

  it('a pinned cap below what a membership mint declares is a warning that says so', () => {
    const r = gasSettingsReport(loadConfig({ ...BASE, GATE_MAX_SPONSORED_OP_GAS: '24000000' }));
    expect(r.level).toBe('warn');
    expect(r.msg).toMatch(/GATE_MAX_SPONSORED_OP_GAS=24000000 is below the 28000000 a membership mint declares/);
    expect(r.msg).toMatch(/every mint will be refused/);
    expect(gasSettingsReport(loadConfig({ ...BASE, GATE_MAX_SPONSORED_OP_GAS: '28000000' })).level).toBe('info');
  });
});

describe('simulation gas of one inner call', () => {
  it('adds the intrinsic cost of the data to the callGasLimit', () => {
    expect(intrinsicGas('0x')).toBe(21_000n);
    expect(intrinsicGas('0x00ff')).toBe(21_020n);
    expect(simulationGas(100_000n, '0x00ff')).toBe(121_020n);
    // a mint: the data alone is about 10M, so the limit alone could never run the call
    const mint = simulationGas(10_100_000n, PROOF);
    expect(mint - 10_100_000n).toBe(intrinsicGas(PROOF));
    expect(intrinsicGas(PROOF)).toBeGreaterThan(9_800_000n);
  });

  it('never names more than the cap', () => {
    expect(simulationGas(45_000_000n, PROOF)).toBe(50_000_000n);
    expect(simulationGas(45_000_000n, PROOF, 40_000_000n)).toBe(40_000_000n);
  });
});

describe('simulateInnerCalls on the wire', () => {
  let server: Server;
  let url = '';
  const seen: { from?: string; to?: string; gas?: string }[] = [];
  beforeAll(async () => {
    server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { params: [{ from?: string; to?: string; gas?: string }] };
        seen.push({ from: body.params[0].from, to: body.params[0].to, gas: body.params[0].gas });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x' }));
      });
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(async () => {
    await new Promise<void>((r) => server.close(() => r()));
  });

  const hex = (n: bigint) => `0x${n.toString(16)}`;

  it('a deployed sender: the EntryPoint call with callGasLimit + the callData intrinsic cost', async () => {
    seen.length = 0;
    const callData = encodeFunctionData({ abi: EXEC_ABI, functionName: 'execute', args: [SBT, 0n, PROOF] });
    const v = await simulateInnerCalls(url, ENTRY_POINT, { sender: SENDER, callData, callGasLimit: hex(10_100_000n) });
    expect(v).toEqual({ ok: true });
    expect(seen).toEqual([{ from: ENTRY_POINT, to: SENDER, gas: hex(10_100_000n + intrinsicGas(callData)) }]);
  });

  it('the account forwards at most 63/64 of its gas to the call it makes', () => {
    expect(firstOpInnerGas(6_400_000n)).toBe(6_300_000n);
    expect(firstOpInnerGas(10_100_000n)).toBe(9_942_187n);
    expect(firstOpInnerGas(63n)).toBe(62n);
    expect(firstOpInnerGas(0n)).toBe(0n);
  });

  it('a first-op deploy: each inner call with 63/64 of the callGasLimit + that call\'s own data cost', async () => {
    seen.length = 0;
    const callData = encodeFunctionData({ abi: EXEC_ABI, functionName: 'execute', args: [SBT, 0n, PROOF] });
    const v = await simulateInnerCalls(url, ENTRY_POINT, { sender: SENDER, factory: '0xfac7000000000000000000000000000000000001', callData, callGasLimit: hex(10_100_000n) });
    expect(v).toEqual({ ok: true });
    expect(seen).toHaveLength(1);
    expect(seen[0]!.from).toBe(SENDER);
    // never the whole callGasLimit: on chain the call is made by the account, which cannot forward it all
    expect(seen[0]!.gas).toBe(hex(9_942_187n + intrinsicGas(PROOF)));
  });

  it('the cap bounds what is named', async () => {
    seen.length = 0;
    const callData = encodeFunctionData({ abi: EXEC_ABI, functionName: 'execute', args: [SBT, 0n, PROOF] });
    await simulateInnerCalls(url, ENTRY_POINT, { sender: SENDER, callData, callGasLimit: hex(27_000_000n) }, 30_000_000n);
    expect(seen[0]!.gas).toBe(hex(30_000_000n));
  });
});
