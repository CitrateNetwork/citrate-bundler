/**
 * Mint gas settings at the gate (DEPLOY.md "Mint gas settings"): the per-op cap is 28M by default
 * (lead 2026-12-14), and the inner-call simulation names the op's callGasLimit plus the intrinsic
 * cost of the call's data, never above GATE_SIMULATION_GAS_CAP.
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { encodeFunctionData, type Hex } from 'viem';

import { loadConfig } from '../src/config.js';
import {
  BLOCK_GAS_LIMIT,
  DEFAULT_MAX_SPONSORED_OP_GAS,
  DEFAULT_SIMULATION_GAS_CAP,
  intrinsicGas,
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

  it('a first-op deploy: each inner call with callGasLimit + that call\'s own data cost', async () => {
    seen.length = 0;
    const callData = encodeFunctionData({ abi: EXEC_ABI, functionName: 'execute', args: [SBT, 0n, PROOF] });
    const v = await simulateInnerCalls(url, ENTRY_POINT, { sender: SENDER, factory: '0xfac7000000000000000000000000000000000001', callData, callGasLimit: hex(10_100_000n) });
    expect(v).toEqual({ ok: true });
    expect(seen).toHaveLength(1);
    expect(seen[0]!.from).toBe(SENDER);
    expect(seen[0]!.gas).toBe(hex(10_100_000n + intrinsicGas(PROOF)));
  });

  it('the cap bounds what is named', async () => {
    seen.length = 0;
    const callData = encodeFunctionData({ abi: EXEC_ABI, functionName: 'execute', args: [SBT, 0n, PROOF] });
    await simulateInnerCalls(url, ENTRY_POINT, { sender: SENDER, callData, callGasLimit: hex(27_000_000n) }, 30_000_000n);
    expect(seen[0]!.gas).toBe(hex(30_000_000n));
  });
});
