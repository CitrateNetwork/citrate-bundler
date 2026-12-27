/**
 * Owner decision 2026-12-09T20:09Z (lane BUNDLER-GATE): members reach the bundler WITHOUT an API
 * key only for SPONSORED UserOps of PQAccounts the block-0 PQAccountFactory created. Everything
 * else still needs a bk_ key.
 *
 * Red tests first. No mocks of our logic: the upstream bundler and the chain are real local
 * JSON-RPC servers; Redis is ioredis-mock (the repo's precedent). The chain fixture stands in for
 * the node: it answers eth_getCode from a table, the factory's implementation(), and the
 * paymaster's validatePaymasterUserOp the way Tok1bVerifyingPaymaster does (pk hash compare,
 * then a signature verdict; the real ML-DSA-65 check is the chain's precompile 0x0123).
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import RedisMock from 'ioredis-mock';
import { Redis } from 'ioredis';
import {
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionData,
  getAddress,
  keccak256,
  pad,
  toFunctionSelector,
  toHex,
  type Address,
  type Hex,
} from 'viem';

import { getUserOperationHash, type UserOperation } from 'viem/account-abstraction';
import { createGateHandler } from '../src/server.js';
import { createGateMetrics, type Metrics } from '../src/metrics.js';
import { mintApiKey } from '../src/apikeys.js';
import { loadConfig, type GateConfig } from '../src/config.js';
import {
  cloneRuntime,
  encodeCreateAccount,
  MODE_HYBRID,
  predictAccount,
  type AccountCreation,
} from '../src/account-origin.js';
import { PAYMASTER_VALIDATE_ABI } from '../src/anon-sponsored.js';
import { intrinsicGas, simulationGas } from '../src/inner-sim.js';

const FACTORY = getAddress('0xfac7000000000000000000000000000000000001');
const IMPL = getAddress('0x1111111111111111111111111111111111111111');
const OTHER_FACTORY = getAddress('0xfac7000000000000000000000000000000000002');
const PAYMASTER = getAddress('0x9a70000000000000000000000000000000000001');
const OTHER_PAYMASTER = getAddress('0x9a70000000000000000000000000000000000002');
const ENTRY_POINT = getAddress('0x0000000071727de22e5e9d8baf0edac6f37da032');
const SPONSOR_PK = `0x${'5a'.repeat(1952)}` as Hex;
const SPONSOR_PK_HASH = keccak256(SPONSOR_PK);
const GOOD_SIG = `0x${'7c'.repeat(3309)}`;
const ZERO_SIG = `0x${'00'.repeat(3309)}`;

function creation(n: number): AccountCreation {
  const signer = keccak256(toHex(`signer-${n}`));
  return {
    cfg: {
      signers: [signer],
      signerCosigners: [getAddress(`0x${'c0'.repeat(19)}${n.toString(16).padStart(2, '0')}`)],
      threshold: 1,
      mode: MODE_HYBRID,
      guardians: [],
      guardianCosigners: [],
      guardianThreshold: 0,
      recoveryDelay: 14 * 24 * 3600,
    },
    userSalt: toHex(n, { size: 32 }),
  };
}
const accountOf = (c: AccountCreation): Address => predictAccount(FACTORY, IMPL, c);

// ── chain fixture state ──────────────────────────────────────────────
let chainNow = 1_800_000_000;
const code = new Map<string, Hex>();
let factoryImpl: Address = IMPL;
let pmPaused = false;
let chainDown = false;
let validUntilOffset = 600;
let pkHashOnChain: Hex = SPONSOR_PK_HASH;
const paymasterCalls: { from?: string; maxCost: bigint }[] = [];
const MEMBER_SBT = getAddress('0x5b70000000000000000000000000000000000001');
let simRevert = false;
let simDown = false;
const simCalls: { from?: string; to: string; gas?: string }[] = [];
/** Gas named on each validatePaymasterUserOp eth_call, with the intrinsic cost of its data. */
const paymasterCallGas: { gas?: string; intrinsic: bigint }[] = [];
/** The node's eth_call gas when none is named (citrate-chain core/api/src/eth_rpc.rs). */
const NODE_DEFAULT_CALL_GAS = 1_000_000n;

const SEL_IMPLEMENTATION = toFunctionSelector('implementation()');
const SEL_SPONSOR_PK_HASH = toFunctionSelector('sponsorPkHash()');
const SEL_PAUSED = toFunctionSelector('paused()');
const SEL_BALANCE_OF = '0x70a08231';

function chainAnswer(method: string, params: unknown[]): { result?: unknown; error?: { code: number; message: string } } {
  if (chainDown) return { error: { code: -32000, message: 'node unavailable' } };
  if (method === 'eth_getCode') return { result: code.get(String(params[0]).toLowerCase()) ?? '0x' };
  if (method === 'eth_getBlockByNumber') return { result: { number: '0x10', timestamp: toHex(chainNow) } };
  if (method === 'eth_chainId') return { result: '0x9d0c' };
  if (method !== 'eth_call') return { result: '0x' };
  const call = params[0] as { to: string; from?: string; data: string };
  const to = call.to.toLowerCase();
  if (to === FACTORY.toLowerCase() && call.data === SEL_IMPLEMENTATION) {
    return { result: pad(factoryImpl.toLowerCase() as Hex, { size: 32 }) };
  }
  if (call.data.startsWith(SEL_BALANCE_OF)) return { result: pad(toHex(deposit), { size: 32 }) };
  // Execution-phase simulation (STARK-SOAK F4): a first-op deploy's inner call to MEMBER_SBT from
  // the sender, or the EntryPoint's call into a deployed sender.
  if (to === MEMBER_SBT.toLowerCase() || (call.from?.toLowerCase() === ENTRY_POINT.toLowerCase() && to !== PAYMASTER.toLowerCase())) {
    simCalls.push({ from: call.from?.toLowerCase(), to, gas: (call as { gas?: string }).gas });
    if (simDown) return { error: { code: -32000, message: 'eth_call from a contract account is not allowed (EIP-3607)' } };
    return simRevert ? { error: { code: 3, message: 'execution reverted: NullifierUsed(bytes)' } } : { result: '0x' };
  }
  if (to !== PAYMASTER.toLowerCase()) return { error: { code: 3, message: 'execution reverted' } };
  if (call.data === SEL_SPONSOR_PK_HASH) return { result: pkHashOnChain };
  if (call.data === SEL_PAUSED) return { result: pad(toHex(pmPaused ? 1 : 0), { size: 32 }) };
  // validatePaymasterUserOp(op, userOpHash, maxCost), as Tok1bVerifyingPaymaster answers it.
  const d = decodeFunctionData({ abi: PAYMASTER_VALIDATE_ABI, data: call.data as Hex });
  const [op, , maxCost] = d.args as unknown as [{ paymasterAndData: Hex }, Hex, bigint];
  paymasterCalls.push({ from: call.from?.toLowerCase(), maxCost });
  // The node charges the call's own data inside a top-level eth_call, before any code runs.
  const named = (call as { gas?: string }).gas;
  const intrinsic = intrinsicGas(call.data);
  paymasterCallGas.push({ gas: named, intrinsic });
  if ((named ? BigInt(named) : NODE_DEFAULT_CALL_GAS) < intrinsic) {
    return { error: { code: -32000, message: 'execution reverted: Execution reverted: revm execution failed: Transaction(CallGasCostMoreThanGasLimit)' } };
  }
  if (call.from?.toLowerCase() !== ENTRY_POINT.toLowerCase()) return { error: { code: 3, message: 'execution reverted: NotEntryPoint()' } };
  if (pmPaused) return { error: { code: 3, message: 'execution reverted: Paused()' } };
  const pmd = op.paymasterAndData.slice(2);
  if (pmd.length !== 5325 * 2) return { error: { code: 3, message: 'execution reverted: BadPaymasterDataLength' } };
  const until = BigInt(`0x${pmd.slice(104, 116)}`);
  const after = BigInt(`0x${pmd.slice(116, 128)}`);
  const pk = `0x${pmd.slice(128, 128 + 1952 * 2)}` as Hex;
  const sig = `0x${pmd.slice(128 + 1952 * 2)}`;
  const ok = keccak256(pk) === pkHashOnChain && sig === GOOD_SIG;
  const vd = (after << 208n) | (until << 160n) | (ok ? 0n : 1n);
  return { result: encodeAbiParameters([{ type: 'bytes' }, { type: 'uint256' }], ['0x', vd]) };
}

function window(): string {
  const until = BigInt(chainNow + validUntilOffset);
  const after = BigInt(chainNow - 60);
  return `${until.toString(16).padStart(12, '0')}${after.toString(16).padStart(12, '0')}`;
}

function sponsoredFields(sig = GOOD_SIG, pk: Hex = SPONSOR_PK): Record<string, string> {
  return {
    paymaster: PAYMASTER,
    paymasterVerificationGasLimit: '0x30d40',
    paymasterPostOpGasLimit: '0x0',
    paymasterData: `0x${window()}${pk.slice(2)}${sig.slice(2)}`,
  };
}

/** A first-op deploy of block-0-factory account `n`, sponsored. */
function deployOp(n = 1, over: Record<string, unknown> = {}): Record<string, unknown> {
  const c = creation(n);
  return {
    sender: accountOf(c),
    nonce: '0x0',
    factory: FACTORY,
    factoryData: encodeCreateAccount(c),
    callData: '0x',
    callGasLimit: '0x0',
    verificationGasLimit: '0x7a120',
    preVerificationGas: '0x186a0',
    maxFeePerGas: '0x3b9aca00',
    maxPriorityFeePerGas: '0x3b9aca00',
    signature: '0x1234',
    ...sponsoredFields(),
    ...over,
  };
}

/** An op from deployed account `n` (no factory), sponsored. */
function accountOp(n: number, over: Record<string, unknown> = {}): Record<string, unknown> {
  const op = deployOp(n, over);
  delete op.factory;
  delete op.factoryData;
  op.nonce = '0x1';
  return { ...op, ...over };
}

// ── servers ──────────────────────────────────────────────────────────
let upstream: { server: Server; url: string };
let chain: { server: Server; url: string };
let gateServer: Server | undefined;
let gateUrl = '';
let redis: InstanceType<typeof RedisMock>;
let metrics: Metrics;
const upstreamMethods: string[] = [];
// Independent v0.7 reference for the gate's packed operation hash, including factory and sponsor.
function hashOf(raw: unknown): Hex {
  const op = { ...(raw as Record<string, unknown>) };
  for (const field of [
    'nonce', 'callGasLimit', 'verificationGasLimit', 'preVerificationGas', 'maxFeePerGas',
    'maxPriorityFeePerGas', 'paymasterVerificationGasLimit', 'paymasterPostOpGasLimit',
  ]) {
    if (op[field] !== undefined) op[field] = BigInt(op[field] as string);
  }
  return getUserOperationHash({
    entryPointAddress: ENTRY_POINT, entryPointVersion: '0.7', chainId: 40204,
    userOperation: op as UserOperation<'0.7'>,
  });
}
let responseFault: 'none' | 'lost' | 'hash' | 'malformed' | 'id' | 'error' | 'bad_status' = 'none';
let markerSeenBeforeRelay: boolean | undefined;
let beforeReply: (() => Promise<void>) | undefined;
let deposit = 10n ** 18n;
let upstreamSendError = false;

function startServer(handle: (method: string, params: unknown[]) => { result?: unknown; error?: unknown }): Promise<{ server: Server; url: string }> {
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', async () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const out = handle(body.method, body.params ?? []);
        if (body.method === 'eth_sendUserOperation') {
          markerSeenBeforeRelay = (await redis.get('bundler:anon:ophash:' + hashOf(body.params[0]))) !== null;
          await beforeReply?.();
          if (responseFault === 'lost') return res.destroy();
          if (responseFault === 'hash') out.result = '0x' + 'bc'.repeat(32);
          if (responseFault === 'malformed') return res.end('{');
          if (responseFault === 'id') body.id++;
          if (responseFault === 'error') {
            delete out.result;
            out.error = { code: -32603, message: 'internal error' };
          }
        }
        res.writeHead(responseFault === 'bad_status' && body.method === 'eth_sendUserOperation' ? 503 : 200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, ...out }));
      });
    });
    server.listen(0, '127.0.0.1', () => resolve({ server, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}` }));
  });
}

function anonConfig(over: Partial<GateConfig> = {}): GateConfig {
  return {
    port: 0,
    upstreamUrl: upstream.url,
    chainRpcUrl: chain.url,
    chainRpcTls: 'required',
    chainRpcAllowPlaintextLocal: true,
    redisUrl: 'redis://mock',
    paymaster: PAYMASTER,
    paymasterKind: 'tok1b-verifying',
    entryPoint: ENTRY_POINT,
    requireApiKey: true,
    ipLimitPerMinute: 1000,
    keyLimitPerMinute: 1000,
    precheckFailOpen: false,
    paymasterDepositAlertWei: 0n,
    operatorBalanceAlertWei: 0n,
    trustedProxies: ['127.0.0.1'],
    selfServeKeys: false,
    anonSponsored: {
      factory: FACTORY,
      implementation: IMPL,
      accountLimitPerHour: 1000,
      ipLimitPerMinute: 1000,
      estimateIpLimitPerMinute: 1000,
      estimateSenderLimitPerMinute: 1000,
      backoffBaseSec: 60,
      backoffMaxSec: 3600,
    },
    ...over,
  };
}

async function startGate(config: GateConfig): Promise<void> {
  if (gateServer) await new Promise<void>((r) => gateServer!.close(() => r()));
  metrics = createGateMetrics();
  const handler = createGateHandler({ config, redis: redis as never, metrics });
  await new Promise<void>((resolve) => {
    gateServer = createServer((req, res) => void handler(req, res));
    gateServer.listen(0, '127.0.0.1', () => {
      gateUrl = `http://127.0.0.1:${(gateServer!.address() as AddressInfo).port}`;
      resolve();
    });
  });
}

let nextId = 1;
async function rpc(method: string, params: unknown[], headers: Record<string, string> = {}): Promise<{ result?: unknown; error?: { code: number; message: string } }> {
  const res = await fetch(`${gateUrl}/rpc`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify({ jsonrpc: '2.0', id: nextId++, method, params }),
  });
  return (await res.json()) as { result?: unknown; error?: { code: number; message: string } };
}
const send = (op: unknown, headers: Record<string, string> = {}) => rpc('eth_sendUserOperation', [op, ENTRY_POINT], headers);

beforeAll(async () => {
  upstream = await startServer((method, params) => {
    upstreamMethods.push(method);
    if (method === 'eth_sendUserOperation') {
      return upstreamSendError ? { error: { code: -32500, message: 'AA24 signature error' } } : { result: hashOf(params[0]) };
    }
    if (method === 'eth_getUserOperationReceipt' || method === 'eth_getUserOperationByHash') return { result: { userOpHash: (params as string[])[0] } };
    if (method === 'eth_estimateUserOperationGas') return { result: { preVerificationGas: '0x1' } };
    if (method === 'eth_supportedEntryPoints') return { result: [ENTRY_POINT] };
    return { result: null };
  });
  chain = await startServer(chainAnswer);
});

afterAll(async () => {
  for (const s of [gateServer, upstream.server, chain.server]) if (s) await new Promise<void>((r) => s.close(() => r()));
});

beforeEach(async () => {
  redis = new RedisMock();
  await redis.flushall();
  code.clear();
  factoryImpl = IMPL;
  pmPaused = false;
  chainDown = false;
  validUntilOffset = 600;
  pkHashOnChain = SPONSOR_PK_HASH;
  paymasterCalls.length = 0;
  paymasterCallGas.length = 0;
  upstreamMethods.length = 0;
  upstreamSendError = false;
  responseFault = 'none';
  markerSeenBeforeRelay = undefined;
  beforeReply = undefined;
  deposit = 10n ** 18n;
  simRevert = false;
  simDown = false;
  simCalls.length = 0;
  await startGate(anonConfig());
});

const metric = (name: string): string[] => metrics.render().split('\n').filter((l) => l.startsWith(name));

describe('anonymous access: refused unless sponsored and from a block-0 factory account', () => {
  it('refuses an anonymous unsponsored (self-paid) op and never reaches the bundler', async () => {
    const op = deployOp(1);
    for (const k of ['paymaster', 'paymasterVerificationGasLimit', 'paymasterPostOpGasLimit', 'paymasterData']) delete op[k];
    const r = await send(op);
    expect(r.error?.code).toBe(-32001);
    expect(r.error?.message).toMatch(/not_sponsored/);
    expect(upstreamMethods).toEqual([]);
    expect(metric('bundler_gate_anon_refused_total').join()).toMatch(/reason="not_sponsored"/);
  });

  it('refuses an anonymous op that names another paymaster', async () => {
    const r = await send(deployOp(1, { paymaster: OTHER_PAYMASTER }));
    expect(r.error?.code).toBe(-32001);
    expect(r.error?.message).toMatch(/not_sponsored/);
    expect(upstreamMethods).toEqual([]);
  });

  it('refuses an anonymous op whose initCode targets another factory', async () => {
    const r = await send(deployOp(1, { factory: OTHER_FACTORY }));
    expect(r.error?.message).toMatch(/factory_not_block0/);
    expect(upstreamMethods).toEqual([]);
  });

  it('refuses a deploy op whose sender is not the factory CREATE2 address of its factoryData', async () => {
    const r = await send(deployOp(1, { sender: accountOf(creation(2)) }));
    expect(r.error?.message).toMatch(/sender_not_factory_address/);
    expect(upstreamMethods).toEqual([]);
  });

  it('refuses a deployed account with no creation proof (a clone of IMPL alone proves nothing)', async () => {
    const a = accountOf(creation(3));
    code.set(a.toLowerCase(), cloneRuntime(IMPL));
    const r = await send(accountOp(3));
    expect(r.error?.message).toMatch(/account_creation_required/);
    expect(upstreamMethods).toEqual([]);
  });

  it('refuses a non-factory contract account even with a creation proof for another address', async () => {
    const stranger = getAddress('0x00000000000000000000000000000000deadbeef');
    code.set(stranger.toLowerCase(), cloneRuntime(IMPL));
    const r = await send(accountOp(3, { sender: stranger }), {
      'x-citrate-pq-account-creation': encodeCreateAccount(creation(3)),
    });
    expect(r.error?.message).toMatch(/sender_not_factory_address/);
    expect(upstreamMethods).toEqual([]);
  });

  it('refuses a factory address whose code is not the IMPL clone', async () => {
    const a = accountOf(creation(4));
    code.set(a.toLowerCase(), '0x6080604052');
    const r = await send(accountOp(4), { 'x-citrate-pq-account-creation': encodeCreateAccount(creation(4)) });
    expect(r.error?.message).toMatch(/account_not_a_factory_clone/);
  });

  it('refuses when the sponsor signature does not verify on chain (the sponsor rules did not approve this op)', async () => {
    const r = await send(deployOp(1, sponsoredFields(`0x${'7d'.repeat(3309)}`)));
    expect(r.error?.code).toBe(-32001);
    expect(r.error?.message).toMatch(/sponsor_signature_invalid/);
    expect(upstreamMethods).toEqual([]);
  });

  it('refuses a sponsorship signed by a key that is not the on-chain sponsor key', async () => {
    const r = await send(deployOp(1, sponsoredFields(GOOD_SIG, `0x${'5b'.repeat(1952)}` as Hex)));
    expect(r.error?.message).toMatch(/sponsor_signature_invalid/);
  });

  it('refuses an expired sponsorship window (chain time)', async () => {
    validUntilOffset = 600;
    const op = deployOp(1);
    chainNow += 3600;
    const r = await send(op);
    chainNow -= 3600;
    expect(r.error?.message).toMatch(/sponsorship_window_closed/);
  });

  it('refuses when the paymaster is paused (the eth_call reverts)', async () => {
    pmPaused = true;
    const r = await send(deployOp(1));
    expect(r.error?.message).toMatch(/paymaster_refused/);
  });

  it('fails closed when the chain is unreachable', async () => {
    chainDown = true;
    const r = await send(deployOp(1));
    expect(r.error?.code).toBe(-32001);
    expect(r.error?.message).toMatch(/chain_unavailable/);
    expect(upstreamMethods).toEqual([]);
  });

  it('refuses everything when the factory on chain does not use the pinned implementation', async () => {
    factoryImpl = getAddress('0x2222222222222222222222222222222222222222');
    const r = await send(deployOp(1));
    expect(r.error?.message).toMatch(/factory_implementation_mismatch/);
  });

  it('refuses an anonymous op that names another entry point', async () => {
    const r = await rpc('eth_sendUserOperation', [deployOp(1), getAddress('0x0000000071727de22e5e9d8baf0edac6f37da033')]);
    expect(r.error?.message).toMatch(/entry_point_not_ours/);
  });

  it('keeps every other method behind the API key', async () => {
    const r = await rpc('web3_clientVersion', []);
    expect(r.error?.code).toBe(-32001);
    expect(r.error?.message).toMatch(/API key required/);
  });

  it('is off unless configured: no anonSponsored config means the old API-key-only gate', async () => {
    await startGate(anonConfig({ anonSponsored: undefined }));
    const r = await send(deployOp(1));
    expect(r.error?.code).toBe(-32001);
    expect(r.error?.message).toMatch(/API key required/);
    expect(upstreamMethods).toEqual([]);
  });

  it('an invalid API key never falls through to the anonymous path', async () => {
    const r = await send(deployOp(1), { authorization: `Bearer bk_${'x'.repeat(40)}` });
    expect(r.error?.code).toBe(-32001);
    expect(r.error?.message).toMatch(/invalid API key/);
    expect(upstreamMethods).toEqual([]);
  });
});

describe('anonymous access: admitted for sponsored block-0 factory ops', () => {
  it('admits a sponsored first-op deploy from the block-0 factory', async () => {
    const r = await send(deployOp(1));
    expect(r.error).toBeUndefined();
    expect(r.result).toMatch(/^0x[0-9a-f]{64}$/);
    expect(upstreamMethods).toEqual(['eth_sendUserOperation']);
    // The chain was asked as the EntryPoint would ask, with the op's real maxCost.
    const gas = 0x7a120n + 0x0n + 0x30d40n + 0x0n + 0x186a0n;
    expect(paymasterCalls.at(-1)).toEqual({ from: ENTRY_POINT.toLowerCase(), maxCost: gas * 0x3b9aca00n });
    expect(metric('bundler_gate_anon_admitted_total').join()).toMatch(/kind="deploy"/);
  });

  it('admits a deployed account with a creation proof, then remembers the proof', async () => {
    const a = accountOf(creation(5));
    code.set(a.toLowerCase(), cloneRuntime(IMPL));
    const r1 = await send(accountOp(5), { 'x-citrate-pq-account-creation': encodeCreateAccount(creation(5)) });
    expect(r1.error).toBeUndefined();
    const r2 = await send(accountOp(5, { nonce: '0x2' }));
    expect(r2.error).toBeUndefined();
    expect(upstreamMethods).toEqual(['eth_sendUserOperation', 'eth_sendUserOperation']);
  });

  it('a gate-verified deploy is remembered, so the account later needs no proof', async () => {
    expect((await send(deployOp(6))).error).toBeUndefined();
    code.set(accountOf(creation(6)).toLowerCase(), cloneRuntime(IMPL));
    const r = await send(accountOp(6));
    expect(r.error).toBeUndefined();
  });

  it('admits estimation of a sponsored op with the stub (zero) signature when the stub carries the on-chain sponsor key', async () => {
    const r = await rpc('eth_estimateUserOperationGas', [deployOp(1, sponsoredFields(ZERO_SIG)), ENTRY_POINT]);
    expect(r.error).toBeUndefined();
    expect(upstreamMethods).toEqual(['eth_estimateUserOperationGas']);
  });

  it('refuses estimation when the stub carries another sponsor key', async () => {
    const r = await rpc('eth_estimateUserOperationGas', [deployOp(1, sponsoredFields(ZERO_SIG, `0x${'5b'.repeat(1952)}` as Hex)), ENTRY_POINT]);
    expect(r.error?.message).toMatch(/sponsor_key_mismatch/);
  });

  it('a zero-signature stub is never admitted for SENDING', async () => {
    const r = await send(deployOp(1, sponsoredFields(ZERO_SIG)));
    expect(r.error?.message).toMatch(/sponsor_signature_invalid/);
  });

  it('keeps entry points and chain id keyless', async () => {
    expect((await rpc('eth_supportedEntryPoints', [])).error).toBeUndefined();
    expect((await rpc('eth_chainId', [])).error).toBeUndefined();
    expect(upstreamMethods).toEqual(['eth_supportedEntryPoints', 'eth_chainId']);
  });

  it('lead decision: keyless receipt / op-by-hash only for ops admitted through the keyless path', async () => {
    const sent = await send(deployOp(1));
    const hash = sent.result as string;
    expect((await rpc('eth_getUserOperationReceipt', [hash])).error).toBeUndefined();
    expect((await rpc('eth_getUserOperationByHash', [hash])).error).toBeUndefined();
    const other = `0x${'cd'.repeat(32)}`;
    const r1 = await rpc('eth_getUserOperationReceipt', [other]);
    expect(r1.error?.code).toBe(-32001);
    expect(r1.error?.message).toMatch(/op_hash_not_keyless/);
    const r2 = await rpc('eth_getUserOperationByHash', [other]);
    expect(r2.error?.message).toMatch(/op_hash_not_keyless/);
    expect((await rpc('eth_getUserOperationReceipt', ['0x12'])).error?.message).toMatch(/op_hash_not_keyless/);
    // the tracked hash expires
    expect(await redis.ttl(`bundler:anon:ophash:${hash.toLowerCase()}`)).toBeGreaterThan(0);
  });

  it('keyed callers keep their path: a valid key may still send a self-paid op', async () => {
    const key = await mintApiKey(redis as never, 'test');
    const op = deployOp(1, { factory: OTHER_FACTORY });
    for (const k of ['paymaster', 'paymasterVerificationGasLimit', 'paymasterPostOpGasLimit', 'paymasterData']) delete op[k];
    const r = await send(op, { authorization: `Bearer ${key}` });
    expect(r.error).toBeUndefined();
  });
});

describe('keyless receipt association across the upstream boundary', () => {
  const receipt = (hash: string) => rpc('eth_getUserOperationReceipt', [hash]);
  const lookup = (hash: string) => rpc('eth_getUserOperationByHash', [hash]);

  it('binds the locally derived hash before relay and preserves it across gate restarts', async () => {
    const op = deployOp(119, { nonce: '0x10000000000000001', maxPriorityFeePerGas: '0x1' });
    const hash = hashOf(op);
    expect((await send(op)).result).toBe(hash);
    expect(markerSeenBeforeRelay).toBe(true);
    await startGate(anonConfig());
    expect((await receipt(hash)).result).toEqual({ userOpHash: hash });
    const marker = 'bundler:anon:ophash:' + hash;
    expect(await redis.ttl(marker)).toBeGreaterThan(604790);
    await redis.del(marker);
    expect((await lookup(hash)).error?.code).toBe(-32001);
  });

  it.each(['lost', 'hash', 'malformed', 'id', 'error', 'bad_status'] as const)(
    'keeps exactly the admitted operation readable and deduplicated on %s', async (fault) => {
      const op = accountOp(118, { maxPriorityFeePerGas: '0x2' });
      code.set(accountOf(creation(118)).toLowerCase(), cloneRuntime(IMPL));
      const headers = { 'x-citrate-pq-account-creation': encodeCreateAccount(creation(118)) };
      const hash = hashOf(op);
      responseFault = fault;
      const r = await send(op, headers);
      expect(r.error?.code).toBe(-32003);
      expect(r.result).toBeUndefined();
      expect((await receipt(hash)).result).toEqual({ userOpHash: hash });
      expect((await lookup(hash)).error).toBeUndefined();
      expect((await lookup('0x' + 'bc'.repeat(32))).error?.code).toBe(-32001);
      expect((await send(op, headers)).error?.message).toMatch(/duplicate_op/);
      expect(upstreamMethods.filter(m => m === 'eth_sendUserOperation')).toHaveLength(1);
    },
  );

  it.each(['throw', 'noack'])('refuses before relay on marker storage failure (%s)', async (fault) => {
    const op = deployOp(117);
    const original = redis.set.bind(redis);
    redis.set = ((key: string, ...args: unknown[]) => {
      if (key.startsWith('bundler:anon:ophash:')) {
        if (fault === 'throw') throw Error('storage unavailable');
        return Promise.resolve(null);
      }
      return Reflect.apply(original, redis, [key, ...args]);
    }) as typeof redis.set;
    const result = await send(op);
    expect(result.error?.message).toMatch(/not relayed/);
    expect((await receipt(hashOf(op))).error?.code).toBe(-32001);
    expect(upstreamMethods).toEqual([]);
    redis.set = original;
    expect((await send(op)).result).toBe(hashOf(op));
  });

  it('does not grant lookup for estimates, keyed sends, simulation failure or failed precheck', async () => {
    const op = deployOp(115, { callData: execMint(), callGasLimit: '0x1312d00' });
    const hash = hashOf(op);
    await rpc('eth_estimateUserOperationGas', [op, ENTRY_POINT]);
    expect((await receipt(hash)).error?.code).toBe(-32001);
    simRevert = true;
    expect((await send(op)).error?.code).toBe(-32521);
    simRevert = false;
    deposit = 0n;
    expect((await send(op)).error?.code).toBe(-32002);
    expect((await receipt(hash)).error?.code).toBe(-32001);
    deposit = 1n;
    const key = await mintApiKey(redis as never, 'test');
    expect((await send(op, { authorization: 'Bearer ' + key })).result).toBe(hash);
    expect((await lookup(hash)).error?.code).toBe(-32001);
  });

  it('never replaces or removes a prior grant on a reservation collision', async () => {
    const op = deployOp(121);
    const hash = hashOf(op);
    const key = 'bundler:anon:ophash:' + hash;
    await redis.set(key, '1', 'EX', 120);
    expect((await send(op)).error?.message).toMatch(/not relayed/);
    expect(upstreamMethods).toEqual([]);
    expect(await redis.ttl(key)).toBeLessThanOrEqual(120);
    expect((await receipt(hash)).result).toEqual({ userOpHash: hash });
    expect((await rpc('eth_getUserOperationByHash', [hash, '0x00'])).error?.code).toBe(-32001);
  });

  it('a late upstream refusal cannot revoke a concurrent acceptance with the same hash', async () => {
    const op = deployOp(120);
    const hash = hashOf(op);
    let release!: () => void;
    let observe!: () => void;
    const firstAtUpstream = new Promise<void>(resolve => { observe = resolve; });
    const held = new Promise<void>(resolve => { release = resolve; });
    beforeReply = () => {
      beforeReply = undefined;
      observe();
      return held;
    };
    upstreamSendError = true;
    const first = send(op);
    await firstAtUpstream;
    upstreamSendError = false;
    try {
      expect((await send({ ...op, signature: '0x4567' })).result).toBe(hash);
    } finally {
      release();
    }
    expect((await first).error?.code).toBe(-32500);
    expect(await redis.get('bundler:anon:ophash:' + hash)).toBeNull();
    expect((await receipt(hash)).result).toEqual({ userOpHash: hash });
  });

  it('revokes only an explicitly refused attempt, preserving a previous accepted signature variant', async () => {
    const op = deployOp(116);
    const hash = hashOf(op);
    upstreamSendError = true;
    expect((await send(op)).error?.code).toBe(-32500);
    expect((await receipt(hash)).error?.code).toBe(-32001);
    upstreamSendError = false;
    expect((await send(op)).result).toBe(hash);
    upstreamSendError = true;
    expect((await send({ ...op, signature: '0x1235' })).error?.code).toBe(-32500);
    expect((await receipt(hash)).result).toEqual({ userOpHash: hash });
  });
});

describe('anonymous rate limits', () => {
  it('per-account limit trips, then locks the account out with backoff', async () => {
    await startGate(anonConfig({ anonSponsored: { ...anonConfig().anonSponsored!, accountLimitPerHour: 2 } }));
    expect((await send(deployOp(7, { callGasLimit: '0x1' }))).error).toBeUndefined();
    expect((await send(deployOp(7, { callGasLimit: '0x2' }))).error).toBeUndefined();
    const third = await send(deployOp(7, { callGasLimit: '0x3' }));
    expect(third.error?.code).toBe(-32005);
    expect(third.error?.message).toMatch(/per-account/);
    expect(third.error?.message).toMatch(/retry after 60s/);
    // Still locked (no new strike, the time left).
    const fourth = await send(deployOp(7, { callGasLimit: '0x4' }));
    expect(fourth.error?.code).toBe(-32005);
    // Another account is unaffected.
    expect((await send(deployOp(8))).error).toBeUndefined();
    expect(metric('bundler_gate_rate_limited_total').join()).toMatch(/bucket="anon_account"/);
  });

  it('only sponsor-approved ops count against an account (a junk op cannot lock out a victim)', async () => {
    await startGate(anonConfig({ anonSponsored: { ...anonConfig().anonSponsored!, accountLimitPerHour: 1 } }));
    for (let i = 0; i < 3; i++) await send(deployOp(9, sponsoredFields(`0x${'7d'.repeat(3309)}`)));
    expect((await send(deployOp(9))).error).toBeUndefined();
  });

  it('per-IP anonymous limit trips before any chain work', async () => {
    await startGate(anonConfig({ anonSponsored: { ...anonConfig().anonSponsored!, ipLimitPerMinute: 2 } }));
    await send(deployOp(10));
    await send(deployOp(11));
    const before = paymasterCalls.length;
    const r = await send(deployOp(12));
    expect(r.error?.code).toBe(-32005);
    expect(r.error?.message).toMatch(/per-IP/);
    expect(paymasterCalls.length).toBe(before);
  });
});

describe('anonymous config is fail-closed', () => {
  const base = {
    NODE_ENV: 'production',
    GATE_REDIS_URL: 'redis://r',
    CITRATE_AA_PAYMASTER: PAYMASTER,
    CITRATE_AA_PAYMASTER_KIND: 'tok1b-verifying',
    BUNDLER_ENTRYPOINT: ENTRY_POINT,
    GATE_REQUIRE_API_KEY: 'true',
  };

  it('is off by default', () => {
    expect(loadConfig(base).anonSponsored).toBeUndefined();
  });

  it('loads the pinned factory and implementation when on', () => {
    const c = loadConfig({ ...base, GATE_ANON_SPONSORED: 'true', GATE_PQ_ACCOUNT_FACTORY: FACTORY, GATE_PQ_ACCOUNT_IMPLEMENTATION: IMPL });
    expect(c.anonSponsored?.factory).toBe(FACTORY);
    expect(c.anonSponsored?.implementation).toBe(IMPL);
  });

  it('refuses to boot when on without the pinned factory or implementation', () => {
    expect(() => loadConfig({ ...base, GATE_ANON_SPONSORED: 'true', GATE_PQ_ACCOUNT_IMPLEMENTATION: IMPL })).toThrow(/GATE_PQ_ACCOUNT_FACTORY/);
    expect(() => loadConfig({ ...base, GATE_ANON_SPONSORED: 'true', GATE_PQ_ACCOUNT_FACTORY: FACTORY })).toThrow(/GATE_PQ_ACCOUNT_IMPLEMENTATION/);
    expect(() =>
      loadConfig({ ...base, GATE_ANON_SPONSORED: 'true', GATE_PQ_ACCOUNT_FACTORY: '0x0000000000000000000000000000000000000000', GATE_PQ_ACCOUNT_IMPLEMENTATION: IMPL }),
    ).toThrow(/GATE_PQ_ACCOUNT_FACTORY/);
  });

  it('refuses to boot when on for any paymaster kind but tok1b-verifying', () => {
    expect(() =>
      loadConfig({ ...base, CITRATE_AA_PAYMASTER_KIND: 'citrate', GATE_ANON_SPONSORED: 'true', GATE_PQ_ACCOUNT_FACTORY: FACTORY, GATE_PQ_ACCOUNT_IMPLEMENTATION: IMPL }),
    ).toThrow(/tok1b-verifying/);
  });

  it('refuses to boot when on without a paymaster or entry point, even outside production', () => {
    const on = { GATE_ANON_SPONSORED: 'true', GATE_PQ_ACCOUNT_FACTORY: FACTORY, GATE_PQ_ACCOUNT_IMPLEMENTATION: IMPL, CITRATE_AA_PAYMASTER_KIND: 'tok1b-verifying' };
    expect(() => loadConfig({ ...on, BUNDLER_ENTRYPOINT: ENTRY_POINT })).toThrow(/CITRATE_AA_PAYMASTER/);
    expect(() => loadConfig({ ...on, CITRATE_AA_PAYMASTER: PAYMASTER })).toThrow(/BUNDLER_ENTRYPOINT/);
  });

  it('refuses a value that is not exactly true or false', () => {
    expect(() => loadConfig({ ...base, GATE_ANON_SPONSORED: 'yes' })).toThrow(/GATE_ANON_SPONSORED/);
  });
});

describe('one source of truth for the factory-origin rule', () => {
  it('gate/src/account-origin.ts is byte-identical to sponsor/src/account-origin.ts', () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const gate = readFileSync(join(here, '..', 'src', 'account-origin.ts'), 'utf8');
    const sponsor = readFileSync(join(here, '..', '..', 'sponsor', 'src', 'account-origin.ts'), 'utf8');
    expect(gate).toBe(sponsor);
  });
});

describe('REVIEWER-C3 on #23', () => {
  const limited = (over: Record<string, number>) => startGate(anonConfig({ anonSponsored: { ...anonConfig().anonSponsored!, ...over } }));

  it('C3-1: keyless estimates naming a member never touch the member\'s send bucket or lockout', async () => {
    await limited({ accountLimitPerHour: 2 });
    const victim = 20;
    expect((await send(deployOp(victim, { callGasLimit: '0x1' }))).error).toBeUndefined();
    for (let i = 0; i < 31; i++) {
      await rpc('eth_estimateUserOperationGas', [deployOp(victim, { ...sponsoredFields(ZERO_SIG), callGasLimit: toHex(100 + i) }), ENTRY_POINT]);
    }
    const r = await send(deployOp(victim, { callGasLimit: '0x2' }));
    expect(r.error).toBeUndefined();
  });

  it('C3-1: estimates have their own per-IP budget (sends unaffected)', async () => {
    await limited({ estimateIpLimitPerMinute: 2 });
    for (let i = 0; i < 2; i++) expect((await rpc('eth_estimateUserOperationGas', [deployOp(30 + i, sponsoredFields(ZERO_SIG)), ENTRY_POINT])).error).toBeUndefined();
    const r = await rpc('eth_estimateUserOperationGas', [deployOp(33, sponsoredFields(ZERO_SIG)), ENTRY_POINT]);
    expect(r.error?.code).toBe(-32005);
    expect(r.error?.message).toMatch(/estimate per-IP/);
    expect((await send(deployOp(34))).error).toBeUndefined();
  });

  it('C3-1: the per-sender estimate budget is per caller IP and never locks out', async () => {
    await limited({ estimateSenderLimitPerMinute: 2 });
    const est = (n: number, ip: string) =>
      rpc('eth_estimateUserOperationGas', [deployOp(40, { ...sponsoredFields(ZERO_SIG), callGasLimit: toHex(n) }), ENTRY_POINT], { 'x-real-ip': ip });
    expect((await est(1, '203.0.113.7')).error).toBeUndefined();
    expect((await est(2, '203.0.113.7')).error).toBeUndefined();
    const over = await est(3, '203.0.113.7');
    expect(over.error?.code).toBe(-32005);
    expect(over.error?.message).toMatch(/estimate per-sender/);
    // another caller is not affected, and no lockout key exists for the sender
    expect((await est(4, '198.51.100.9')).error).toBeUndefined();
    expect(await redis.keys('bundler:anon:lock:*')).toEqual([]);
  });

  it('C3-2: a replay of a sponsored op with a junk account signature is never charged to the member', async () => {
    await limited({ accountLimitPerHour: 1 });
    const op = deployOp(50);
    expect((await send(op)).error).toBeUndefined();
    for (let i = 0; i < 5; i++) await send({ ...op, signature: toHex(1000 + i, { size: 4 }) });
    // The member's per-account bucket holds exactly the one original approval: no replay was
    // charged, so no strike and no lockout exist for the member.
    const buckets = await redis.keys(`bundler:anon:rl:account:${accountOf(creation(50)).toLowerCase()}:*`);
    expect(buckets.length).toBe(1);
    expect(await redis.get(buckets[0]!)).toBe('1');
    expect(await redis.keys('bundler:anon:strike:account:*')).toEqual([]);
  });

  it('C3-2: replays do not consume the member\'s quota (limit 2: original + replays + one new op all fine)', async () => {
    await limited({ accountLimitPerHour: 2 });
    const op = deployOp(51);
    expect((await send(op)).error).toBeUndefined();
    for (let i = 0; i < 3; i++) await send({ ...op, signature: toHex(2000 + i, { size: 4 }) });
    expect((await send(deployOp(51, { callGasLimit: '0x9' }))).error).toBeUndefined();
  });

  it('C3-2: an exact duplicate is dropped before the bundler', async () => {
    const op = deployOp(52);
    expect((await send(op)).error).toBeUndefined();
    const dup = await send(op);
    expect(dup.error?.message).toMatch(/duplicate_op/);
    expect(upstreamMethods.filter((m) => m === 'eth_sendUserOperation').length).toBe(1);
  });

  it('C3-2: resends of one approval with other account signatures are capped', async () => {
    const op = deployOp(53);
    await send(op);
    const outs: (string | undefined)[] = [];
    for (let i = 0; i < 6; i++) outs.push((await send({ ...op, signature: toHex(3000 + i, { size: 4 }) })).error?.message);
    expect(outs.filter((m) => m && /approval_resend_limit/.test(m)).length).toBeGreaterThan(0);
    expect(upstreamMethods.filter((m) => m === 'eth_sendUserOperation').length).toBeLessThanOrEqual(4);
  });

  it('C3-2: an op the bundler rejected may be sent again unchanged (not a duplicate)', async () => {
    upstreamSendError = true;
    const op = deployOp(54);
    await send(op);
    upstreamSendError = false;
    expect((await send(op)).error).toBeUndefined();
  });

  it('C3-3: estimates never write the creation memo', async () => {
    await rpc('eth_estimateUserOperationGas', [deployOp(60, sponsoredFields(ZERO_SIG)), ENTRY_POINT]);
    expect(await redis.keys('bundler:anon:creation:*')).toEqual([]);
  });

  it('C3-3: an admitted send writes the memo with a TTL', async () => {
    await send(deployOp(61));
    const key = `bundler:anon:creation:${accountOf(creation(61)).toLowerCase()}`;
    expect(await redis.get(key)).not.toBeNull();
    const ttl = await redis.ttl(key);
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(30 * 24 * 3600);
  });

  it('C3-3: a creation over the size cap is never stored', async () => {
    const big: AccountCreation = { ...creation(62), cfg: { ...creation(62).cfg, signers: Array.from({ length: 600 }, (_, i) => keccak256(toHex(`s${i}`))) } };
    const op = deployOp(62, { sender: accountOf(big), factoryData: encodeCreateAccount(big) });
    expect((await send(op)).error).toBeUndefined();
    expect(await redis.keys('bundler:anon:creation:*')).toEqual([]);
  });

  it('IPv6 callers share one anonymous per-IP bucket per /64', async () => {
    await limited({ ipLimitPerMinute: 2 });
    const h = (ip: string) => ({ 'x-real-ip': ip });
    expect((await send(deployOp(70), h('2001:db8:1:2::1'))).error).toBeUndefined();
    expect((await send(deployOp(71), h('2001:db8:1:2:ffff::9'))).error).toBeUndefined();
    const r = await send(deployOp(72), h('2001:0db8:0001:0002:abcd:0:0:7'));
    expect(r.error?.message).toMatch(/per-IP/);
    expect((await send(deployOp(73), h('2001:db8:1:3::1'))).error).toBeUndefined();
  });
});

const MINT_DATA = `0x0c8e0e23${'00'.repeat(96)}`;
const execMint = (): Hex => encodeFunctionData({ abi: EXEC_ABI_T, functionName: 'execute', args: [MEMBER_SBT, 0n, MINT_DATA as Hex] });
const EXEC_ABI_T = [
  { type: 'function', name: 'execute', stateMutability: 'nonpayable', inputs: [{ name: 'dest', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'data', type: 'bytes' }], outputs: [] },
] as const;

describe('REVIEWER-C3 follow-up: atomic first-sight decisions', () => {
  /**
   * ioredis-mock answers each command in order, so a check-then-set pair rarely interleaves across
   * requests. Real Redis round trips do. This wrapper adds a few ms to every command (as a network
   * hop does), which makes "GET, then SET" race deterministically; one atomic SET NX cannot.
   */
  function slowRedis(inner: InstanceType<typeof RedisMock>): InstanceType<typeof RedisMock> {
    return new Proxy(inner, {
      get(t, p) {
        const v = (t as unknown as Record<string | symbol, unknown>)[p];
        if (typeof v !== 'function') return v;
        return async (...args: unknown[]) => {
          await new Promise((r) => setTimeout(r, 3));
          return (v as (...a: unknown[]) => unknown).apply(t, args);
        };
      },
    });
  }

  it('concurrent copies of one op over a Redis with round-trip latency: exactly one reaches the bundler', async () => {
    redis = slowRedis(redis);
    await startGate(anonConfig());
    const op = deployOp(83);
    const outs = await Promise.all(Array.from({ length: 6 }, () => send(op)));
    expect(outs.filter((o) => o.error === undefined).length).toBe(1);
    expect(upstreamMethods.filter((m) => m === 'eth_sendUserOperation').length).toBe(1);
  });

  it('concurrent resends of one approval over a Redis with latency charge the member once', async () => {
    redis = slowRedis(redis);
    await startGate(anonConfig({ anonSponsored: { ...anonConfig().anonSponsored!, accountLimitPerHour: 1 } }));
    const op = deployOp(84);
    await Promise.all([0, 1, 2, 3].map((i) => send({ ...op, signature: toHex(6000 + i, { size: 4 }) })));
    const buckets = await redis.keys(`bundler:anon:rl:account:${accountOf(creation(84)).toLowerCase()}:*`);
    expect(buckets.length).toBe(1);
    expect(await redis.get(buckets[0]!)).toBe('1');
  });

  it('concurrent copies of one op: exactly one reaches the bundler', async () => {
    const op = deployOp(80);
    const outs = await Promise.all(Array.from({ length: 6 }, () => send(op)));
    expect(outs.filter((o) => o.error === undefined).length).toBe(1);
    expect(outs.filter((o) => /duplicate_op/.test(o.error?.message ?? '')).length).toBe(5);
    expect(upstreamMethods.filter((m) => m === 'eth_sendUserOperation').length).toBe(1);
  });

  it('concurrent resends of one approval charge the member exactly once', async () => {
    await startGate(anonConfig({ anonSponsored: { ...anonConfig().anonSponsored!, accountLimitPerHour: 1 } }));
    const op = deployOp(81);
    await Promise.all([0, 1, 2].map((i) => send({ ...op, signature: toHex(5000 + i, { size: 4 }) })));
    const buckets = await redis.keys(`bundler:anon:rl:account:${accountOf(creation(81)).toLowerCase()}:*`);
    expect(buckets.length).toBe(1);
    expect(await redis.get(buckets[0]!)).toBe('1');
  });

  /**
   * REVIEWER-C3 on #25: a member over the per-account limit sends a NEW approval as concurrent
   * copies (other account signatures). Only approvals that were actually CHARGED may have uncharged
   * resends; a first sight that was refused (or is still being charged) stays refused for the
   * window, so no copy gets past the limit.
   */
  async function overLimitBurst(r: unknown): Promise<number> {
    redis = r as never;
    await startGate(anonConfig({ anonSponsored: { ...anonConfig().anonSponsored!, accountLimitPerHour: 1 } }));
    expect((await send(deployOp(85, { callGasLimit: '0x1' }))).error).toBeUndefined(); // charged: limit used
    upstreamMethods.length = 0;
    let admitted = 0;
    for (let k = 0; k < 4; k++) {
      const op = deployOp(85, { callGasLimit: toHex(100 + k) });
      const outs = await Promise.all(Array.from({ length: 6 }, (_, i) => send({ ...op, signature: toHex(7000 + 10 * k + i, { size: 4 }) })));
      admitted += outs.filter((o) => o.error === undefined).length;
    }
    return admitted;
  }

  it('over the limit, concurrent copies of new approvals are never admitted (latency mock)', async () => {
    expect(await overLimitBurst(slowRedis(redis))).toBe(0);
    expect(upstreamMethods.filter((m) => m === 'eth_sendUserOperation').length).toBe(0);
  });

  it('a refused approval stays refused for its window (a later resend is not admitted)', async () => {
    await startGate(anonConfig({ anonSponsored: { ...anonConfig().anonSponsored!, accountLimitPerHour: 1 } }));
    expect((await send(deployOp(86, { callGasLimit: '0x1' }))).error).toBeUndefined();
    const op = deployOp(86, { callGasLimit: '0x2' });
    expect((await send(op)).error?.code).toBe(-32005);
    const again = await send({ ...op, signature: toHex(7999, { size: 4 }) });
    expect(again.error).toBeDefined();
    expect(again.error?.message).toMatch(/approval_not_charged/);
  });

  // A real Redis, when the host offers one (GATE_TEST_REDIS_URL); CI has none and skips it.
  it.skipIf(!process.env.GATE_TEST_REDIS_URL)('against a real Redis: over the limit, concurrent copies of new approvals are never admitted', async () => {
    const real = new Redis(process.env.GATE_TEST_REDIS_URL!, { db: 14 });
    await real.flushdb();
    try {
      expect(await overLimitBurst(real)).toBe(0);
    } finally {
      await real.flushdb();
      real.disconnect();
    }
  });

  const realUrl = process.env.GATE_TEST_REDIS_URL;
  it.skipIf(!realUrl)('against a real Redis: concurrent copies of one op, exactly one forwarded', async () => {
    const real = new Redis(realUrl!, { db: 15 });
    await real.flushdb();
    redis = real as never;
    await startGate(anonConfig());
    const op = deployOp(82);
    const outs = await Promise.all(Array.from({ length: 8 }, () => send(op)));
    expect(outs.filter((o) => o.error === undefined).length).toBe(1);
    expect(upstreamMethods.filter((m) => m === 'eth_sendUserOperation').length).toBe(1);
    await real.flushdb();
    real.disconnect();
  });
});

describe('STARK-SOAK F4/F5: sponsored-op guards before the bundler', () => {
  it('drops a sponsored first-op mint whose inner call reverts, simulated from the sender with 63/64 of the op callGasLimit', async () => {
    simRevert = true;
    const r = await send(deployOp(90, { callData: execMint(), callGasLimit: '0x1312d00' }));
    expect(r.error?.code).toBe(-32521);
    expect(r.error?.message).toMatch(/NullifierUsed/);
    expect(upstreamMethods).toEqual([]);
    // the op's callGasLimit plus the intrinsic cost of the inner call's data (the node charges it
    // inside a top-level eth_call)
    expect(simCalls.at(-1)).toEqual({ from: accountOf(creation(90)).toLowerCase(), to: MEMBER_SBT.toLowerCase(), gas: toHex(simulationGas((0x1312d00n * 63n) / 64n, MINT_DATA)) });
    expect(simulationGas(0x1312d00n, MINT_DATA)).toBeGreaterThan(0x1312d00n + 21_000n);
    expect(metric('bundler_gate_sponsored_op_rejects_total').join()).toMatch(/reason="inner_revert"/);
  });

  it('a dropped op can be sent again once it would succeed (the duplicate mark is released)', async () => {
    simRevert = true;
    const op = deployOp(91, { callData: execMint(), callGasLimit: '0x1312d00' });
    await send(op);
    simRevert = false;
    expect((await send(op)).error).toBeUndefined();
  });

  it('a deployed sender is simulated as the EntryPoint\'s call into it', async () => {
    const a = accountOf(creation(92));
    code.set(a.toLowerCase(), cloneRuntime(IMPL));
    const r = await send(accountOp(92, { callData: execMint(), callGasLimit: '0x186a0' }), { 'x-citrate-pq-account-creation': encodeCreateAccount(creation(92)) });
    expect(r.error).toBeUndefined();
    expect(simCalls.at(-1)).toEqual({ from: ENTRY_POINT.toLowerCase(), to: a.toLowerCase(), gas: toHex(simulationGas(0x186a0n, execMint())) });
  });

  it('keyless: no simulation (node refuses eth_call from a contract, G-19) = refused', async () => {
    simDown = true;
    const a = accountOf(creation(93));
    code.set(a.toLowerCase(), cloneRuntime(IMPL));
    const r = await send(accountOp(93, { callData: execMint(), callGasLimit: '0x186a0' }), { 'x-citrate-pq-account-creation': encodeCreateAccount(creation(93)) });
    expect(r.error?.message).toMatch(/simulation_unavailable/);
    expect(upstreamMethods).toEqual([]);
  });

  it('keyed: an inner revert is dropped; no simulation is relayed with a metric', async () => {
    const key = await mintApiKey(redis as never, 'op');
    const a = accountOf(creation(94));
    code.set(a.toLowerCase(), cloneRuntime(IMPL));
    simRevert = true;
    const r1 = await send(accountOp(94, { callData: execMint(), callGasLimit: '0x186a0' }), { authorization: `Bearer ${key}` });
    expect(r1.error?.code).toBe(-32521);
    simRevert = false;
    simDown = true;
    const r2 = await send(accountOp(94, { callData: execMint(), callGasLimit: '0x186a1' }), { authorization: `Bearer ${key}` });
    expect(r2.error).toBeUndefined();
    expect(metric('bundler_gate_sponsored_op_rejects_total').join()).toMatch(/simulation_unavailable_keyed_passed/);
  });

  it('caps a sponsored op\'s total gas at 28M by default: a real STARK mint as Core declares it fits (lead 2026-12-14)', async () => {
    const key = await mintApiKey(redis as never, 'op2');
    // A real mint: ~19.97M actual (rehearsal), Core declared ~22M on 2026-12-10: verification 1M,
    // call 9.5M, preVerification 11M (the ~630 KB calldata), paymaster verification 200k -> 21.7M.
    const mint = { verificationGasLimit: toHex(1_000_000), callGasLimit: toHex(9_500_000), preVerificationGas: toHex(11_000_000) };
    expect((await send(deployOp(95, mint), { authorization: `Bearer ${key}` })).error).toBeUndefined();
    // The devnet mint of 2026-12-14 was declared at 24.9M to 25.2M (over the old 24M cap): it fits.
    expect((await send(deployOp(97, { ...mint, callGasLimit: toHex(13_000_000) }), { authorization: `Bearer ${key}` })).error).toBeUndefined();
    // Up to 28M fits (1M + 15.8M + 11M + 200k).
    expect((await send(deployOp(98, { ...mint, callGasLimit: toHex(15_800_000) }), { authorization: `Bearer ${key}` })).error).toBeUndefined();
    // 28.05M: over.
    const r = await send(deployOp(96, { ...mint, callGasLimit: toHex(15_850_000) }), { authorization: `Bearer ${key}` });
    expect(r.error?.code).toBe(-32602);
    expect(r.error?.message).toMatch(/per-op cap 28000000/);
  });

  it('a keyless first-op STARK mint (about 620 KB of callData) reaches the bundler: the paymaster check names gas for its own calldata', async () => {
    await startGate(anonConfig({ mintContract: MEMBER_SBT }));
    const callData = encodeFunctionData({ abi: EXEC_ABI_T, functionName: 'execute', args: [MEMBER_SBT, 0n, `0x0c8e0e23${'7c'.repeat(620_000)}` as Hex] });
    // the gas fields Core declared for the devnet mint of 2026-12-15 (27.99M in all)
    const r = await send(
      deployOp(99, {
        callData,
        callGasLimit: toHex(12_147_747),
        verificationGasLimit: toHex(3_412_847),
        preVerificationGas: toHex(11_189_406),
        paymasterVerificationGasLimit: toHex(1_250_000),
      }),
    );
    expect(r.error).toBeUndefined();
    expect(upstreamMethods).toContain('eth_sendUserOperation');
    const pm = paymasterCallGas.at(-1);
    expect(pm).toBeDefined();
    // without a named gas the node runs the call at 1M, below the ~10M its data alone costs
    expect(pm!.intrinsic).toBeGreaterThan(NODE_DEFAULT_CALL_GAS);
    expect(pm!.gas).toBe(toHex(1_250_000n + pm!.intrinsic));
  });

  it('the paymaster check of a small op names its paymaster verification limit plus its data cost', async () => {
    const r = await send(deployOp(100));
    expect(r.error).toBeUndefined();
    const pm = paymasterCallGas.at(-1);
    expect(pm!.gas).toBe(toHex(0x30d40n + pm!.intrinsic));
  });

  it('boot refuses a per-op cap at or above the 30M block limit', () => {
    const base = { GATE_REDIS_URL: 'redis://r' };
    expect(loadConfig(base).maxSponsoredOpGas).toBe(28_000_000n);
    expect(() => loadConfig({ ...base, GATE_MAX_SPONSORED_OP_GAS: '30000000' })).toThrow(/GATE_MAX_SPONSORED_OP_GAS/);
    expect(() => loadConfig({ ...base, GATE_MAX_SPONSORED_OP_GAS: '29999999' })).toThrow(/GATE_MAX_SPONSORED_OP_GAS/);
    expect(() => loadConfig({ ...base, GATE_MAX_SPONSORED_OP_GAS: 'lots' })).toThrow(/GATE_MAX_SPONSORED_OP_GAS/);
    expect(loadConfig({ ...base, GATE_MAX_SPONSORED_OP_GAS: '25000000' }).maxSponsoredOpGas).toBe(25_000_000n);
  });

  it('the generated bundler config fits one capped op per bundle, under the block limit', () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const sh = readFileSync(join(here, '..', '..', 'scripts', 'citrate-bundler-entrypoint.sh'), 'utf8');
    // the bundle limit is a setting (BUNDLER_MAX_BUNDLE_GAS) with one default
    expect(sh).toContain('"maxBundleGas": ${BUNDLER_MAX_BUNDLE_GAS},');
    const m = /^: "\$\{BUNDLER_MAX_BUNDLE_GAS:=(\d+)\}"$/m.exec(sh);
    expect(m).not.toBeNull();
    const bundle = BigInt(m![1]!);
    // one op at the 28M default cap plus 1M of handleOps overhead fits the bundle limit
    expect(bundle).toBeGreaterThanOrEqual(loadConfig({ GATE_REDIS_URL: 'redis://r' }).maxSponsoredOpGas! + 1_000_000n);
    expect(bundle).toBeLessThan(30_000_000n);
  });
});
