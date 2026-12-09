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
import {
  decodeFunctionData,
  encodeAbiParameters,
  getAddress,
  keccak256,
  pad,
  toFunctionSelector,
  toHex,
  type Address,
  type Hex,
} from 'viem';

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

const SEL_IMPLEMENTATION = toFunctionSelector('implementation()');
const SEL_SPONSOR_PK_HASH = toFunctionSelector('sponsorPkHash()');
const SEL_PAUSED = toFunctionSelector('paused()');
const SEL_BALANCE_OF = '0x70a08231';

function chainAnswer(method: string, params: unknown[]): { result?: unknown; error?: { code: number; message: string } } {
  if (chainDown) return { error: { code: -32000, message: 'node unavailable' } };
  if (method === 'eth_getCode') return { result: code.get(String(params[0]).toLowerCase()) ?? '0x' };
  if (method === 'eth_getBlockByNumber') return { result: { number: '0x10', timestamp: toHex(chainNow) } };
  if (method !== 'eth_call') return { result: '0x' };
  const call = params[0] as { to: string; from?: string; data: string };
  const to = call.to.toLowerCase();
  if (to === FACTORY.toLowerCase() && call.data === SEL_IMPLEMENTATION) {
    return { result: pad(factoryImpl.toLowerCase() as Hex, { size: 32 }) };
  }
  if (call.data.startsWith(SEL_BALANCE_OF)) return { result: pad(toHex(10n ** 18n), { size: 32 }) };
  if (to !== PAYMASTER.toLowerCase()) return { error: { code: 3, message: 'execution reverted' } };
  if (call.data === SEL_SPONSOR_PK_HASH) return { result: pkHashOnChain };
  if (call.data === SEL_PAUSED) return { result: pad(toHex(pmPaused ? 1 : 0), { size: 32 }) };
  // validatePaymasterUserOp(op, userOpHash, maxCost), as Tok1bVerifyingPaymaster answers it.
  const d = decodeFunctionData({ abi: PAYMASTER_VALIDATE_ABI, data: call.data as Hex });
  const [op, , maxCost] = d.args as unknown as [{ paymasterAndData: Hex }, Hex, bigint];
  paymasterCalls.push({ from: call.from?.toLowerCase(), maxCost });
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

function startServer(handle: (method: string, params: unknown[]) => { result?: unknown; error?: unknown }): Promise<{ server: Server; url: string }> {
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const out = handle(body.method, body.params ?? []);
        res.writeHead(200, { 'content-type': 'application/json' });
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
    trustedProxies: [],
    selfServeKeys: false,
    anonSponsored: {
      factory: FACTORY,
      implementation: IMPL,
      accountLimitPerHour: 1000,
      ipLimitPerMinute: 1000,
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
async function rpc(method: string, params: unknown[], headers: Record<string, string> = {}) {
  const res = await fetch(`${gateUrl}/rpc`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify({ jsonrpc: '2.0', id: nextId++, method, params }),
  });
  return (await res.json()) as { result?: unknown; error?: { code: number; message: string } };
}
const send = (op: unknown, headers: Record<string, string> = {}) => rpc('eth_sendUserOperation', [op, ENTRY_POINT], headers);

beforeAll(async () => {
  upstream = await startServer((method) => {
    upstreamMethods.push(method);
    if (method === 'eth_sendUserOperation') return { result: `0x${'ab'.repeat(32)}` };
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
  upstreamMethods.length = 0;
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
    expect(r.result).toBe(`0x${'ab'.repeat(32)}`);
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
    const r2 = await send(accountOp(5));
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

  it('admits the read-only lookups a member wallet needs (receipt, entry points)', async () => {
    expect((await rpc('eth_supportedEntryPoints', [])).error).toBeUndefined();
    expect((await rpc('eth_getUserOperationReceipt', [`0x${'ab'.repeat(32)}`])).error).toBeUndefined();
    expect(upstreamMethods).toEqual(['eth_supportedEntryPoints', 'eth_getUserOperationReceipt']);
  });

  it('keyed callers keep their path: a valid key may still send a self-paid op', async () => {
    const key = await mintApiKey(redis as never, 'test');
    const op = deployOp(1, { factory: OTHER_FACTORY });
    for (const k of ['paymaster', 'paymasterVerificationGasLimit', 'paymasterPostOpGasLimit', 'paymasterData']) delete op[k];
    const r = await send(op, { authorization: `Bearer ${key}` });
    expect(r.error).toBeUndefined();
  });
});

describe('anonymous rate limits', () => {
  it('per-account limit trips, then locks the account out with backoff', async () => {
    await startGate(anonConfig({ anonSponsored: { ...anonConfig().anonSponsored!, accountLimitPerHour: 2 } }));
    expect((await send(deployOp(7))).error).toBeUndefined();
    expect((await send(deployOp(7))).error).toBeUndefined();
    const third = await send(deployOp(7));
    expect(third.error?.code).toBe(-32005);
    expect(third.error?.message).toMatch(/per-account/);
    expect(third.error?.message).toMatch(/retry after 60s/);
    // Still locked (no new strike, the time left).
    const fourth = await send(deployOp(7));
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
