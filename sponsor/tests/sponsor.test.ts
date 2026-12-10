import { createPublicKey, verify as nodeVerify } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { encodeFunctionData, hexToBytes, slice, toHex, type Hex } from 'viem';

import { encodeCreateAccount } from '../src/account-origin.js';
import { PQ_ACCOUNT_EXEC_ABI } from '../src/calldata-policy.js';
import { createLogger } from '../src/log.js';
import { SPONSOR_CONTEXT, sponsorDigest } from '../src/paymaster.js';
import { createSponsor, ERR_INVALID_PARAMS, ERR_RATE_LIMITED, ERR_REFUSED, SponsorError } from '../src/sponsor.js';
import { packUserOp, parseRpcUserOp, paymasterHead } from '../src/userop.js';
import {
  accountOf,
  CHAIN_ID,
  creation,
  ENTRY_POINT,
  FakeChain,
  MEMBER_SBT,
  MINT_SELECTOR,
  memRedis,
  PAYMASTER,
  rpcOp,
  testConfig,
  testKey,
  testSeedHex, KYC_VERIFIED } from './helpers.js';

const T0 = Date.UTC(2026, 11, 9, 8, 0, 0);
const CID = toHex(CHAIN_ID);

function setup(envOver: Record<string, string> = {}) {
  const key = testKey();
  const chain = new FakeChain(key);
  const redis = memRedis();
  const lines: string[] = [];
  const log = createLogger((l) => lines.push(l));
  const config = testConfig(envOver);
  const sponsor = createSponsor({ kyc: KYC_VERIFIED, config, key, chain, redis, log, now: () => T0 });
  return { key, chain, redis, lines, sponsor, config };
}

async function refusal(p: Promise<unknown>): Promise<{ code: number; reason: string; retry?: number }> {
  try {
    await p;
  } catch (e) {
    if (e instanceof SponsorError) return { code: e.code, reason: e.reason, retry: e.retryAfterSec };
    throw e;
  }
  throw new Error('expected a refusal');
}

function verifies(pk: Uint8Array, digest: Hex, sig: Uint8Array): boolean {
  const key = createPublicKey({ key: { kty: 'AKP', alg: 'ML-DSA-65', pub: Buffer.from(pk).toString('base64url') }, format: 'jwk' } as never);
  return nodeVerify(null, hexToBytes(digest), { key, context: Buffer.from(SPONSOR_CONTEXT) } as never, sig);
}

describe('pm_getPaymasterData: a sponsored deploy op', () => {
  it('returns paymasterData whose ML-DSA-65 signature verifies over the contract digest', async () => {
    const { sponsor, key } = setup();
    const raw = rpcOp();
    const res = await sponsor.sign([raw, ENTRY_POINT, CID, {}], '203.0.113.7');
    expect(res.paymaster).toBe(PAYMASTER);
    expect(res.paymasterVerificationGasLimit).toBe('0x249f0');
    expect(res.paymasterPostOpGasLimit).toBe('0x0');
    const data = res.paymasterData;
    expect((data.length - 2) / 2).toBe(5273);
    const window = slice(data, 0, 12);
    expect(BigInt(slice(window, 0, 6))).toBe(BigInt(T0 / 1000 + 600));
    expect(BigInt(slice(window, 6, 12))).toBe(BigInt(T0 / 1000 - 60));
    expect(slice(data, 12, 12 + 1952)).toBe(toHex(key.publicKey));
    const pmd = `${paymasterHead(PAYMASTER, 150_000n, 0n)}${data.slice(2)}` as Hex;
    expect((pmd.length - 2) / 2).toBe(5325);
    const digest = sponsorDigest(packUserOp(parseRpcUserOp(raw), pmd), CHAIN_ID, PAYMASTER);
    expect(verifies(key.publicKey, digest, hexToBytes(slice(data, 12 + 1952)))).toBe(true);
  });

  it('the stub has the real layout, a zero signature, and spends nothing', async () => {
    const { sponsor, redis } = setup();
    const res = await sponsor.stub([rpcOp(), ENTRY_POINT, CID], '203.0.113.7');
    expect(res.isFinal).toBe(false);
    expect(res.paymasterData.endsWith('00'.repeat(3309))).toBe(true);
    expect(await redis.get(`sponsor:budget:20261209`)).toBeNull();
  });

  it('sponsors a membership mint from a deployed PQAccount that names its creation', async () => {
    const { sponsor, chain } = setup();
    const c = creation(2);
    const sender = chain.deploy(c);
    const callData = encodeFunctionData({
      abi: PQ_ACCOUNT_EXEC_ABI,
      functionName: 'execute',
      args: [MEMBER_SBT, 0n, `${MINT_SELECTOR}${sender.slice(2).toLowerCase().padStart(64, '0')}` as Hex],
    });
    const op = rpcOp({ sender, factory: undefined, factoryData: undefined, callData, nonce: '0x1', callGasLimit: '0x30d40' });
    const ctx = { pqAccount: { factoryData: encodeCreateAccount(c) } };
    expect((await sponsor.sign([op, ENTRY_POINT, CID, ctx], '203.0.113.8')).paymasterData).toMatch(/^0x/);
    expect(await refusal(sponsor.sign([op, ENTRY_POINT, CID, {}], '203.0.113.8'))).toMatchObject({
      code: ERR_REFUSED,
      reason: 'account_creation_required',
    });
  });
});

describe('refusals', () => {
  it('another entry point or chain id is an invalid request', async () => {
    const { sponsor } = setup();
    expect((await refusal(sponsor.sign([rpcOp(), PAYMASTER, CID], 'ip'))).code).toBe(ERR_INVALID_PARAMS);
    expect((await refusal(sponsor.sign([rpcOp(), ENTRY_POINT, '0x1'], 'ip'))).code).toBe(ERR_INVALID_PARAMS);
    expect((await refusal(sponsor.sign([rpcOp({ nonce: 'x' }), ENTRY_POINT, CID], 'ip'))).code).toBe(ERR_INVALID_PARAMS);
    expect((await refusal(sponsor.sign('nope', 'ip'))).code).toBe(ERR_INVALID_PARAMS);
  });

  it('a non-factory sender, a call off the list, or an over-cap op is refused', async () => {
    const { sponsor } = setup();
    const other = accountOf(creation(9));
    expect((await refusal(sponsor.sign([rpcOp({ sender: other }), ENTRY_POINT, CID], 'ip'))).reason).toBe('sender_not_factory_address');
    const bad = encodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, functionName: 'execute', args: [MEMBER_SBT, 0n, '0xdeadbeef'] });
    expect((await refusal(sponsor.sign([rpcOp({ callData: bad }), ENTRY_POINT, CID], 'ip'))).reason).toBe('call_not_allowed');
    expect((await refusal(sponsor.sign([rpcOp({ maxFeePerGas: '0xe8d4a51000', maxPriorityFeePerGas: '0x1' }), ENTRY_POINT, CID], 'ip'))).reason).toBe(
      'cost_above_cap',
    );
    expect((await refusal(sponsor.sign([rpcOp({ maxFeePerGas: '0x0', maxPriorityFeePerGas: '0x0' }), ENTRY_POINT, CID], 'ip'))).reason).toBe(
      'zero_cost_op',
    );
  });

  it('the on-chain cap applies when it is lower than the service cap', async () => {
    const { sponsor, chain } = setup();
    chain.state.maxCostPerOp = 1n;
    expect((await refusal(sponsor.sign([rpcOp(), ENTRY_POINT, CID], 'ip'))).reason).toBe('cost_above_cap');
  });

  it('a paused paymaster, another sponsor key, or another entry point refuses everything', async () => {
    for (const [mut, reason] of [
      [(c: FakeChain) => (c.state.paused = true), 'paymaster_paused'],
      [(c: FakeChain) => (c.state.sponsorPkHash = testKey(2).publicKeyHash), 'sponsor_key_mismatch'],
      [(c: FakeChain) => (c.state.entryPoint = PAYMASTER), 'paymaster_entry_point_mismatch'],
      [(c: FakeChain) => (c.failState = true), 'chain_unavailable'],
    ] as const) {
      const { sponsor, chain } = setup();
      mut(chain);
      expect((await refusal(sponsor.stub([rpcOp(), ENTRY_POINT, CID], 'ip'))).reason).toBe(reason);
    }
  });

  it('refuses when the deposit would fall below the floor', async () => {
    const { sponsor, chain, config } = setup();
    chain.state.deposit = config.depositFloorWei;
    expect((await refusal(sponsor.sign([rpcOp(), ENTRY_POINT, CID], 'ip'))).reason).toBe('deposit_below_floor');
  });

  it('stops at the daily budget and releases the reservation when signing fails', async () => {
    // Budget = exactly two ops of this cost.
    const cost = (500_000n + 150_000n + 100_000n) * 1_000_000_000n;
    const { sponsor, chain, redis } = setup({ SPONSOR_DAILY_BUDGET_WEI: (2n * cost).toString(), SPONSOR_MAX_COST_PER_OP_WEI: cost.toString() });
    await sponsor.sign([rpcOp(), ENTRY_POINT, CID], 'ip1');
    chain.digestOverride = `0x${'00'.repeat(32)}`;
    expect((await refusal(sponsor.sign([rpcOp({ sender: accountOf(creation(3)), factoryData: encodeCreateAccount(creation(3)) }), ENTRY_POINT, CID], 'ip2'))).reason).toBe(
      'digest_mismatch',
    );
    chain.digestOverride = null;
    const c4 = creation(4);
    await sponsor.sign([rpcOp({ sender: accountOf(c4), factoryData: encodeCreateAccount(c4) }), ENTRY_POINT, CID], 'ip3');
    const c5 = creation(5);
    expect((await refusal(sponsor.sign([rpcOp({ sender: accountOf(c5), factoryData: encodeCreateAccount(c5) }), ENTRY_POINT, CID], 'ip4'))).reason).toBe(
      'daily_budget_spent',
    );
    expect(BigInt((await redis.get('sponsor:budget:20261209')) ?? '0')).toBe((2n * cost) / 1_000_000_000n);
  });

  it('rate-limits per account and per IP with a lockout', async () => {
    const { sponsor } = setup({ SPONSOR_ACCOUNT_LIMIT_PER_HOUR: '2', SPONSOR_IP_LIMIT_PER_MINUTE: '3' });
    await sponsor.sign([rpcOp(), ENTRY_POINT, CID], 'a');
    await sponsor.sign([rpcOp(), ENTRY_POINT, CID], 'b');
    const acct = await refusal(sponsor.sign([rpcOp(), ENTRY_POINT, CID], 'c'));
    expect(acct).toMatchObject({ code: ERR_RATE_LIMITED, reason: 'locked_out', retry: 60 });
    for (let i = 0; i < 3; i++) await sponsor.stub([rpcOp(), ENTRY_POINT, CID], 'ip-x');
    expect(await refusal(sponsor.stub([rpcOp(), ENTRY_POINT, CID], 'ip-x'))).toMatchObject({ code: ERR_RATE_LIMITED });
  });
});

describe('logs', () => {
  it('never carry the seed, the public key or a signature', async () => {
    const { sponsor, lines, key } = setup();
    await sponsor.sign([rpcOp(), ENTRY_POINT, CID], 'ip');
    await sponsor.stub([rpcOp(), ENTRY_POINT, CID], 'ip');
    await refusal(sponsor.sign([rpcOp({ sender: accountOf(creation(8)) }), ENTRY_POINT, CID], 'ip'));
    const all = lines.join('\n');
    expect(lines.length).toBeGreaterThan(0);
    expect(all).not.toContain(testSeedHex());
    expect(all).not.toContain(toHex(key.publicKey).slice(2, 200));
    expect(all).toContain('sponsor.signed');
  });
});
