/**
 * Mint gas settings at the sponsor (DEPLOY.md "Mint gas settings", lead 2026-12-14).
 *
 * - One sponsored op may carry SPONSOR_MAX_OP_GAS (default 28M; block ceiling 30M).
 * - The paymaster verification gas is a setting end to end: SPONSOR_PM_VERIFICATION_GAS for an
 *   ordinary op (default 150k) and SPONSOR_PM_VERIFICATION_GAS_MINT for a membership mint
 *   (default 1.25M: the paymaster hashes the op's whole callData). Compose passes both through.
 * - Every chain read names its gas (SPONSOR_READ_CALL_GAS); the execution-phase simulation names
 *   the op's callGasLimit plus the intrinsic cost of the call's data.
 * Test keys only.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { encodeFunctionData, toHex, type Hex } from 'viem';

import { encodeCreateAccount } from '../src/account-origin.js';
import { PQ_ACCOUNT_EXEC_ABI } from '../src/calldata-policy.js';
import { createChainReader, DEFAULT_READ_CALL_GAS, type RpcRequest } from '../src/chain.js';
import {
  BLOCK_GAS_CEILING,
  DEFAULT_BUNDLE_GAS_LIMIT,
  DEFAULT_MAX_OP_GAS,
  DEFAULT_PM_VERIFICATION_GAS,
  DEFAULT_PM_VERIFICATION_GAS_MINT,
  MAX_PM_VERIFICATION_GAS,
  gasSettingsReport,
  oneOpBundleGas,
} from '../src/config.js';
import { createLogger } from '../src/log.js';
import { createSponsor, SponsorError } from '../src/sponsor.js';
import { firstOpInnerGas, intrinsicGas, type PackedUserOp } from '../src/userop.js';
import {
  accountOf,
  CHAIN_ID,
  creation,
  ENTRY_POINT,
  FACTORY,
  FakeChain,
  KYC_VERIFIED,
  MEMBER_SBT,
  MINT_SELECTOR,
  memRedis,
  PAYMASTER,
  rpcOp,
  testConfig,
  testKey,
} from './helpers.js';

const CID = toHex(CHAIN_ID);
const T0 = Date.UTC(2026, 11, 14, 16, 0, 0);
/** A 630 KB op is parsed, hashed and signed several times per test: slow on a busy host. */
const BIG_OP_TIMEOUT_MS = 60_000;
const COMPOSE = readFileSync(resolve(__dirname, '..', '..', 'docker-compose.yml'), 'utf8');

function exec(target: string, inner: Hex): Hex {
  return encodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, functionName: 'execute', args: [target as Hex, 0n, inner] });
}
/** mint(to = the setup's account, ...) padded to a proof of `n` bytes, one byte in sixteen zero. */
function mintData(n: number): Hex {
  const to = accountOf(creation(7)).slice(2).toLowerCase().padStart(64, '0');
  return `${MINT_SELECTOR}${to}${('ab'.repeat(15) + '00').repeat(Math.ceil(n / 16))}` as Hex;
}

class RecordingChain extends FakeChain {
  digested: PackedUserOp[] = [];
  override async sponsorDigest(op: PackedUserOp) {
    this.digested.push(op);
    return super.sponsorDigest(op);
  }
}

function setup(env: Record<string, string> = {}) {
  const key = testKey();
  const chain = new RecordingChain(key);
  const c = creation(7);
  const sender = chain.deploy(c);
  const config = testConfig({ SPONSOR_MINT_CONTRACT: MEMBER_SBT, SPONSOR_MAX_COST_PER_OP_WEI: (10n ** 17n).toString(), ...env });
  const sponsor = createSponsor({ kyc: KYC_VERIFIED, config, key, chain, redis: memRedis(), log: createLogger(() => undefined), now: () => T0 });
  const fee = { maxFeePerGas: '0x1', maxPriorityFeePerGas: '0x1' };
  const op = (over: Record<string, unknown>) => rpcOp({ sender, factory: undefined, factoryData: undefined, nonce: '0x1', ...fee, ...over });
  const ctx = { pqAccount: { factoryData: encodeCreateAccount(c) } };
  return { sponsor, chain, config, op, ctx, sender };
}

async function refusal(p: Promise<unknown>): Promise<string> {
  try {
    await p;
    return 'ok';
  } catch (e) {
    if (e instanceof SponsorError) return e.reason;
    throw e;
  }
}

/** The devnet mint of 2026-12-14 as Core declared it: about 25.2M with the mint paymaster gas. */
const DEVNET_MINT = { verificationGasLimit: toHex(3_400_000), callGasLimit: toHex(10_100_000), preVerificationGas: toHex(10_400_000) };

describe('the numbers are named settings with one default each', () => {
  it('defaults: 28M per op under the 30M ceiling; paymaster gas 150k, and 1.25M for a mint', () => {
    expect(BLOCK_GAS_CEILING).toBe(30_000_000);
    expect(DEFAULT_MAX_OP_GAS).toBe(28_000_000);
    expect(DEFAULT_PM_VERIFICATION_GAS).toBe(150_000);
    expect(DEFAULT_PM_VERIFICATION_GAS_MINT).toBe(1_250_000);
    expect(DEFAULT_READ_CALL_GAS).toBe(50_000_000n);
    const c = testConfig();
    expect(c.maxOpGas).toBe(28_000_000n);
    expect(c.pmVerificationGas).toBe(150_000n);
    expect(c.pmVerificationGasMint).toBe(1_250_000n);
    expect(c.readCallGas).toBe(50_000_000n);
  });

  it('each is configurable inside its bounds, refused outside', () => {
    expect(testConfig({ SPONSOR_PM_VERIFICATION_GAS_MINT: '2000000' }).pmVerificationGasMint).toBe(BigInt(MAX_PM_VERIFICATION_GAS));
    expect(() => testConfig({ SPONSOR_PM_VERIFICATION_GAS_MINT: '2000001' })).toThrow(/SPONSOR_PM_VERIFICATION_GAS_MINT/);
    expect(() => testConfig({ SPONSOR_PM_VERIFICATION_GAS_MINT: '49999' })).toThrow(/SPONSOR_PM_VERIFICATION_GAS_MINT/);
    expect(() => testConfig({ SPONSOR_PM_VERIFICATION_GAS_MINT: 'lots' })).toThrow(/SPONSOR_PM_VERIFICATION_GAS_MINT/);
    expect(testConfig({ SPONSOR_PM_VERIFICATION_GAS: '400000' }).pmVerificationGas).toBe(400_000n);
    expect(testConfig({ SPONSOR_READ_CALL_GAS: '30000000' }).readCallGas).toBe(30_000_000n);
    expect(() => testConfig({ SPONSOR_READ_CALL_GAS: '50000001' })).toThrow(/SPONSOR_READ_CALL_GAS/);
    expect(() => testConfig({ SPONSOR_MAX_OP_GAS: String(BLOCK_GAS_CEILING) })).toThrow(/SPONSOR_MAX_OP_GAS/);
  });

  it('the mint value may not be below the ordinary one', () => {
    expect(() => testConfig({ SPONSOR_PM_VERIFICATION_GAS: '1500000' })).toThrow(/SPONSOR_PM_VERIFICATION_GAS_MINT must not be below/);
    expect(testConfig({ SPONSOR_PM_VERIFICATION_GAS: '1500000', SPONSOR_PM_VERIFICATION_GAS_MINT: '1500000' }).pmVerificationGasMint).toBe(1_500_000n);
  });

  it('compose passes the settings through to the sponsor', () => {
    for (const [k, d] of [
      ['SPONSOR_MAX_OP_GAS', '28000000'],
      ['SPONSOR_PM_VERIFICATION_GAS', '150000'],
      ['SPONSOR_PM_VERIFICATION_GAS_MINT', '1250000'],
      ['SPONSOR_PM_POSTOP_GAS', '0'],
      ['SPONSOR_READ_CALL_GAS', '50000000'],
    ] as const) {
      expect(COMPOSE).toContain(`${k}: \${${k}:-${d}}`);
    }
  });
});

describe('the per-op cap is held against the bundle limit and the block ceiling at start', () => {
  it('defaults agree: cap 28M, bundle limit 29M, block 30M; one op at the cap fits a block', () => {
    expect(DEFAULT_BUNDLE_GAS_LIMIT).toBe(29_000_000);
    expect(testConfig().bundleGasLimit).toBe(29_000_000n);
    // 28M + 100k + 10k + two 1/64ths of (28M + 10k)
    expect(oneOpBundleGas(28_000_000n)).toBe(29_006_267n);
    expect(oneOpBundleGas(29_000_000n)).toBeGreaterThan(BigInt(BLOCK_GAS_CEILING));
  });

  it('refuses a cap above the bundle limit, and a cap whose one-op bundle cannot fit a block', () => {
    expect(() => testConfig({ SPONSOR_MAX_OP_GAS: '29000001' })).toThrow(/SPONSOR_MAX_OP_GAS .* above the bundle limit/);
    expect(() => testConfig({ SPONSOR_MAX_OP_GAS: '28500000', SPONSOR_BUNDLE_GAS_LIMIT: '28000000' })).toThrow(/above the bundle limit/);
    expect(() => testConfig({ SPONSOR_MAX_OP_GAS: '29000000' })).toThrow(/cannot fit a block/);
    expect(testConfig({ SPONSOR_MAX_OP_GAS: '28900000' }).maxOpGas).toBe(28_900_000n);
  });

  it('refuses a bundle limit at or above the block ceiling', () => {
    expect(() => testConfig({ SPONSOR_BUNDLE_GAS_LIMIT: String(BLOCK_GAS_CEILING) })).toThrow(/SPONSOR_BUNDLE_GAS_LIMIT/);
    expect(testConfig({ SPONSOR_BUNDLE_GAS_LIMIT: '29500000' }).bundleGasLimit).toBe(29_500_000n);
  });

  it('compose hands the sponsor the bundler\'s own bundle limit (one name in the host settings)', () => {
    expect(COMPOSE).toContain('SPONSOR_BUNDLE_GAS_LIMIT: ${BUNDLER_MAX_BUNDLE_GAS:-29000000}');
  });
});

describe('the gas settings are said at start', () => {
  it('one line with the effective numbers', () => {
    const r = gasSettingsReport(testConfig());
    expect(r.level).toBe('info');
    expect(r.event).toBe('sponsor.gas_settings');
    expect(r.fields).toEqual({
      maxOpGas: '28000000',
      bundleGasLimit: '29000000',
      blockGasCeiling: '30000000',
      oneOpBundleGas: '29006267',
      mintOpGas: '28000000',
      pmVerificationGas: '150000',
      pmVerificationGasMint: '1250000',
      pmPostOpGas: '0',
      readCallGas: '50000000',
    });
  });

  it('a pinned cap below what a membership mint declares is a warning that says so', () => {
    const r = gasSettingsReport(testConfig({ SPONSOR_MAX_OP_GAS: '24000000' }));
    expect(r.level).toBe('warn');
    expect(r.fields.warning).toMatch(/SPONSOR_MAX_OP_GAS=24000000 is below the 28000000 a membership mint declares/);
    expect(r.fields.warning).toMatch(/every mint will be refused/);
  });

  it('postOp gas above zero is a warning: compose now passes the setting through, so it takes effect', () => {
    const r = gasSettingsReport(testConfig({ SPONSOR_PM_POSTOP_GAS: '50000' }));
    expect(r.level).toBe('warn');
    expect(r.fields.warning).toMatch(/SPONSOR_PM_POSTOP_GAS=50000/);
  });
});

describe('paymaster verification gas follows the op', () => {
  it('a membership mint is answered and signed with the mint setting', { timeout: BIG_OP_TIMEOUT_MS }, async () => {
    const { sponsor, chain, op, ctx } = setup();
    const mint = op({ callData: exec(MEMBER_SBT, mintData(630 * 1024)), ...DEVNET_MINT });
    const stub = await sponsor.stub([mint, ENTRY_POINT, CID, ctx], '203.0.113.7');
    expect(BigInt(stub.paymasterVerificationGasLimit)).toBe(1_250_000n);
    const signed = await sponsor.sign([mint, ENTRY_POINT, CID, ctx], '203.0.113.7');
    expect(BigInt(signed.paymasterVerificationGasLimit)).toBe(1_250_000n);
    // the signed digest covers the same figure: paymasterAndData = paymaster | verification gas | postOp gas | ...
    const head = chain.digested.at(-1)!.paymasterAndData;
    expect(head.slice(0, 42).toLowerCase()).toBe(PAYMASTER.toLowerCase());
    expect(BigInt(`0x${head.slice(42, 74)}`)).toBe(1_250_000n);
    expect(BigInt(`0x${head.slice(74, 106)}`)).toBe(0n);
  });

  it('every other op keeps the ordinary setting', async () => {
    const { sponsor, chain } = setup();
    const signed = await sponsor.sign([rpcOp({ maxFeePerGas: '0x1', maxPriorityFeePerGas: '0x1' }), ENTRY_POINT, CID, {}], '203.0.113.7');
    expect(BigInt(signed.paymasterVerificationGasLimit)).toBe(150_000n);
    expect(BigInt(`0x${chain.digested.at(-1)!.paymasterAndData.slice(42, 74)}`)).toBe(150_000n);
  });

  it('both follow the configuration', { timeout: BIG_OP_TIMEOUT_MS }, async () => {
    const { sponsor, op, ctx } = setup({ SPONSOR_PM_VERIFICATION_GAS: '200000', SPONSOR_PM_VERIFICATION_GAS_MINT: '1400000' });
    const mint = op({ callData: exec(MEMBER_SBT, mintData(630 * 1024)), ...DEVNET_MINT });
    expect(BigInt((await sponsor.stub([mint, ENTRY_POINT, CID, ctx], '203.0.113.7')).paymasterVerificationGasLimit)).toBe(1_400_000n);
    const plain = rpcOp({ maxFeePerGas: '0x1', maxPriorityFeePerGas: '0x1' });
    expect(BigInt((await sponsor.stub([plain, ENTRY_POINT, CID, {}], '203.0.113.7')).paymasterVerificationGasLimit)).toBe(200_000n);
  });

  it('a mint to another contract is not the mint shape (ordinary gas; the rules still decide)', async () => {
    const { sponsor, op, ctx } = setup({ SPONSOR_MINT_CONTRACT: '0x3333333333333333333333333333333333333333' });
    const small = op({ callData: exec(MEMBER_SBT, mintData(64)), callGasLimit: toHex(500_000) });
    expect(BigInt((await sponsor.stub([small, ENTRY_POINT, CID, ctx], '203.0.113.7')).paymasterVerificationGasLimit)).toBe(150_000n);
  });
});

describe('the per-op cap', () => {
  it('the devnet mint (about 25.2M, over the old 24M cap) is signed; an op over 28M is refused', { timeout: BIG_OP_TIMEOUT_MS }, async () => {
    const { sponsor, op, ctx } = setup();
    const callData = exec(MEMBER_SBT, mintData(630 * 1024));
    // 3.4M + 10.1M + 10.4M + 1.25M paymaster = 25.15M
    const ok = await sponsor.sign([op({ callData, ...DEVNET_MINT }), ENTRY_POINT, CID, ctx], '203.0.113.7');
    expect(ok.paymasterData).toMatch(/^0x/);
    // 3.4M + 12.95M + 10.4M + 1.25M = 28.0M: the cap itself fits
    expect(await refusal(sponsor.sign([op({ callData, ...DEVNET_MINT, callGasLimit: toHex(12_950_000) }), ENTRY_POINT, CID, ctx], '203.0.113.8'))).toBe('ok');
    // one more gas unit is over: the mint's own paymaster gas counts
    expect(await refusal(sponsor.sign([op({ callData, ...DEVNET_MINT, callGasLimit: toHex(12_950_001) }), ENTRY_POINT, CID, ctx], '203.0.113.9'))).toBe('op_gas_above_cap');
  });
});

describe('chain reads name their gas', () => {
  function recorder(answer: unknown = '0x' + '00'.repeat(32)) {
    const calls: { method: string; params: unknown[] }[] = [];
    const rpc: RpcRequest = async (method, params) => {
      calls.push({ method, params });
      return answer;
    };
    return { rpc, calls };
  }
  const addrs = { paymaster: PAYMASTER, entryPoint: ENTRY_POINT, factory: FACTORY };

  it('a view call names SPONSOR_READ_CALL_GAS (the default is the node ceiling for one call)', async () => {
    const { rpc, calls } = recorder();
    await createChainReader(rpc, addrs).factoryImplementation();
    expect((calls[0]!.params[0] as { gas: string }).gas).toBe(toHex(DEFAULT_READ_CALL_GAS));
    const custom = recorder();
    await createChainReader(custom.rpc, addrs, { readCallGas: 30_000_000n }).factoryImplementation();
    expect((custom.calls[0]!.params[0] as { gas: string }).gas).toBe(toHex(30_000_000n));
  });

  it('the digest read of a mint-sized op names gas above the data cost', async () => {
    const { rpc, calls } = recorder();
    const op: PackedUserOp = {
      sender: accountOf(creation(7)),
      nonce: 1n,
      initCode: '0x',
      callData: exec(MEMBER_SBT, mintData(630 * 1024)),
      accountGasLimits: `0x${'00'.repeat(32)}`,
      preVerificationGas: 0n,
      gasFees: `0x${'00'.repeat(32)}`,
      paymasterAndData: '0x',
      signature: '0x',
    };
    await createChainReader(rpc, addrs).sponsorDigest(op);
    const sent = calls[0]!.params[0] as { gas: string; data: Hex };
    expect(BigInt(sent.gas)).toBeGreaterThan(intrinsicGas(sent.data));
    expect(intrinsicGas(sent.data)).toBeGreaterThan(9_800_000n);
  });

  it('the execution-phase simulation names callGasLimit + the intrinsic cost of the data, at most the read gas', async () => {
    const { rpc, calls } = recorder('0x');
    const data = mintData(630 * 1024);
    const reader = createChainReader(rpc, addrs);
    await reader.simulate({ from: accountOf(creation(7)), to: MEMBER_SBT, data, gas: 10_100_000n });
    expect(BigInt((calls[0]!.params[0] as { gas: string }).gas)).toBe(10_100_000n + intrinsicGas(data));
    await reader.simulate({ from: accountOf(creation(7)), to: MEMBER_SBT, data: '0x', gas: 100_000n });
    expect(BigInt((calls[1]!.params[0] as { gas: string }).gas)).toBe(121_000n);
    await reader.simulate({ from: accountOf(creation(7)), to: MEMBER_SBT, data, gas: 45_000_000n });
    expect(BigInt((calls[2]!.params[0] as { gas: string }).gas)).toBe(DEFAULT_READ_CALL_GAS);
  });

  it('the account forwards at most 63/64 of its gas to the call it makes', () => {
    expect(firstOpInnerGas(6_400_000n)).toBe(6_300_000n);
    expect(firstOpInnerGas(200_000n)).toBe(196_875n);
  });

  it('prices data like a transaction', () => {
    expect(intrinsicGas('0x')).toBe(21_000n);
    expect(intrinsicGas('0x0001ff00')).toBe(21_000n + 4n + 16n + 16n + 4n);
    expect(intrinsicGas('0xa00a')).toBe(21_032n);
  });
});
