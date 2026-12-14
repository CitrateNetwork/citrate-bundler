/**
 * Mint gas settings in the vendored bundler (DEPLOY.md "Mint gas settings").
 *
 * ext/packages/utils/src/CitrateGas.ts is copied over the pinned upstream by the Dockerfile and
 * wired in by patches/citrate-10-gas-limits.patch. This file runs that SAME source: every
 * simulation names its gas, and one handleOps carries an explicit gas limit taken from its
 * operations' own limits, never above the block ceiling. The numbers are the ones a devnet
 * membership mint showed on 2026-12-14 (about 630 KB of calldata, declared at about 25M gas).
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

import {
  CITRATE_GAS_DEFAULTS,
  citrateBundleGasLimit,
  citrateBundleGasNeed,
  citrateErrorText,
  citrateGasNumber,
  citrateGasSettings,
  citrateInnerCallReserve,
  citrateIntrinsicGas,
  citrateOpGasLimit,
  citratePreflightParams,
  citrateRevertData,
  citrateSimulationGas,
} from '../../ext/packages/utils/src/CitrateGas.js';

const ROOT = resolve(__dirname, '..', '..');
const PATCH = readFileSync(resolve(ROOT, 'patches', 'citrate-10-gas-limits.patch'), 'utf8');
const DOCKERFILE = readFileSync(resolve(ROOT, 'Dockerfile'), 'utf8');
const COMPOSE = readFileSync(resolve(ROOT, 'docker-compose.yml'), 'utf8');
const BUILD_CHECK = readFileSync(resolve(ROOT, 'scripts', 'upstream-build-check.sh'), 'utf8');
const ENTRYPOINT = join(ROOT, 'scripts', 'citrate-bundler-entrypoint.sh');

/** The patch's added lines for one upstream file. */
function addedIn(file: string): string {
  const part = PATCH.split(/^diff --git /m).find((p) => p.startsWith(`a/${file} `));
  if (!part) throw new Error(`patch does not touch ${file}`);
  return part
    .split('\n')
    .filter((l) => l.startsWith('+') && !l.startsWith('+++'))
    .map((l) => l.slice(1))
    .join('\n');
}

/** A devnet mint as Core declared it once every other limit was right (about 25.2M in total). */
const MINT_OP = {
  preVerificationGas: '0x' + (10_400_000).toString(16),
  verificationGasLimit: 3_400_000,
  callGasLimit: { toString: () => '10100000' }, // an ethers BigNumber stand-in
  paymasterVerificationGasLimit: '1250000',
  paymasterPostOpGasLimit: 0,
};
const SMALL_OP = { preVerificationGas: 60_000, verificationGasLimit: 500_000, callGasLimit: 200_000, paymasterVerificationGasLimit: 150_000 };
/** 630 KB of calldata, one byte in sixteen zero. */
const MINT_DATA = '0x' + ('ab'.repeat(15) + '00').repeat((630 * 1024) / 16);

describe('gas arithmetic the bundler shares with the node', () => {
  it('prices data like a transaction: 21000 + 4 per zero byte + 16 per other byte', () => {
    expect(citrateIntrinsicGas('0x')).toBe(21_000);
    expect(citrateIntrinsicGas('0x00')).toBe(21_004);
    expect(citrateIntrinsicGas('0x0001ff00')).toBe(21_000 + 4 + 16 + 16 + 4);
    // a nibble pair like "a0" or "0a" is not a zero byte
    expect(citrateIntrinsicGas('0xa00a')).toBe(21_000 + 32);
    expect(() => citrateIntrinsicGas('0xabc')).toThrow(/hex/);
    expect(() => citrateIntrinsicGas('abcd')).toThrow(/hex/);
    // the mint: about 10M of gas before a single opcode runs
    const mint = citrateIntrinsicGas(MINT_DATA);
    expect(mint).toBe(21_000 + 40_320 * 4 + 604_800 * 16);
    expect(mint).toBeGreaterThan(9_800_000);
  });

  it('reads a gas quantity from a number, a decimal or hex string, or a BigNumber', () => {
    expect(citrateGasNumber(undefined)).toBe(0);
    expect(citrateGasNumber('0x')).toBe(0);
    expect(citrateGasNumber('0x10')).toBe(16);
    expect(citrateGasNumber('1250000')).toBe(1_250_000);
    expect(citrateGasNumber({ toString: () => '42' })).toBe(42);
    expect(() => citrateGasNumber(-1)).toThrow(/gas quantity/);
    expect(() => citrateGasNumber('lots', 'callGasLimit')).toThrow(/callGasLimit/);
    expect(() => citrateGasNumber('0x' + 'f'.repeat(20))).toThrow(/gas quantity/);
  });

  it('an operation may use at most the sum of its five limits', () => {
    expect(citrateOpGasLimit(MINT_OP)).toBe(10_400_000 + 3_400_000 + 10_100_000 + 1_250_000);
    expect(citrateOpGasLimit({ callGasLimit: 5 })).toBe(5);
  });
});

describe('settings', () => {
  it('defaults: 30M block ceiling, 50M simulation cap, 100k handleOps overhead', () => {
    expect(CITRATE_GAS_DEFAULTS).toEqual({ citrateBlockGasCeiling: 30_000_000, citrateSimulationGasCap: 50_000_000, citrateBundleGasOverhead: 100_000 });
    expect(citrateGasSettings(undefined)).toEqual(CITRATE_GAS_DEFAULTS);
    expect(citrateGasSettings({})).toEqual(CITRATE_GAS_DEFAULTS);
  });

  it('takes each setting from the config and refuses a value that is not a positive integer', () => {
    expect(citrateGasSettings({ citrateBlockGasCeiling: 40_000_000 }).citrateBlockGasCeiling).toBe(40_000_000);
    expect(citrateGasSettings({ citrateBlockGasCeiling: 40_000_000 }).citrateSimulationGasCap).toBe(50_000_000);
    expect(() => citrateGasSettings({ citrateSimulationGasCap: 0 })).toThrow(/citrateSimulationGasCap/);
    expect(() => citrateGasSettings({ citrateBundleGasOverhead: 1.5 })).toThrow(/citrateBundleGasOverhead/);
    expect(() => citrateGasSettings({ citrateBlockGasCeiling: '30000000' as never })).toThrow(/citrateBlockGasCeiling/);
  });
});

describe('simulation gas (every eth_call names it)', () => {
  it('is the data cost plus the operation limits: a mint simulation is given far more than 1M', () => {
    const gas = citrateSimulationGas(MINT_DATA, MINT_OP, CITRATE_GAS_DEFAULTS);
    expect(gas).toBe(citrateIntrinsicGas(MINT_DATA) + 25_150_000);
    expect(gas).toBeGreaterThan(30_000_000);
    expect(gas).toBeLessThanOrEqual(50_000_000);
  });

  it('never names more than the node allows one call', () => {
    const huge = { ...MINT_OP, callGasLimit: 45_000_000 };
    expect(citrateSimulationGas(MINT_DATA, huge, CITRATE_GAS_DEFAULTS)).toBe(50_000_000);
    expect(citrateSimulationGas(MINT_DATA, huge, { ...CITRATE_GAS_DEFAULTS, citrateSimulationGasCap: 40_000_000 })).toBe(40_000_000);
  });

  it('a small operation is simulated with its own small figure', () => {
    expect(citrateSimulationGas('0x1234', SMALL_OP, CITRATE_GAS_DEFAULTS)).toBe(21_032 + 910_000);
  });
});

describe('the handleOps gas limit', () => {
  it('a mint bundle fits the block: over the sum of its limits, at most the 30M ceiling', () => {
    const limit = citrateBundleGasLimit([MINT_OP], CITRATE_GAS_DEFAULTS);
    const sum = citrateOpGasLimit(MINT_OP);
    // limits + 100k overhead + 10k inner overhead + what the EntryPoint keeps back around the inner call
    expect(limit).toBe(sum + 100_000 + 10_000 + citrateInnerCallReserve(10_110_000));
    expect(limit).toBeGreaterThan(sum);
    expect(limit).toBeLessThanOrEqual(30_000_000);
    // what the node answered for the same bundle on the devnet was above the ceiling (refused)
    expect(limit).toBeLessThan(37_900_000);
  });

  it('is bounded by the block ceiling whatever the operations declare', () => {
    const atCap = { preVerificationGas: 10_400_000, verificationGasLimit: 3_400_000, callGasLimit: 14_900_000, paymasterVerificationGasLimit: 1_250_000 };
    expect(citrateOpGasLimit(atCap)).toBe(29_950_000);
    expect(citrateBundleGasLimit([atCap], CITRATE_GAS_DEFAULTS)).toBe(30_000_000);
    expect(citrateBundleGasLimit([atCap], { ...CITRATE_GAS_DEFAULTS, citrateBlockGasCeiling: 29_000_000 })).toBe(29_000_000);
  });

  it('adds every operation of a multi-op bundle', () => {
    const one = citrateBundleGasLimit([SMALL_OP], CITRATE_GAS_DEFAULTS);
    const two = citrateBundleGasLimit([SMALL_OP, SMALL_OP], CITRATE_GAS_DEFAULTS);
    expect(one).toBe(910_000 + 100_000 + 10_000 + citrateInnerCallReserve(210_000));
    expect(two - one).toBe(910_000 + 10_000 + citrateInnerCallReserve(210_000));
  });

  it('refuses an empty bundle and a malformed limit', () => {
    expect(() => citrateBundleGasLimit([], CITRATE_GAS_DEFAULTS)).toThrow(/at least one/);
    expect(() => citrateBundleGasLimit([{ callGasLimit: 'x' }], CITRATE_GAS_DEFAULTS)).toThrow(/callGasLimit/);
  });
});

/**
 * EntryPoint v0.7, one operation. The verification phase and the data may use every unit the
 * operation declared for them, and the bundle's fixed overhead is spent too. The operation then
 * runs in a call the EntryPoint makes to itself (all but 1/64th is forwarded), and inside that
 * call the EntryPoint requires gasleft * 63 / 64 >= callGasLimit + postOp gas + 10000, or the
 * whole bundle reverts (AA95). Returns what is left over that requirement (negative: it reverts).
 */
function innerCallRoom(op: { preVerificationGas: number; verificationGasLimit: number; callGasLimit: number; paymasterVerificationGasLimit: number; paymasterPostOpGasLimit?: number }, limit: number): number {
  const spentBefore = op.preVerificationGas + op.verificationGasLimit + op.paymasterVerificationGasLimit + CITRATE_GAS_DEFAULTS.citrateBundleGasOverhead;
  const insideSelfCall = Math.floor(((limit - spentBefore) * 63) / 64);
  const need = op.callGasLimit + (op.paymasterPostOpGasLimit ?? 0) + 10_000;
  return Math.floor((insideSelfCall * 63) / 64) - need;
}

describe('the handleOps limit leaves the EntryPoint what it requires before each operation', () => {
  /** A mint as Core declares it at the cap: 28,000,000 in total, about 12.8M of it the call. */
  const MINT_AT_CAP = { preVerificationGas: 11_660_000, verificationGasLimit: 2_300_000, callGasLimit: 12_790_000, paymasterVerificationGasLimit: 1_250_000 };
  /** A large call with tight limits everywhere else: 28,000,000 in total, 25M of it the call. */
  const LARGE_CALL = { preVerificationGas: 1_500_000, verificationGasLimit: 1_350_000, callGasLimit: 25_000_000, paymasterVerificationGasLimit: 150_000 };

  it('the reserve is two 1/64ths: gas before the self-call of at least inner * (64/63)^2', () => {
    for (const inner of [10_000, 210_000, 10_110_000, 12_800_000, 25_010_000, 29_000_000]) {
      const before = inner + citrateInnerCallReserve(inner);
      // the EVM's own arithmetic, both divisions rounded down
      expect(Math.floor((Math.floor((before * 63) / 64) * 63) / 64)).toBeGreaterThanOrEqual(inner);
      // and not a loose figure: under 3.3 % of the inner gas (two 1/63rds are 3.2 %) plus rounding
      expect(citrateInnerCallReserve(inner)).toBeLessThan(Math.ceil(inner * 0.033) + 4);
      // one 1/64th alone is not enough
      expect(Math.floor((Math.floor(((inner + Math.ceil(inner / 63)) * 63) / 64) * 63) / 64)).toBeLessThan(inner);
    }
  });

  it('a mint at the 28M cap: the requirement holds with every declared unit spent, under the block ceiling', () => {
    expect(citrateOpGasLimit(MINT_AT_CAP)).toBe(28_000_000);
    const limit = citrateBundleGasLimit([MINT_AT_CAP], CITRATE_GAS_DEFAULTS);
    expect(limit).toBeLessThan(30_000_000);
    expect(innerCallRoom(MINT_AT_CAP, limit)).toBeGreaterThanOrEqual(0);
  });

  it('a 25M call with tight limits at the 28M cap: the requirement holds, under the block ceiling', () => {
    expect(citrateOpGasLimit(LARGE_CALL)).toBe(28_000_000);
    const limit = citrateBundleGasLimit([LARGE_CALL], CITRATE_GAS_DEFAULTS);
    expect(limit).toBeLessThan(30_000_000);
    expect(innerCallRoom(LARGE_CALL, limit)).toBeGreaterThanOrEqual(0);
    // with one 1/64th only, the same operation is several hundred thousand short
    const oneReserve = 28_000_000 + 100_000 + 10_000 + Math.ceil(25_010_000 / 63);
    expect(innerCallRoom(LARGE_CALL, oneReserve)).toBeLessThan(-300_000);
  });

  it('holds for the second operation of a bundle and with postOp gas', () => {
    const withPostOp = { ...SMALL_OP, paymasterPostOpGasLimit: 100_000 };
    const one = citrateBundleGasLimit([withPostOp], CITRATE_GAS_DEFAULTS);
    expect(innerCallRoom(withPostOp, one)).toBeGreaterThanOrEqual(0);
    const two = citrateBundleGasLimit([LARGE_CALL, withPostOp], { ...CITRATE_GAS_DEFAULTS, citrateBlockGasCeiling: 60_000_000 });
    // after the first operation used everything it may, the second still has its own share
    expect(innerCallRoom(withPostOp, two - (citrateBundleGasLimit([LARGE_CALL], CITRATE_GAS_DEFAULTS) - CITRATE_GAS_DEFAULTS.citrateBundleGasOverhead))).toBeGreaterThanOrEqual(0);
  });
});

describe('a bundle is only as large as one block can run', () => {
  const HALF = { preVerificationGas: 1_000_000, verificationGasLimit: 1_000_000, callGasLimit: 12_000_000, paymasterVerificationGasLimit: 150_000 };

  it('the need is the uncapped sum; the limit is the need, at most the ceiling', () => {
    const need = citrateBundleGasNeed([HALF, HALF], CITRATE_GAS_DEFAULTS);
    expect(need).toBe(100_000 + 2 * (14_150_000 + 10_000 + citrateInnerCallReserve(12_010_000)));
    expect(need).toBeLessThan(30_000_000);
    expect(citrateBundleGasLimit([HALF, HALF], CITRATE_GAS_DEFAULTS)).toBe(need);
    const three = citrateBundleGasNeed([HALF, HALF, SMALL_OP], CITRATE_GAS_DEFAULTS);
    expect(three).toBeGreaterThan(30_000_000);
    expect(citrateBundleGasLimit([HALF, HALF, SMALL_OP], CITRATE_GAS_DEFAULTS)).toBe(30_000_000);
  });

  it('the patch leaves an operation for the next bundle when adding it would pass the ceiling', () => {
    const s = addedIn('packages/bundler/src/modules/BundleManager.ts');
    expect(s).toContain('if (bundle.length > 0 && citrateBundleGasNeed([...bundle, entry.userOp], this.citrateGas) > this.citrateGas.citrateBlockGasCeiling) continue');
  });
});

describe('the bundle is run once before it is sent (pre-flight)', () => {
  const tx = { to: '0x0000000071727De22E5E9d8BAf0edAc6f37da032', data: '0x765e827f' + '00'.repeat(64), gasLimit: { toString: () => '28523456' }, type: 2, nonce: 7 };
  const FROM = '0x00000000000000000000000000000000000000b1';

  it('is an eth_call of the same handleOps: same data, same sender, same explicit gas, at the latest block', () => {
    const [call, block] = citratePreflightParams(tx, FROM);
    expect(call).toEqual({ from: FROM, to: tx.to, data: tx.data, gas: '0x' + (28_523_456).toString(16) });
    expect(block).toBe('latest');
  });

  it('refuses a transaction without an explicit gas limit, a target or data (nothing is sent on a guess)', () => {
    expect(() => citratePreflightParams({ to: tx.to, data: tx.data }, FROM)).toThrow(/explicit gasLimit/);
    expect(() => citratePreflightParams({ data: tx.data, gasLimit: 1 }, FROM)).toThrow(/explicit gasLimit/);
    expect(() => citratePreflightParams({ to: tx.to, gasLimit: 1 }, FROM)).toThrow(/explicit gasLimit/);
    expect(() => citratePreflightParams({ to: tx.to, data: tx.data, gasLimit: 0 }, FROM)).toThrow(/positive/);
    expect(() => citratePreflightParams({ to: tx.to, data: tx.data, gasLimit: 'lots' }, FROM)).toThrow(/gasLimit/);
  });

  it('the refusal of the call carries FailedOp where the bundler reads it (the node answers data on the error)', () => {
    // FailedOp(uint256,string) selector 0x220266b6, as the node returns it on an eth_call error
    const failedOp = '0x220266b6' + '00'.repeat(31) + '00' + '00'.repeat(31) + '40' + '00'.repeat(31) + '04' + '41413935' + '00'.repeat(28);
    const asProviderSendThrows = Object.assign(new Error('execution reverted'), { code: -32000, data: failedOp });
    expect(citrateRevertData(asProviderSendThrows)).toBe(failedOp);
    expect(citrateRevertData({ error: { code: -32000, message: 'execution reverted', data: failedOp } })).toBe(failedOp);
    expect(citrateRevertData(new Error('ECONNRESET'))).toBeUndefined();
  });

  it('the patch makes the call after the limit is set and before anything is signed or sent', () => {
    const s = addedIn('packages/bundler/src/modules/BundleManager.ts');
    expect(s).toContain("await this.provider.send('eth_call', citratePreflightParams(tx, await this.signer.getAddress()))");
    expect(s).toContain("if (typeof data !== 'string') data = citrateRevertData(e)");
    // order in the patched file: limit, pre-flight, then the two send paths
    const whole = PATCH.split(/^diff --git /m).find((p) => p.startsWith('a/packages/bundler/src/modules/BundleManager.ts '))!;
    const at = (needle: string): number => {
      const i = whole.indexOf(needle);
      expect(i, needle).toBeGreaterThan(-1);
      return i;
    };
    expect(at('gasLimit: citrateBundleGasLimit(userOps, this.citrateGas),')).toBeLessThan(at('citratePreflightParams(tx,'));
    expect(at('citratePreflightParams(tx,')).toBeLessThan(at('let ret: string'));
    // the image build fails closed when the call is missing
    expect(DOCKERFILE).toContain('grep -q "citratePreflightParams(tx, await this.signer.getAddress())"');
  });
});

describe('errors from the node keep a code and its own words', () => {
  const nodeBody = JSON.stringify({ jsonrpc: '2.0', id: 1, error: { code: -32000, message: 'execution reverted: gas limit too low for the data' } });
  it('reads the text from a provider error of any shape', () => {
    expect(citrateErrorText({ error: { error: { body: nodeBody } } })).toBe('execution reverted: gas limit too low for the data');
    expect(citrateErrorText({ error: { message: 'bad gateway' } })).toBe('bad gateway');
    expect(citrateErrorText(new Error('ECONNRESET'))).toBe('ECONNRESET');
    expect(citrateErrorText(undefined)).toBe('undefined');
    expect(citrateErrorText({ message: 'x'.repeat(1000) })).toHaveLength(300);
    expect(citrateErrorText({ body: 'not json', message: 'fallback' })).toBe('fallback');
  });

  it('finds revert data only when the error carries some', () => {
    expect(citrateRevertData({ data: '0x08c379a0' + '00'.repeat(32) })).toMatch(/^0x08c379a0/);
    expect(citrateRevertData({ error: { data: { data: '0x65c8fd4d' } } })).toBe('0x65c8fd4d');
    expect(citrateRevertData({ error: { error: { body: JSON.stringify({ error: { data: '0x220266b6' } }) } } })).toBe('0x220266b6');
    expect(citrateRevertData({ error: { error: { body: nodeBody } } })).toBeUndefined();
    expect(citrateRevertData(new Error('timeout'))).toBeUndefined();
    expect(citrateRevertData({ data: '0x' })).toBeUndefined();
  });
});

describe('the patch wires the settings into every hop', () => {
  it('exports the module from the utils package and adds the settings to the config shape', () => {
    expect(addedIn('packages/utils/src/index.ts')).toContain("export * from './CitrateGas'");
    const cfg = addedIn('packages/bundler/src/BundlerConfig.ts');
    for (const k of ['citrateBlockGasCeiling', 'citrateSimulationGasCap', 'citrateBundleGasOverhead']) {
      expect(cfg).toContain(`${k}?: number`);
      expect(cfg).toContain(`${k}: ow.optional.number`);
    }
  });

  it('estimates name gas on the simulation and on the call estimate, and answer errors with a code', () => {
    const h = addedIn('packages/bundler/src/UserOpMethodHandler.ts');
    expect(h).toContain("const citrateSimGas = '0x' + citrateGas.citrateSimulationGasCap.toString(16)");
    expect(h).toContain('rpcParams[0].gas = citrateSimGas');
    expect(h).toContain('gasLimit: citrateSimGas');
    expect(h).toContain('throw new RpcError(decoded, ValidationErrors.SimulateValidation)');
    expect(h).toMatch(/throw new RpcError\(`the chain node could not simulate the operation: \$\{citrateErrorText\(e\)\}`, -32603\)/);
  });

  it('validation names the data cost plus the operation limits', () => {
    const v = addedIn('packages/validation-manager/src/ValidationManager.ts');
    expect(v).toContain("gas: '0x' + citrateSimulationGas(data, userOp, this.citrateGas).toString(16)");
    expect(v).toContain('readonly citrateGas: CitrateGasSettings = CITRATE_GAS_DEFAULTS');
  });

  it('handleOps carries an explicit gas limit; hash reads name gas', () => {
    expect(addedIn('packages/bundler/src/modules/BundleManager.ts')).toContain('gasLimit: citrateBundleGasLimit(userOps, this.citrateGas),');
    expect(addedIn('packages/bundler/src/modules/ExecutionManager.ts')).toContain('getUserOpHash(packUserOp(userOp), { gasLimit: this.citrateGas.citrateSimulationGasCap })');
    expect(addedIn('packages/bundler/src/UserOpMethodHandler.ts')).toContain('{ gasLimit: citrateGasSettings(this.config).citrateSimulationGasCap }');
  });

  it('one settings object reaches validation, bundling and execution; a bundle limit above the ceiling refuses the start', () => {
    const s = addedIn('packages/bundler/src/modules/initServer.ts');
    expect(s).toContain('const citrateGas = citrateGasSettings(config)');
    expect(s).toContain('if (config.maxBundleGas > citrateGas.citrateBlockGasCeiling) {');
    expect(s).toContain('new ValidationManager(entryPoint, config.unsafe, citrateGas)');
    expect(s).toContain('false, config.citrateZeroFeeEoa === true, citrateGas)');
    expect(s).toContain('depositManager, citrateGas)');
  });

  it('the image copies ext/ (new files only) and applies the patch, fail closed; CI builds the same tree', () => {
    expect(DOCKERFILE).toContain('COPY ext/ /tmp/citrate-ext/');
    expect(DOCKERFILE).toContain('COPY patches/citrate-10-gas-limits.patch');
    expect(DOCKERFILE).toMatch(/already exists upstream/);
    expect(DOCKERFILE).toMatch(/git apply --check \/tmp\/citrate-10-gas-limits\.patch/);
    expect(DOCKERFILE).toContain('grep -q "gasLimit: citrateBundleGasLimit(userOps, this.citrateGas)"');
    // the Dockerfile applies it after every earlier patch, as the CI build does (sorted by name)
    expect(DOCKERFILE.indexOf('citrate-10-gas-limits.patch')).toBeGreaterThan(DOCKERFILE.indexOf('bundler-tok1b-zero-fee.patch'));
    const names = readdirSync(resolve(ROOT, 'patches')).filter((n) => n.endsWith('.patch')).sort();
    expect(names.indexOf('citrate-10-gas-limits.patch')).toBeGreaterThan(names.indexOf('bundler-tok1b-zero-fee.patch'));
    expect(BUILD_CHECK).toContain('cp -R "$ROOT/ext/." .');
    expect(statSync(resolve(ROOT, 'ext', 'packages', 'utils', 'src', 'CitrateGas.ts')).isFile()).toBe(true);
  });
});

function runEntrypoint(extraEnv: Record<string, string>) {
  const cfgDir = mkdtempSync(join(tmpdir(), 'bun-gas-'));
  const res = spawnSync('sh', [ENTRYPOINT], {
    env: {
      ...process.env,
      MNEMONIC: 'test test test test test test test test test test test junk',
      NETWORK: 'https://rpc.citrate.ai',
      ENTRYPOINT: '0x6D4179b8D1e8A0E66EeFD1726782aAF7F519019C',
      BUNDLER_UNSAFE: 'true',
      GATE_REQUIRE_API_KEY: 'true',
      CITRATE_ENTRYPOINT_DRY_RUN: '1',
      CFG_DIR: cfgDir,
      ...extraEnv,
    },
    encoding: 'utf8',
  });
  const cfg = res.status === 0 ? (JSON.parse(readFileSync(join(cfgDir, 'bundler.config.json'), 'utf8')) as Record<string, unknown>) : undefined;
  return { ...res, cfg };
}

describe('the bundler config carries the settings (entrypoint, compose)', () => {
  it('defaults: bundle 29M under the 30M ceiling, 50M simulation cap', () => {
    const r = runEntrypoint({});
    expect(r.status).toBe(0);
    expect(r.cfg).toMatchObject({ maxBundleGas: 29_000_000, citrateBlockGasCeiling: 30_000_000, citrateBundleGasOverhead: 100_000, citrateSimulationGasCap: 50_000_000 });
    // the generated values are what the bundler's own settings reader accepts
    expect(citrateGasSettings(r.cfg as never)).toEqual(CITRATE_GAS_DEFAULTS);
  });

  it('one capped op (28M at the gate and the sponsor) plus the overhead fits the bundle limit', () => {
    const r = runEntrypoint({});
    const cfg = r.cfg as { maxBundleGas: number; citrateBlockGasCeiling: number; citrateBundleGasOverhead: number };
    expect(cfg.maxBundleGas).toBeGreaterThanOrEqual(28_000_000 + 1_000_000);
    expect(cfg.maxBundleGas + cfg.citrateBundleGasOverhead).toBeLessThanOrEqual(cfg.citrateBlockGasCeiling);
  });

  it('says the effective numbers at start, and the largest per-op cap that still fits a block', () => {
    const r = runEntrypoint({});
    expect(r.status).toBe(0);
    const line = r.stdout.split('\n').find((l) => l.startsWith('[MINT-GAS] settings:'));
    expect(line, r.stdout).toBeDefined();
    expect(line).toContain('block ceiling 30000000');
    expect(line).toContain('bundle limit 29000000');
    expect(line).toContain('overhead 100000');
    expect(line).toContain('simulation cap 50000000');
    const m = /largest per-op cap that fits a block (\d+)/.exec(line!);
    expect(m).not.toBeNull();
    const cap = Number(m![1]);
    // the gate's and the sponsor's default (28M) is under it, and an op at that cap does fit
    expect(cap).toBeGreaterThanOrEqual(28_000_000);
    expect(cap).toBeLessThanOrEqual(29_000_000);
    expect(citrateBundleGasNeed([{ callGasLimit: cap }], CITRATE_GAS_DEFAULTS)).toBeLessThanOrEqual(30_000_000);
    // and it is not a loose figure: 20,000 more does not fit
    expect(citrateBundleGasNeed([{ callGasLimit: cap + 20_000 }], CITRATE_GAS_DEFAULTS)).toBeGreaterThan(30_000_000);
  });

  it('each number is a setting', () => {
    const r = runEntrypoint({ BUNDLER_MAX_BUNDLE_GAS: '27000000', BUNDLER_BLOCK_GAS_CEILING: '28000000', BUNDLER_BUNDLE_GAS_OVERHEAD: '250000', BUNDLER_SIMULATION_GAS_CAP: '40000000' });
    expect(r.status).toBe(0);
    expect(r.cfg).toMatchObject({ maxBundleGas: 27_000_000, citrateBlockGasCeiling: 28_000_000, citrateBundleGasOverhead: 250_000, citrateSimulationGasCap: 40_000_000 });
  });

  it('refuses a bundle limit that cannot fit a block, a ceiling above the simulation cap, and a value that is not a number', () => {
    const over = runEntrypoint({ BUNDLER_MAX_BUNDLE_GAS: '29950000' });
    expect(over.status).toBe(1);
    expect(over.stderr).toMatch(/MINT-GAS/);
    expect(over.stderr).toMatch(/BUNDLER_BLOCK_GAS_CEILING/);
    const sim = runEntrypoint({ BUNDLER_SIMULATION_GAS_CAP: '20000000' });
    expect(sim.status).toBe(1);
    expect(sim.stderr).toMatch(/BUNDLER_SIMULATION_GAS_CAP/);
    for (const bad of ['', '0', '029000000', '29e6', '-1', '2900000000000']) {
      const r = runEntrypoint({ BUNDLER_MAX_BUNDLE_GAS: bad });
      if (bad === '') {
        // unset or empty means the default
        expect(r.status).toBe(0);
        continue;
      }
      expect(r.status, `BUNDLER_MAX_BUNDLE_GAS=${bad}`).toBe(1);
      expect(r.stderr).toMatch(/MINT-GAS.*BUNDLER_MAX_BUNDLE_GAS/);
    }
  });

  it('compose passes every setting through to its service', () => {
    for (const k of ['BUNDLER_BLOCK_GAS_CEILING', 'BUNDLER_MAX_BUNDLE_GAS', 'BUNDLER_BUNDLE_GAS_OVERHEAD', 'BUNDLER_SIMULATION_GAS_CAP', 'GATE_MAX_SPONSORED_OP_GAS', 'GATE_SIMULATION_GAS_CAP']) {
      expect(COMPOSE).toMatch(new RegExp(`^\\s+${k}: \\$\\{${k}:-[0-9]+\\}$`, 'm'));
    }
    expect(COMPOSE).toContain('BUNDLER_MAX_BUNDLE_GAS: ${BUNDLER_MAX_BUNDLE_GAS:-29000000}');
    expect(COMPOSE).toContain('GATE_MAX_SPONSORED_OP_GAS: ${GATE_MAX_SPONSORED_OP_GAS:-28000000}');
  });
});
