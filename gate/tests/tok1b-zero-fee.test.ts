/**
 * TOK1B soak 2026-12-11: the bundler crash-looped at boot with "insufficient funds for intrinsic
 * transaction cost". Upstream v0.7 `connectContracts` CREATE2-deploys the canonical EntryPoint
 * through the Arachnid proxy at every start (type-2, 1.5 gwei tip, ~7.3M gas, from the 0-SALT
 * bundler EOA) and ignores the configured EntryPoint. On TOK1B, citrate-chain tok1b_eoa admits an
 * EOA transaction only when it CALLS the factory or the EntryPoint with zero value and zero fees
 * (E-1/E-3/E-4), and SALT may not land at a codeless address (E-6).
 *
 * patches/bundler-tok1b-zero-fee.patch: never deploy (connect to the configured EntryPoint); with
 * citrateZeroFeeEoa, zero-fee handleOps, a zero balance is not fatal, the beneficiary is never the
 * codeless signer and must hold code. The entrypoint maps BUNDLER_ZERO_FEE_EOA / BENEFICIARY.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const ROOT = resolve(__dirname, '..', '..');
const PATCH = readFileSync(resolve(ROOT, 'patches', 'bundler-tok1b-zero-fee.patch'), 'utf8');
const DOCKERFILE = readFileSync(resolve(ROOT, 'Dockerfile'), 'utf8');
const COMPOSE = readFileSync(resolve(ROOT, 'docker-compose.yml'), 'utf8');
const ENTRYPOINT = join(ROOT, 'scripts', 'citrate-bundler-entrypoint.sh');

/** The patch's added lines for one upstream file. */
function addedIn(file: string): string {
  const parts = PATCH.split(/^diff --git /m);
  const part = parts.find((p) => p.startsWith(`a/${file} `));
  if (!part) throw new Error(`patch does not touch ${file}`);
  return part
    .split('\n')
    .filter((l) => l.startsWith('+') && !l.startsWith('+++'))
    .map((l) => l.slice(1))
    .join('\n');
}
/** The patch's removed lines for one upstream file. */
function removedIn(file: string): string {
  const part = PATCH.split(/^diff --git /m).find((p) => p.startsWith(`a/${file} `)) ?? '';
  return part
    .split('\n')
    .filter((l) => l.startsWith('-') && !l.startsWith('---'))
    .map((l) => l.slice(1))
    .join('\n');
}

type Fees = { maxFeePerGas: unknown; maxPriorityFeePerGas: unknown };
/** citrateBundleFees from the patch, evaluated as plain JS. */
function bundleFees(): (zero: boolean, feeData?: { maxFeePerGas: unknown; maxPriorityFeePerGas: unknown }) => Fees {
  const added = addedIn('packages/bundler/src/modules/BundleManager.ts');
  const sig = added.indexOf('export function citrateBundleFees');
  const bodyStart = added.indexOf('{\n', added.indexOf('): {', sig) + 4);
  const body = added.slice(bodyStart + 2, added.indexOf('\n}', bodyStart));
  // eslint-disable-next-line @typescript-eslint/no-implied-eval
  return new Function('zeroFeeEoa', 'feeData', body) as (zero: boolean, feeData?: { maxFeePerGas: unknown; maxPriorityFeePerGas: unknown }) => Fees;
}

function runEntrypoint(extraEnv: Record<string, string>) {
  const cfgDir = mkdtempSync(join(tmpdir(), 'bun-tok1b-'));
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
  const cfg = res.status === 0 ? JSON.parse(readFileSync(join(cfgDir, 'bundler.config.json'), 'utf8')) : undefined;
  return { ...res, cfg };
}

const PQ_BENEFICIARY = '0x39bc05891e0dd181d8210f5729f1b7e110bc20e3';

describe('bundler never deploys at boot (tok1b_eoa E-1)', () => {
  it('connects to the configured EntryPoint instead of CREATE2-deploying the canonical one', () => {
    const added = addedIn('packages/bundler/src/runBundler.ts');
    expect(added).toContain('const entryPoint = IEntryPoint__factory.connect(entryPointAddress, wallet)');
    expect(removedIn('packages/bundler/src/runBundler.ts')).toContain(
      'const entryPoint = await deployEntryPoint(wallet.provider as any, wallet as any)',
    );
  });

  it('is applied and pinned by the Dockerfile', () => {
    expect(DOCKERFILE).toContain('COPY patches/bundler-tok1b-zero-fee.patch');
    expect(DOCKERFILE).toMatch(/git apply --check \/tmp\/bundler-tok1b-zero-fee\.patch/);
    expect(DOCKERFILE).toContain('grep -q "IEntryPoint__factory.connect(entryPointAddress, wallet)"');
    expect(DOCKERFILE).toContain('grep -q "export function citrateBundleFees"');
    // applied after the single-large-op patch, which it is generated on top of (BundleManager.ts)
    expect(DOCKERFILE.indexOf('COPY patches/bundler-tok1b-zero-fee.patch')).toBeGreaterThan(
      DOCKERFILE.indexOf('COPY patches/bundler-single-large-op.patch'),
    );
  });
});

describe('zero-fee handleOps (tok1b_eoa E-4)', () => {
  const fees = bundleFees();
  const big = (n: number) => ({ n });

  it('sends zero fees in zero-fee mode whatever the node quotes', () => {
    expect(fees(true, { maxFeePerGas: big(3_500_000_000), maxPriorityFeePerGas: big(1_500_000_000) })).toEqual({
      maxFeePerGas: 0,
      maxPriorityFeePerGas: 0,
    });
    expect(fees(true)).toEqual({ maxFeePerGas: 0, maxPriorityFeePerGas: 0 });
  });

  it('keeps the upstream node fee data otherwise', () => {
    const fd = { maxFeePerGas: big(3_500_000_000), maxPriorityFeePerGas: big(1_500_000_000) };
    expect(fees(false, fd)).toEqual(fd);
    expect(fees(false, { maxFeePerGas: null, maxPriorityFeePerGas: null })).toEqual({ maxFeePerGas: 0, maxPriorityFeePerGas: 0 });
  });

  it('sendBundle uses citrateBundleFees and skips eth_gasPrice/feeHistory in zero-fee mode', () => {
    const added = addedIn('packages/bundler/src/modules/BundleManager.ts');
    expect(added).toContain('this.citrateZeroFeeEoa ? undefined : await this.provider.getFeeData()');
    expect(added).toContain('...fees');
    expect(removedIn('packages/bundler/src/modules/BundleManager.ts')).toContain(
      'maxPriorityFeePerGas: feeData.maxPriorityFeePerGas ?? 0,',
    );
    expect(addedIn('packages/bundler/src/modules/initServer.ts')).toContain('false, config.citrateZeroFeeEoa === true)');
  });
});

describe('beneficiary and balance (tok1b_eoa E-6)', () => {
  it('never redirects the beneficiary to the codeless signer in zero-fee mode', () => {
    expect(addedIn('packages/bundler/src/modules/BundleManager.ts')).toContain(
      'if (!this.citrateZeroFeeEoa && currentBalance.lte(this.minSignerBalance)) {',
    );
    expect(addedIn('packages/bundler/src/UserOpMethodHandler.ts')).toContain(
      'if (this.config.citrateZeroFeeEoa !== true && currentBalance.lte(this.config.minBalance)) {',
    );
  });

  it('preflight: zero balance is not fatal in zero-fee mode, a beneficiary without code is', () => {
    const added = addedIn('packages/bundler/src/BundlerServer.ts');
    expect(added).toContain('if (this.config.citrateZeroFeeEoa === true) {');
    expect(added).toContain("if (await this.provider.getCode(beneficiary) === '0x') {");
    expect(added).toContain('} else if (bal.eq(0)) {');
  });

  it('declares citrateZeroFeeEoa in the exact-shape config schema', () => {
    const added = addedIn('packages/bundler/src/BundlerConfig.ts');
    expect(added).toContain('citrateZeroFeeEoa?: boolean');
    expect(added).toContain('citrateZeroFeeEoa: ow.optional.boolean');
  });
});

describe('entrypoint maps BUNDLER_ZERO_FEE_EOA and BENEFICIARY', () => {
  it('defaults to off, with the upstream behaviour', () => {
    const res = runEntrypoint({});
    expect(res.status).toBe(0);
    expect(res.cfg.citrateZeroFeeEoa).toBe(false);
  });

  it('writes citrateZeroFeeEoa=true and the beneficiary when both are set', () => {
    const res = runEntrypoint({ BUNDLER_ZERO_FEE_EOA: 'true', BENEFICIARY: PQ_BENEFICIARY });
    expect(res.status).toBe(0);
    expect(res.cfg.citrateZeroFeeEoa).toBe(true);
    expect(res.cfg.beneficiary).toBe(PQ_BENEFICIARY);
  });

  it('refuses zero-fee mode without a beneficiary', () => {
    const res = runEntrypoint({ BUNDLER_ZERO_FEE_EOA: 'true', BENEFICIARY: '' });
    expect(res.status).toBe(1);
    expect(res.stderr).toContain('TOK1B-EOA');
  });

  it('refuses a value other than true or false (fails closed on a typo)', () => {
    for (const v of ['1', 'yes', 'TRUE', 'on']) {
      const res = runEntrypoint({ BUNDLER_ZERO_FEE_EOA: v, BENEFICIARY: PQ_BENEFICIARY });
      expect(res.status, `value '${v}'`).toBe(1);
    }
  });

  it('compose passes both to the bundler service', () => {
    const bundler = COMPOSE.slice(COMPOSE.indexOf('\n  bundler:'), COMPOSE.indexOf('\n  gate:'));
    expect(bundler).toContain('BUNDLER_ZERO_FEE_EOA: ${BUNDLER_ZERO_FEE_EOA:-false}');
    expect(bundler).toContain('BENEFICIARY: ${BUNDLER_BENEFICIARY:-}');
  });
});
