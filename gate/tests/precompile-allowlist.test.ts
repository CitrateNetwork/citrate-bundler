/**
 * ADR_PQ_ACCOUNTS_2026-12-07 (W5): the ERC-7562 precompile allowlist.
 *
 * The upstream tracer (BundlerCollectorTracer, OP-041 / OP-062) only lets
 * validation call addresses 0x01..0x09 without code; any other codeless address
 * fails the UserOp ("illegal zero-code access"). Citrate PQ smart accounts call
 * the stateless ML-DSA-65 verify precompile 0x0123 from validateUserOp, so with
 * ERC-7562 checks on (BUNDLER_UNSAFE=false) every PQ UserOp would be refused.
 *
 * patches/erc7562-citrate-precompiles.patch widens the allowlist by exactly
 * 0x0123, and the Dockerfile applies it to the pinned upstream, failing the
 * build if it does not apply. These tests pin all three facts.
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const ROOT = resolve(__dirname, '..', '..');
const PATCH = resolve(ROOT, 'patches', 'erc7562-citrate-precompiles.patch');
const DOCKERFILE = resolve(ROOT, 'Dockerfile');

/** The patched `isAllowedPrecompiled` arrow function, rebuilt from the patch's result side. */
function patchedPredicate(): (addr: number) => boolean {
  const patch = readFileSync(PATCH, 'utf8');
  const result = patch
    .split('\n')
    .filter((l) => (l.startsWith(' ') || l.startsWith('+')) && !l.startsWith('+++'))
    .map((l) => l.slice(1))
    .join('\n');
  const start = result.indexOf('const isAllowedPrecompiled');
  expect(start, 'patch defines isAllowedPrecompiled').toBeGreaterThanOrEqual(0);
  const end = result.indexOf('\n      }', start);
  // Drop the TypeScript type annotation so the function evaluates as plain JS.
  const src = result
    .slice(start, end + '\n      }'.length)
    .replace(/:\s*\(address: any\) => boolean/, '');
  // The tracer's helpers: toHex(address) gives a 0x-prefixed hex string.
  const toHex = (a: number) => '0x' + a.toString(16).padStart(40, '0');
  // eslint-disable-next-line @typescript-eslint/no-implied-eval
  const make = new Function('toHex', `${src}\nreturn isAllowedPrecompiled`) as (
    t: typeof toHex,
  ) => (addr: number) => boolean;
  return make(toHex);
}

describe('ERC-7562 precompile allowlist (W5)', () => {
  it('allows the standard stateless precompiles 0x01..0x09', () => {
    const allowed = patchedPredicate();
    for (let a = 1; a <= 9; a++) expect(allowed(a), `0x${a.toString(16)}`).toBe(true);
  });

  it('allows the ML-DSA-65 verify precompile 0x0123', () => {
    expect(patchedPredicate()(0x0123)).toBe(true);
  });

  it('allows nothing else', () => {
    const allowed = patchedPredicate();
    for (const a of [0, 0x0a, 0x100, 0x0120, 0x0121, 0x0122, 0x0124, 0x0130, 0x0131, 0x0200]) {
      expect(allowed(a), `0x${a.toString(16)}`).toBe(false);
    }
  });

  it('patches only the tracer file', () => {
    const files = readFileSync(PATCH, 'utf8')
      .split('\n')
      .filter((l) => l.startsWith('+++ '));
    expect(files).toEqual(['+++ b/packages/validation-manager/src/BundlerCollectorTracer.ts']);
  });

  it('the Dockerfile applies the patch to the pinned upstream before install, fail-closed', () => {
    const df = readFileSync(DOCKERFILE, 'utf8');
    const copy = df.indexOf('COPY patches/erc7562-citrate-precompiles.patch');
    const apply = df.indexOf('git apply --check /tmp/erc7562-citrate-precompiles.patch');
    const checkout = df.indexOf('git checkout --detach FETCH_HEAD');
    const install = df.indexOf('yarn install --immutable');
    expect(copy).toBeGreaterThan(0);
    expect(apply).toBeGreaterThan(checkout);
    expect(apply).toBeLessThan(install);
    expect(df).toMatch(/git apply --check \/tmp\/erc7562-citrate-precompiles\.patch\s*\\\s*\n\s*&& git apply \/tmp\/erc7562-citrate-precompiles\.patch/);
  });
});
