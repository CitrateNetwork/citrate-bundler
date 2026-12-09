/**
 * REVIEWER-C2 on #19 (items 1 and 5): patches/bundler-single-large-op.patch makes the
 * vendored bundler send a large (mint) op ALONE, cap multi-op bundles below the chain's
 * 128 KiB rule, and drop a single-op bundle the chain refuses instead of retrying it forever.
 * The Dockerfile applies it to the pinned upstream and fails the build if it does not apply.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const ROOT = resolve(__dirname, '..', '..');
const PATCH = readFileSync(resolve(ROOT, 'patches', 'bundler-single-large-op.patch'), 'utf8');
const DOCKERFILE = readFileSync(resolve(ROOT, 'Dockerfile'), 'utf8');
const added = PATCH.split('\n').filter((l) => l.startsWith('+') && !l.startsWith('+++')).map((l) => l.slice(1)).join('\n');

/** citrateOpBytes from the patch's added lines, evaluated as plain JS. */
function opBytes(): (op: Record<string, string | undefined>) => number {
  const start = added.indexOf('export function citrateOpBytes');
  const src = added
    .slice(start, added.indexOf('\n}', start) + 2)
    .replace('export ', '')
    .replace(/\(op: UserOperation\): number/, '(op)')
    .replace(/\(h: string \| undefined\): number/, '(h)')
    .replace(/\(n: number\): number/, '(n)');
  // eslint-disable-next-line @typescript-eslint/no-implied-eval
  return new Function(`${src}\nreturn citrateOpBytes`)() as (op: Record<string, string | undefined>) => number;
}

describe('bundler single-large-op patch', () => {
  it('is applied and pinned by the Dockerfile', () => {
    expect(DOCKERFILE).toContain('COPY patches/bundler-single-large-op.patch');
    expect(DOCKERFILE).toMatch(/git apply --check \/tmp\/bundler-single-large-op\.patch/);
    expect(DOCKERFILE).toContain('grep -q "CITRATE_MAX_BUNDLE_DATA"');
  });

  it('sends a large op alone, caps multi-op bundles at 120 KiB, drops a refused single-op bundle', () => {
    expect(added).toContain('export const CITRATE_MAX_BUNDLE_DATA = 120 * 1024');
    expect(added).toContain('if (big && bundle.length > 0) continue');
    expect(added).toContain('if (!big && bundleBytes + opBytes > CITRATE_MAX_BUNDLE_DATA) continue');
    expect(added).toContain('if (big) break');
    expect(added).toMatch(/a.big \? -1 : 1/); // large ops sort first
    expect(added).toContain('if (userOps.length === 1) {');
    expect(added).toContain('this.mempoolManager.removeUserOp(userOps[0])');
  });

  it('sizes an op like its ABI encoding inside handleOps', () => {
    const size = opBytes();
    const op = { callData: '0x' + 'ab'.repeat(100), signature: '0x' + '51'.repeat(64) };
    expect(size(op)).toBe(32 + 9 * 32 + 32 + (32 + 128) + 32 + (32 + 64));
    expect(size({ ...op, callData: '0x' + 'ab'.repeat(622_100) })).toBeGreaterThan(120 * 1024);
  });
});
