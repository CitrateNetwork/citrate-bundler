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
    .replace(/\(b: BytesLike \| undefined\): number/, '(b)')
    .replace(/\(n: number\): number/, '(n)');
  // The upstream uses ethers v5 utils.arrayify for BytesLike fields; a hex-string stand-in here.
  const citrateUtils = { arrayify: (h: string) => Uint8Array.from(Buffer.from(h.slice(2), 'hex')) };
  // eslint-disable-next-line @typescript-eslint/no-implied-eval
  return new Function('citrateUtils', `${src}\nreturn citrateOpBytes`)(citrateUtils) as (op: Record<string, string | undefined>) => number;
}

/** citrateShouldDrop from the patch, with a fresh failure map per call. */
function shouldDrop(): (op: Record<string, string>, e: unknown) => boolean {
  const start = added.indexOf('export const CITRATE_MAX_SEND_FAILURES');
  const end = added.indexOf('\n}', added.indexOf('export function citrateShouldDrop')) + 2;
  const src = added
    .slice(start, end)
    .replace(/export /g, '')
    .replace(/new Map<string, number>\(\)/, 'new Map()')
    .replace(/\(op: UserOperation\): string/, '(op)')
    .replace(/\(op: UserOperation, e: any\): boolean/, '(op, e)')
    .replace(/const msg: string =/, 'const msg =');
  const BigNumber = { from: (n: string) => ({ toHexString: () => '0x' + BigInt(n).toString(16) }) };
  // eslint-disable-next-line @typescript-eslint/no-implied-eval
  return new Function('BigNumber', `${src}\nreturn citrateShouldDrop`)(BigNumber) as (op: Record<string, string>, e: unknown) => boolean;
}

describe('dropping a refused single-op bundle (item 5, non-blocking 3)', () => {
  it('drops at once on the chain size refusal, else only after 3 consecutive failures', () => {
    const drop = shouldDrop();
    const op = { sender: '0xAbC', nonce: '0x1' };
    expect(drop(op, new Error('transaction data is 700000 bytes; the maximum is 131072'))).toBe(true);
    expect(drop(op, new Error('ECONNRESET'))).toBe(false);
    expect(drop(op, new Error('nonce too low'))).toBe(false);
    expect(drop(op, new Error('timeout'))).toBe(true);
    expect(drop({ sender: '0xdef', nonce: '0x1' }, { error: { message: 'tx #0 (0x..): data is 700000 bytes; its cap is 131072' } })).toBe(true);
  });
});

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
    expect(added).toContain('if (userOps.length === 1 && citrateShouldDrop(userOps[0], e)) {');
    expect(added).toContain('this.mempoolManager.removeUserOp(userOps[0])');
    // fields are BytesLike upstream: sized with ethers utils, never as strings (TS2345)
    expect(added).toContain('citrateUtils.arrayify(b).length');
  });

  it('sizes an op like its ABI encoding inside handleOps', () => {
    const size = opBytes();
    const op = { callData: '0x' + 'ab'.repeat(100), signature: '0x' + '51'.repeat(64) };
    expect(size(op)).toBe(32 + 9 * 32 + 32 + (32 + 128) + 32 + (32 + 64));
    expect(size({ ...op, callData: '0x' + 'ab'.repeat(622_100) })).toBeGreaterThan(120 * 1024);
  });
});
