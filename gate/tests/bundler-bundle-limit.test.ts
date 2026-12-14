/**
 * The bundle gas limit and one operation (DEPLOY.md "Mint gas settings").
 *
 * One bundle holds operations up to maxBundleGas in total. An operation that is above the limit
 * by itself fits no bundle: it is refused when it is submitted, and it never waits in front of
 * other operations. The two functions live in ext/packages/utils/src/CitrateGas.ts (copied over
 * the pinned upstream by the Dockerfile) and patches/citrate-30-bundle-gas-limit.patch calls
 * them where a bundle is filled and where an operation is accepted. This file runs that SAME
 * source, and a model of the fill rule built from it.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

import { citrateBundleGasRefusal, citrateOpBundleGas } from '../../ext/packages/utils/src/CitrateGas.js';

const ROOT = resolve(__dirname, '..', '..');
const PATCH_NAME = 'citrate-30-bundle-gas-limit.patch';
const patch = (): string => readFileSync(resolve(ROOT, 'patches', PATCH_NAME), 'utf8');
const DOCKERFILE = readFileSync(resolve(ROOT, 'Dockerfile'), 'utf8');
const MAX = 29_000_000;

/** The patch's section for one upstream file. */
function sectionOf(file: string): string {
  const part = patch().split(/^diff --git /m).find((p) => p.startsWith(`a/${file} `));
  if (!part) throw new Error(`patch does not touch ${file}`);
  return part;
}
const addedIn = (file: string): string =>
  sectionOf(file)
    .split('\n')
    .filter((l) => l.startsWith('+') && !l.startsWith('+++'))
    .map((l) => l.slice(1))
    .join('\n');

describe('the figure the bundle gas limit is compared with', () => {
  it('is the gas validation used plus the callGasLimit, from a number, a string or a BigNumber', () => {
    expect(citrateOpBundleGas(1_000_000, 2_000_000)).toBe(3_000_000);
    expect(citrateOpBundleGas('0x' + (1_000_000).toString(16), '2000000')).toBe(3_000_000);
    expect(citrateOpBundleGas({ toString: () => '1000000' }, { toString: () => '2000000' })).toBe(3_000_000);
    expect(citrateOpBundleGas(0, 0)).toBe(0);
  });

  it('a value that is not a gas quantity counts as above every limit', () => {
    expect(citrateOpBundleGas(1, '0x' + 'f'.repeat(40))).toBe(Infinity);
    expect(citrateOpBundleGas({ toString: () => '1' + '0'.repeat(30) }, 1)).toBe(Infinity);
    expect(citrateOpBundleGas(Number.MAX_SAFE_INTEGER, 1)).toBe(Infinity);
    expect(citrateOpBundleGas(-1, 1)).toBe(Infinity);
    expect(citrateOpBundleGas('x', 1)).toBe(Infinity);
    expect(citrateOpBundleGas(undefined, 1)).toBe(Infinity);
    expect(citrateOpBundleGas(1, null)).toBe(Infinity);
  });
});

describe('an operation against the bundle gas limit', () => {
  it('at or under the limit there is no refusal', () => {
    expect(citrateBundleGasRefusal(0, MAX)).toBeUndefined();
    expect(citrateBundleGasRefusal(MAX - 1, MAX)).toBeUndefined();
    expect(citrateBundleGasRefusal(MAX, MAX)).toBeUndefined();
  });

  it('above the limit the refusal names both numbers and what to change', () => {
    const why = citrateBundleGasRefusal(MAX + 1, MAX) as string;
    expect(why).toContain('29000001');
    expect(why).toContain('29000000');
    expect(why).toMatch(/above the bundle gas limit/);
    expect(why).toMatch(/lower callGasLimit/);
    expect(why.length).toBeLessThanOrEqual(300);
  });

  it('a figure that cannot be counted is refused without printing it', () => {
    for (const bad of [Infinity, NaN, -1, 1.5, Number.MAX_SAFE_INTEGER + 2]) {
      const why = citrateBundleGasRefusal(bad, MAX) as string;
      expect(why, String(bad)).toMatch(/above the bundle gas limit/);
    }
    expect(citrateBundleGasRefusal(Infinity, MAX)).toContain('not a gas quantity');
  });

  it('refuses to work with a limit that is not a positive integer', () => {
    for (const bad of [0, -1, 1.5, NaN, Infinity]) expect(() => citrateBundleGasRefusal(1, bad)).toThrow(/maxBundleGas/);
  });

  it('a membership mint at the 28M per-op cap is never refused under the default 29M limit', () => {
    // validation can use at most preVerificationGas + both verification limits; with the call
    // limit that is at most the sum of the five limits, which the gate and the sponsor cap at 28M
    expect(citrateBundleGasRefusal(citrateOpBundleGas(28_000_000 - 12_790_000, 12_790_000), MAX)).toBeUndefined();
    expect(citrateBundleGasRefusal(28_000_000, MAX)).toBeUndefined();
  });
});

/**
 * A model of how a bundle is filled, built from the same two functions in the order the patch
 * uses them: an operation above the limit alone leaves the queue and the loop goes on; an
 * operation that does not fit what is left closes the bundle and keeps its place.
 */
interface Queued { id: string; preOpGas: number; callGasLimit: number }
function fill(queue: Queued[], max: number): { bundle: string[]; dropped: Array<{ id: string; why: string }> } {
  const bundle: string[] = [];
  const dropped: Array<{ id: string; why: string }> = [];
  let total = 0;
  for (const op of [...queue]) {
    const gas = citrateOpBundleGas(op.preOpGas, op.callGasLimit);
    const why = citrateBundleGasRefusal(gas, max);
    if (why != null) {
      dropped.push({ id: op.id, why });
      queue.splice(queue.indexOf(op), 1);
      continue;
    }
    if (total + gas > max) break;
    total += gas;
    bundle.push(op.id);
  }
  for (const id of bundle) queue.splice(queue.findIndex((o) => o.id === id), 1);
  return { bundle, dropped };
}
const op = (id: string, callGasLimit: number, preOpGas = 100_000): Queued => ({ id, preOpGas, callGasLimit });

describe('filling a bundle (model of the rule the patch applies)', () => {
  it('an operation above the limit alone does not hold back the operations behind it', () => {
    const queue = [op('over', MAX), op('a', 200_000), op('b', 300_000)];
    const first = fill(queue, MAX);
    expect(first.bundle).toEqual(['a', 'b']);
    expect(first.dropped.map((d) => d.id)).toEqual(['over']);
    expect(first.dropped[0]?.why).toMatch(/above the bundle gas limit/);
    expect(queue).toEqual([]);
  });

  it('wherever such operations stand and however many there are, every other operation goes in its order', () => {
    const queue = [op('x1', MAX), op('a', 10_000_000), op('x2', 2 * MAX), op('b', 10_000_000), op('x3', Number.MAX_SAFE_INTEGER), op('c', 10_000_000), op('d', 1_000)];
    const rounds: string[][] = [];
    for (let i = 0; i < 3; i++) rounds.push(fill(queue, MAX).bundle);
    expect(rounds).toEqual([['a', 'b'], ['c', 'd'], []]);
    expect(queue).toEqual([]);
  });

  it('an operation that fits a bundle, only not this one, keeps its place: nothing behind it passes it', () => {
    const queue = [op('a', 20_000_000), op('b', 20_000_000), op('small', 1_000)];
    expect(fill(queue, MAX)).toEqual({ bundle: ['a'], dropped: [] });
    expect(fill(queue, MAX)).toEqual({ bundle: ['b', 'small'], dropped: [] });
  });

  it('an operation exactly at the limit is carried, alone', () => {
    const queue = [op('edge', MAX - 100_000), op('small', 1_000)];
    expect(fill(queue, MAX).bundle).toEqual(['edge']);
    expect(fill(queue, MAX).bundle).toEqual(['small']);
  });
});

describe('the patch applies the rule where a bundle is filled and where an operation is accepted', () => {
  it('filling: the operation leaves the mempool with its reason, the loop goes on, and the full-bundle stop stays', () => {
    const s = sectionOf('packages/bundler/src/modules/BundleManager.ts');
    const at = (needle: string): number => {
      const i = s.indexOf(needle);
      expect(i, needle).toBeGreaterThan(-1);
      return i;
    };
    const check = at('+      const citrateAlone = citrateBundleGasRefusal(citrateOpBundleGas(validationResult.returnInfo.preOpGas, entry.userOp.callGasLimit), this.maxBundleGas)');
    const note = at('+        citrateOps.noteDropped(entry.userOpHash, citrateAlone)');
    const remove = at('+        this.mempoolManager.removeUserOp(entry.userOp)');
    const next = at('+        continue');
    const stop = at('       if (newTotalGas.gt(this.maxBundleGas)) {\n         break');
    expect(check).toBeLessThan(note);
    expect(note).toBeLessThan(remove);
    expect(remove).toBeLessThan(next);
    // the rule comes before the upstream stop, which the patch leaves as it is (a context line)
    expect(next).toBeLessThan(stop);
    expect(addedIn('packages/bundler/src/modules/BundleManager.ts')).not.toContain('break');
  });

  it('accepting: refused on the declared figures before anything is simulated, again on what validation used, both before the mempool', () => {
    const s = sectionOf('packages/bundler/src/modules/ExecutionManager.ts');
    const at = (needle: string): number => {
      const i = s.indexOf(needle);
      expect(i, needle).toBeGreaterThan(-1);
      return i;
    };
    const declared = at('+      this.citrateRequireBundleRoom(userOp.preVerificationGas, userOp.callGasLimit)');
    const validate = at('       const validationResult = await this.validationManager.validateUserOp(userOp, undefined)');
    const used = at('+      this.citrateRequireBundleRoom(validationResult.returnInfo.preOpGas, userOp.callGasLimit)');
    const add = at('       this.mempoolManager.addUserOp(userOp,');
    expect(declared).toBeLessThan(validate);
    expect(validate).toBeLessThan(used);
    expect(used).toBeLessThan(add);
    const added = addedIn('packages/bundler/src/modules/ExecutionManager.ts');
    expect(added).toContain('citrateBundleGasRefusal(citrateOpBundleGas(preOpGas, callGasLimit), this.bundleManager.maxBundleGas)');
    expect(added).toContain('throw new RpcError(refusal, ValidationErrors.InvalidFields)');
  });

  it('touches only those two files', () => {
    const files = patch().split('\n').filter((l) => l.startsWith('diff --git ')).map((l) => l.split(' b/')[1]);
    expect(files).toEqual(['packages/bundler/src/modules/BundleManager.ts', 'packages/bundler/src/modules/ExecutionManager.ts']);
  });

  it('the image applies the patch after the receipts patch, fail closed; the CI build applies it in the same order', () => {
    expect(DOCKERFILE).toContain(`COPY patches/${PATCH_NAME}`);
    expect(DOCKERFILE).toContain(`git apply --check /tmp/${PATCH_NAME}`);
    expect(DOCKERFILE).toContain('grep -q "const citrateAlone = citrateBundleGasRefusal(" packages/bundler/src/modules/BundleManager.ts');
    expect(DOCKERFILE).toContain('grep -q "this.citrateRequireBundleRoom(validationResult.returnInfo.preOpGas, userOp.callGasLimit)" packages/bundler/src/modules/ExecutionManager.ts');
    expect(DOCKERFILE.indexOf(PATCH_NAME)).toBeGreaterThan(DOCKERFILE.indexOf('git apply /tmp/citrate-20-receipts.patch'));
    const names = readdirSync(resolve(ROOT, 'patches')).filter((n) => n.endsWith('.patch')).sort();
    expect(names.indexOf(PATCH_NAME)).toBeGreaterThan(names.indexOf('citrate-20-receipts.patch'));
    expect(names.indexOf(PATCH_NAME)).toBeGreaterThan(names.indexOf('citrate-10-gas-limits.patch'));
  });
});
