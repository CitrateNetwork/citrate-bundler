/**
 * REVIEWER-C2 on #19 (items 2 and 4): the gate admits a UserOp only if the single-op
 * handleOps transaction the bundler will send fits the chain's size rule (citrate-chain#627
 * tx_size): at most 128 KiB, or at most 960 KiB when it is EXACTLY the PQAccount-wrapped
 * membership mint. Self-paid ops too. The verdicts come from vectors the chain writes
 * (core/consensus/tests/vectors/wrapped_mint_v1.json, copied to tests/fixtures).
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

import { handleOpsCalldata, isWrappedMint, MAX_LARGE_TX_DATA_BYTES, MAX_TX_DATA_BYTES, opSizeVerdict } from '../src/op-size.js';

const V = JSON.parse(readFileSync(resolve(__dirname, 'fixtures', 'wrapped_mint_v1.json'), 'utf8')) as {
  mint: string;
  maxTxData: number;
  maxLargeTxData: number;
  cases: { name: string; data: string; wrapped: boolean }[];
};
const MINT = V.mint;
const EXECUTE = '0xb61d27f6';
const word = (n: number) => n.toString(16).padStart(64, '0');
const addrWord = (a: string) => a.slice(2).toLowerCase().padStart(64, '0');
const tail = (hex: string) => {
  const b = hex.slice(2);
  return word(b.length / 2) + b + '0'.repeat((64 - (b.length % 64)) % 64);
};
const execute = (dest: string, value: number, data: string) => `${EXECUTE}${addrWord(dest)}${word(value)}${word(0x60)}${tail(data)}`;
const mintData = (n: number) => `0x0c8e0e23${'ab'.repeat(n)}`;
const op = (callData: string, extra: Record<string, string> = {}) => ({
  sender: '0x' + 'ac'.repeat(20),
  nonce: '0x1',
  callData,
  callGasLimit: '0x1',
  verificationGasLimit: '0x1',
  preVerificationGas: '0x1',
  maxFeePerGas: '0x1',
  maxPriorityFeePerGas: '0x1',
  paymaster: '0x' + '9a'.repeat(20),
  paymasterVerificationGasLimit: '0x1',
  paymasterPostOpGasLimit: '0x0',
  paymasterData: '0x' + '01'.repeat(5273),
  signature: '0x' + '51'.repeat(5600),
  ...extra,
});

describe('chain-shared vectors (wrapped mint shape)', () => {
  it('agrees with the chain on every vector', () => {
    expect(V.maxTxData).toBe(MAX_TX_DATA_BYTES);
    expect(V.maxLargeTxData).toBe(MAX_LARGE_TX_DATA_BYTES);
    expect(V.cases.length).toBeGreaterThanOrEqual(15);
    for (const c of V.cases) expect(isWrappedMint(c.data, MINT), c.name).toBe(c.wrapped);
  });
});

describe('opSizeVerdict', () => {
  it('a small op passes; a mint-sized wrapped mint passes only with the mint contract configured', () => {
    expect(opSizeVerdict(op(execute(MINT, 0, mintData(100))), MINT).ok).toBe(true);
    const mint = op(execute(MINT, 0, mintData(622_038)));
    expect(handleOpsCalldata(mint).length / 2 - 1).toBeGreaterThan(MAX_TX_DATA_BYTES);
    expect(opSizeVerdict(mint, MINT).ok).toBe(true);
    expect(opSizeVerdict(mint, null).ok).toBe(false);
  });

  it('refuses a large op that is not exactly the mint shape, self-paid or sponsored', () => {
    const other = op(execute('0x' + '33'.repeat(20), 0, mintData(200_000)));
    expect(opSizeVerdict(other, MINT)).toMatchObject({ ok: false });
    const selfPaid = op(execute('0x' + '33'.repeat(20), 0, mintData(200_000)), { paymaster: '', paymasterData: '' });
    expect(opSizeVerdict(selfPaid, MINT)).toMatchObject({ ok: false });
    const bigInit = op(execute(MINT, 0, mintData(622_038)), { factory: '0x' + 'fa'.repeat(20), factoryData: '0x' + '00'.repeat(5000) });
    expect(opSizeVerdict(bigInit, MINT)).toMatchObject({ ok: false });
    const bigSig = op(execute(MINT, 0, mintData(622_038)), { signature: '0x' + '51'.repeat(17_000) });
    expect(opSizeVerdict(bigSig, MINT)).toMatchObject({ ok: false });
    const tooBig = op(execute(MINT, 0, mintData(990_000)));
    expect(opSizeVerdict(tooBig, MINT)).toMatchObject({ ok: false });
    const junk = op(execute(MINT, 0, mintData(622_038)) + '00'.repeat(64));
    expect(opSizeVerdict(junk, MINT)).toMatchObject({ ok: false });
  });
});

describe('a large wrapped reprove only with the chain re-proof rule active (largeReprove)', () => {
  const reproveData = (n: number) => `0xc2f397d9${'ab'.repeat(n)}`;
  const big = op(execute(MINT, 0, reproveData(622_038)));

  it('refused without the rule (the chain refuses it before its activation height)', () => {
    expect(handleOpsCalldata(big).length / 2 - 1).toBeGreaterThan(MAX_TX_DATA_BYTES);
    expect(opSizeVerdict(big, MINT)).toMatchObject({ ok: false });
    expect(opSizeVerdict(big, MINT, false)).toMatchObject({ ok: false });
  });

  it('admitted with the rule, only to the mint contract', () => {
    expect(opSizeVerdict(big, MINT, true).ok).toBe(true);
    expect(opSizeVerdict(op(execute('0x' + '33'.repeat(20), 0, reproveData(622_038))), MINT, true)).toMatchObject({ ok: false });
    expect(opSizeVerdict(op(execute(MINT, 1, reproveData(622_038))), MINT, true)).toMatchObject({ ok: false });
  });

  it('the rule changes no wrapped-mint vector verdict', () => {
    for (const c of V.cases) expect(isWrappedMint(c.data, MINT, false), c.name).toBe(c.wrapped);
  });
});

const R = JSON.parse(readFileSync(resolve(__dirname, 'fixtures', 'wrapped_membership_proof_v1.json'), 'utf8')) as {
  mint: string;
  reproveSelector: string;
  tok1bActivationHeight: number;
  cases: { name: string; data: string; wrapped: boolean; wrappedWithReprove: boolean }[];
};

describe('chain-shared re-proof vectors (citrate-chain tests/vectors/wrapped_membership_proof_v1.json)', () => {
  it('agrees with the chain before and from the activation height on every vector', () => {
    expect(R.mint).toBe(MINT);
    expect(R.reproveSelector).toBe('0xc2f397d9');
    expect(R.tok1bActivationHeight).toBe(2_400_000);
    expect(R.cases.length).toBeGreaterThanOrEqual(11);
    for (const c of R.cases) {
      expect(isWrappedMint(c.data, MINT, false), `${c.name} before`).toBe(c.wrapped);
      expect(isWrappedMint(c.data, MINT, true), `${c.name} from the height`).toBe(c.wrappedWithReprove);
    }
  });
});
