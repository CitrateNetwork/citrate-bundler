import { describe, expect, it } from 'vitest';
import { concat, keccak256, pad, slice, toHex, type Hex } from 'viem';

import {
  HEAD_BYTES,
  PAYMASTER_AND_DATA_BYTES,
  PAYMASTER_DATA_BYTES,
  paymasterData,
  signedPrefix,
  sponsorDigest,
  validityWindow,
} from '../src/paymaster.js';
import { maxCostWei, packUserOp, parseRpcUserOp, paymasterHead } from '../src/userop.js';
import { CHAIN_ID, FACTORY, PAYMASTER, rpcOp } from './helpers.js';

describe('parseRpcUserOp', () => {
  it('parses the v0.7 unpacked form', () => {
    const op = parseRpcUserOp(rpcOp());
    expect(op.factory).toBe(FACTORY);
    expect(op.verificationGasLimit).toBe(500_000n);
  });

  it('refuses the v0.6 packed fields, bad hex, out-of-range quantities and fee inversions', () => {
    expect(() => parseRpcUserOp(rpcOp({ initCode: '0x' }))).toThrow(/v0.7/);
    expect(() => parseRpcUserOp(rpcOp({ callData: '0x123' }))).toThrow();
    expect(() => parseRpcUserOp(rpcOp({ sender: '0x1234' }))).toThrow();
    expect(() => parseRpcUserOp(rpcOp({ callGasLimit: `0x1${'0'.repeat(32)}` }))).toThrow(/range/);
    expect(() => parseRpcUserOp(rpcOp({ maxPriorityFeePerGas: '0x3b9aca01' }))).toThrow(/exceeds/);
    expect(() => parseRpcUserOp(rpcOp({ factory: null }))).toThrow(/factoryData without factory/);
    expect(() => parseRpcUserOp(rpcOp({ factoryData: '0x' }))).toThrow(/factory without factoryData/);
    expect(() => parseRpcUserOp(rpcOp({ callData: `0x${'00'.repeat(16 * 1024 + 1)}` }))).toThrow(/too large/);
    expect(() => parseRpcUserOp(null)).toThrow();
  });

  it('maxCost is the EntryPoint v0.7 required prefund', () => {
    const op = parseRpcUserOp(rpcOp({ callGasLimit: '0x10' }));
    expect(maxCostWei(op, 150_000n, 0n)).toBe((500_000n + 16n + 150_000n + 0n + 100_000n) * 1_000_000_000n);
  });
});

describe('Tok1bVerifyingPaymaster layout', () => {
  it('paymasterAndData is 5325 bytes and paymasterData 5273', () => {
    expect(PAYMASTER_AND_DATA_BYTES).toBe(5325);
    expect(PAYMASTER_DATA_BYTES).toBe(5273);
    const head = paymasterHead(PAYMASTER, 150_000n, 0n);
    expect((head.length - 2) / 2).toBe(HEAD_BYTES);
    const d = paymasterData(validityWindow(100n, 10n), new Uint8Array(1952), new Uint8Array(3309));
    expect((d.length - 2) / 2).toBe(PAYMASTER_DATA_BYTES);
  });

  it('validUntil and validAfter are 6-byte big-endian and ordered', () => {
    expect(validityWindow(0x0102n, 0x01n)).toBe('0x000000000102000000000001');
    expect(() => validityWindow(5n, 5n)).toThrow();
    expect(() => validityWindow(1n << 48n, 0n)).toThrow();
  });

  it('sponsorDigest equals an independent word-by-word abi.encode of the contract formula', () => {
    const op = parseRpcUserOp(rpcOp({ nonce: '0x7', callData: '0xb61d27f6', callGasLimit: '0x2' }));
    const prefix = signedPrefix(paymasterHead(PAYMASTER, 150_000n, 0n), validityWindow(2000n, 1000n));
    const pmd = `${prefix}${'ab'.repeat(5261)}` as Hex;
    const packed = packUserOp(op, pmd);
    const w = (h: Hex) => pad(h, { size: 32 });
    const expected = keccak256(
      concat([
        w(op.sender),
        w(toHex(7n)),
        keccak256(packed.initCode),
        keccak256('0xb61d27f6'),
        packed.accountGasLimits,
        w(toHex(op.preVerificationGas)),
        packed.gasFees,
        keccak256(slice(pmd, 0, 64)),
        w(toHex(CHAIN_ID)),
        w(PAYMASTER),
      ]),
    );
    expect(sponsorDigest(packed, CHAIN_ID, PAYMASTER)).toBe(expected);
    // Bytes after the 64-byte prefix (key, signature) are not signed; the window and gas are.
    expect(sponsorDigest(packUserOp(op, `${prefix}${'cd'.repeat(5261)}` as Hex), CHAIN_ID, PAYMASTER)).toBe(expected);
    const other = signedPrefix(paymasterHead(PAYMASTER, 150_001n, 0n), validityWindow(2000n, 1000n));
    expect(sponsorDigest(packUserOp(op, `${other}${'ab'.repeat(5261)}` as Hex), CHAIN_ID, PAYMASTER)).not.toBe(expected);
    expect(sponsorDigest(packed, CHAIN_ID + 1n, PAYMASTER)).not.toBe(expected);
  });

  it('packs accountGasLimits as verification|call and gasFees as priority|max', () => {
    const op = parseRpcUserOp(rpcOp({ callGasLimit: '0x2', verificationGasLimit: '0x1', maxFeePerGas: '0x4', maxPriorityFeePerGas: '0x3' }));
    const p = packUserOp(op, '0x');
    expect(p.accountGasLimits).toBe(`0x${'0'.repeat(31)}1${'0'.repeat(31)}2`);
    expect(p.gasFees).toBe(`0x${'0'.repeat(31)}3${'0'.repeat(31)}4`);
    expect(p.initCode.startsWith(FACTORY.toLowerCase())).toBe(true);
  });
});
