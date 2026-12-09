import { createPublicKey, verify as nodeVerify } from 'node:crypto';
import { chmodSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { toHex } from 'viem';

import { SPONSOR_CONTEXT } from '../src/paymaster.js';
import { loadSponsorKey, parseSeedText, sponsorKeyFromSeed } from '../src/sponsor-key.js';
import { testSeed, testSeedHex, writeSeedFile } from './helpers.js';

/** NIST ACVP ML-DSA-65 keyGen tcId 26 xi (public test vector; wallet-core pins the same KAT). */
const acvpTc26Xi = 'a991fd42b071d49c48ae3e75c647459e0daad1e1ba356a04801912d3294bcff8';

function verifyWith(pk: Uint8Array, msg: Uint8Array, sig: Uint8Array, ctx: string): boolean {
  const key = createPublicKey({
    key: { kty: 'AKP', alg: 'ML-DSA-65', pub: Buffer.from(pk).toString('base64url') },
    format: 'jwk',
  } as never);
  return nodeVerify(null, msg, { key, context: Buffer.from(ctx) } as never, sig);
}

describe('sponsor key', () => {
  it('derives the ACVP tc26 public key from its seed (same KAT as wallet-core)', () => {
    const k = sponsorKeyFromSeed(Uint8Array.from(Buffer.from(acvpTc26Xi, 'hex')));
    expect(k.publicKey.length).toBe(1952);
    expect(toHex(k.publicKey.subarray(0, 16))).toBe('0x36db0b5dce98bd190cb139e80b71b49c');
    expect(k.publicKeyHash).toBe('0x65e76553456f2ea9a44b190ecfa22c2bc317ca2c1112a4b33b9100b990e29176');
  });

  it('signs a 32-byte digest under citrate-paymaster/v1 only', () => {
    const k = sponsorKeyFromSeed(testSeed());
    const d = new Uint8Array(32).fill(0x42);
    const sig = k.signDigest(d);
    expect(sig.length).toBe(3309);
    expect(verifyWith(k.publicKey, d, sig, SPONSOR_CONTEXT)).toBe(true);
    expect(verifyWith(k.publicKey, d, sig, 'citrate-pq-account/v1/userop')).toBe(false);
    expect(verifyWith(k.publicKey, new Uint8Array(32).fill(0x43), sig, SPONSOR_CONTEXT)).toBe(false);
    expect(() => k.signDigest(new Uint8Array(31))).toThrow(/32-byte/);
  });

  it('zero-fills the caller seed buffer and refuses an all-zero seed', () => {
    const s = testSeed();
    sponsorKeyFromSeed(s);
    expect(s.every((b) => b === 0)).toBe(true);
    expect(() => sponsorKeyFromSeed(new Uint8Array(32))).toThrow(/all zero/);
    expect(() => sponsorKeyFromSeed(new Uint8Array(31).fill(1))).toThrow(/32 bytes/);
  });

  it('parses exactly 64 hex characters with an optional newline', () => {
    const hex = testSeedHex();
    expect(parseSeedText(Buffer.from(hex))).toEqual(testSeed());
    expect(parseSeedText(Buffer.from(hex + '\n'))).toEqual(testSeed());
    expect(() => parseSeedText(Buffer.from(hex.slice(2)))).toThrow();
    expect(() => parseSeedText(Buffer.from(hex.slice(2) + 'zz'))).toThrow();
    expect(() => parseSeedText(Buffer.from(hex + '\n\n'))).toThrow();
  });
});

describe('loadSponsorKey (seed file custody)', () => {
  it('loads an owner-only file and matches the in-memory key', () => {
    const p = writeSeedFile(testSeedHex(), 0o600);
    expect(loadSponsorKey(p).publicKeyHash).toBe(sponsorKeyFromSeed(testSeed()).publicKeyHash);
    chmodSync(p, 0o400);
    expect(loadSponsorKey(p).publicKeyHash).toBe(sponsorKeyFromSeed(testSeed()).publicKeyHash);
  });

  it('refuses a group- or world-readable file, a symlink, a missing file and a long file', () => {
    const p = writeSeedFile(testSeedHex(), 0o600);
    chmodSync(p, 0o640);
    expect(() => loadSponsorKey(p)).toThrow(/owner-only/);
    const q = writeSeedFile(testSeedHex(), 0o600);
    const link = join(mkdtempSync(join(tmpdir(), 'pwf-sponsor-')), 'link.seed');
    symlinkSync(q, link);
    expect(() => loadSponsorKey(link)).toThrow(/regular file/);
    expect(() => loadSponsorKey('/nonexistent/sponsor.seed')).toThrow(/cannot be read/);
    const long = join(mkdtempSync(join(tmpdir(), 'pwf-sponsor-')), 'long.seed');
    writeFileSync(long, testSeedHex() + testSeedHex(), { mode: 0o600 });
    expect(() => loadSponsorKey(long)).toThrow(/64 hex/);
  });

  it('never puts seed bytes in an error message', () => {
    const bad = join(mkdtempSync(join(tmpdir(), 'pwf-sponsor-')), 'bad.seed');
    const hex = testSeedHex();
    writeFileSync(bad, hex.slice(0, 62) + 'zz', { mode: 0o600 });
    try {
      loadSponsorKey(bad);
      throw new Error('expected a refusal');
    } catch (e) {
      expect(String((e as Error).message)).not.toContain(hex.slice(0, 16));
    }
  });
});
