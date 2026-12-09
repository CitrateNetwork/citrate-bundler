/**
 * The ML-DSA-65 sponsor key (ceremony item `<soak>-paymaster-sponsor-ml-dsa-65`, field
 * `ml_dsa_65_seed`; public half = TOK1B_PAYMASTER_SPONSOR_PK_HASH preimage).
 *
 * Custody:
 * - The key is the 32-byte FIPS 204 KeyGen seed, stored on the host as 64 hex characters
 *   (what `op read op://<vault>/<item id>/ml_dsa_65_seed` prints) in a regular file that only
 *   its owner may read (mode 0400 or 0600). It never travels through env, argv or a log.
 * - The seed is wrapped in a PKCS#8 seed-only ML-DSA-65 key (OpenSSL 3.5, Node >= 24.7),
 *   then every buffer that held it is zero-filled. Signing uses Node's ML-DSA with the FIPS 204
 *   context "citrate-paymaster/v1"; each signature is verified locally before it is released.
 * - Nothing in this module logs. Errors name the path and the rule, never a byte of the file.
 */
import { createPrivateKey, createPublicKey, sign as nodeSign, verify as nodeVerify, type KeyObject } from 'node:crypto';
import { closeSync, constants as fsConstants, fstatSync, openSync, readSync } from 'node:fs';
import { keccak256, toHex, type Hex } from 'viem';

import { MLDSA65_PK_BYTES, MLDSA65_SIG_BYTES, SPONSOR_CONTEXT } from './paymaster.js';

export class SponsorKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SponsorKeyError';
  }
}

/** PKCS#8 PrivateKeyInfo prefix for id-ml-dsa-65 (2.16.840.1.101.3.4.3.18), seed-only form [0]. */
const PKCS8_SEED_PREFIX = Uint8Array.from([
  0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
  0x04, 0x22, 0x80, 0x20,
]);

export interface SponsorKey {
  /** The 1952-byte public key carried in every paymasterAndData. */
  readonly publicKey: Uint8Array;
  /** keccak256(publicKey): must equal the paymaster's on-chain sponsorPkHash. */
  readonly publicKeyHash: Hex;
  /** ML-DSA-65 signature over a 32-byte digest under "citrate-paymaster/v1", locally verified. */
  signDigest(digest: Uint8Array): Uint8Array;
}

// `context` is the FIPS 204 ctx string (Node >= 24.7).
function signOpts(key: KeyObject): Parameters<typeof nodeSign>[2] {
  return { key, context: Buffer.from(SPONSOR_CONTEXT) } as unknown as Parameters<typeof nodeSign>[2];
}

function verifyOpts(key: KeyObject): Parameters<typeof nodeVerify>[2] {
  return { key, context: Buffer.from(SPONSOR_CONTEXT) } as unknown as Parameters<typeof nodeVerify>[2];
}

/** Build the key from a 32-byte seed. The caller's buffer is zero-filled before this returns. */
export function sponsorKeyFromSeed(seed: Uint8Array): SponsorKey {
  const der = new Uint8Array(PKCS8_SEED_PREFIX.length + 32);
  try {
    if (seed.length !== 32) throw new SponsorKeyError('the sponsor seed must be 32 bytes');
    if (seed.every((b) => b === 0)) throw new SponsorKeyError('the sponsor seed is all zero');
    der.set(PKCS8_SEED_PREFIX, 0);
    der.set(seed, PKCS8_SEED_PREFIX.length);
    let priv: KeyObject;
    try {
      priv = createPrivateKey({ key: Buffer.from(der.buffer, der.byteOffset, der.byteLength), format: 'der', type: 'pkcs8' });
    } catch {
      throw new SponsorKeyError('this Node build cannot load an ML-DSA-65 seed (needs Node >= 24.7 with OpenSSL 3.5)');
    }
    const jwk = createPublicKey(priv).export({ format: 'jwk' }) as { kty?: string; alg?: string; pub?: string };
    if (jwk.kty !== 'AKP' || jwk.alg !== 'ML-DSA-65' || !jwk.pub) {
      throw new SponsorKeyError('the sponsor key is not ML-DSA-65');
    }
    const pub = createPublicKey(priv);
    const publicKey = new Uint8Array(Buffer.from(jwk.pub, 'base64url'));
    if (publicKey.length !== MLDSA65_PK_BYTES) throw new SponsorKeyError('unexpected ML-DSA-65 public key length');
    const publicKeyHash = keccak256(toHex(publicKey));
    return {
      publicKey,
      publicKeyHash,
      signDigest(digest: Uint8Array): Uint8Array {
        if (digest.length !== 32) throw new SponsorKeyError('the sponsor signs 32-byte digests only');
        const sig = new Uint8Array(nodeSign(null, digest, signOpts(priv)));
        if (sig.length !== MLDSA65_SIG_BYTES || !nodeVerify(null, digest, verifyOpts(pub), sig)) {
          throw new SponsorKeyError('a sponsor signature failed its local verification');
        }
        return sig;
      },
    };
  } finally {
    der.fill(0);
    seed.fill(0);
  }
}

/** Parse 64 hex characters (one optional trailing newline) into the seed bytes. */
export function parseSeedText(text: Uint8Array): Uint8Array {
  let n = text.length;
  if (n > 0 && text[n - 1] === 0x0a) n -= 1;
  if (n > 0 && text[n - 1] === 0x0d) n -= 1;
  if (n !== 64) throw new SponsorKeyError('the sponsor seed file must hold exactly 64 hex characters');
  const seed = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    const hi = hexVal(text[2 * i] as number);
    const lo = hexVal(text[2 * i + 1] as number);
    if (hi < 0 || lo < 0) {
      seed.fill(0);
      throw new SponsorKeyError('the sponsor seed file must hold exactly 64 hex characters');
    }
    seed[i] = (hi << 4) | lo;
  }
  return seed;
}

function hexVal(c: number): number {
  if (c >= 0x30 && c <= 0x39) return c - 0x30;
  if (c >= 0x61 && c <= 0x66) return c - 0x61 + 10;
  if (c >= 0x41 && c <= 0x46) return c - 0x41 + 10;
  return -1;
}

/**
 * Load the sponsor key from `path`: a regular file (never a symlink: opened with O_NOFOLLOW, so
 * no check-then-open race), owned by the service uid (`opts.uid`, default this process's uid),
 * readable by its owner only, holding the seed as hex. Every check runs on the opened fd. The
 * file buffer and the seed are zero-filled after use.
 */
export function loadSponsorKey(path: string, opts: { uid?: number } = {}): SponsorKey {
  const uid = opts.uid ?? process.getuid?.();
  let fd: number;
  try {
    fd = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ELOOP') {
      throw new SponsorKeyError(`${path}: must be a regular file (not a symlink)`);
    }
    throw new SponsorKeyError(`${path}: cannot be read`);
  }
  const buf = new Uint8Array(67);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new SponsorKeyError(`${path}: must be a regular file (not a symlink)`);
    if (uid !== undefined && st.uid !== uid) throw new SponsorKeyError(`${path}: must be owned by the service user`);
    if ((st.mode & 0o077) !== 0) throw new SponsorKeyError(`${path}: must be owner-only (0400 or 0600)`);
    const n = readSync(fd, buf, 0, buf.length, 0);
    if (n > 66) throw new SponsorKeyError('the sponsor seed file must hold exactly 64 hex characters');
    return sponsorKeyFromSeed(parseSeedText(buf.subarray(0, n)));
  } finally {
    buf.fill(0);
    closeSync(fd);
  }
}
