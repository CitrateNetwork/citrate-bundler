/**
 * Owner decision 2026-12-09 (soak): the sponsor refuses to sponsor a membership mint for a member
 * whose KYC is expired (or otherwise not passing the membership KYC gate).
 *
 * Which ops: any call in the op (execute or executeBatch) with the MemberSBTv2 member-mint
 * selector `mint(address,(bytes,bytes,bytes),address)` 0x0c8e0e23. `mintByAttestor` is sent only by
 * the attestor account (identity), which applies the same gate itself before it sends.
 *
 * MEMBER-TOKEN-064 (owner 2026-12-20, option 1(a)): a member's own MemberSBTv2.reprove 0xc2f397d9
 * also needs identity's `payment: "paid"` (and KYC "verified"). A cancelled or expired member keeps
 * their leaf, so this refusal (with identity's relay refusing the same) is what lets the token
 * lapse while they are unpaid; it re-proves on the same leaf once they pay again.
 *
 * Data source (Rule 7): citrate-identity `GET /membership/kyc-status?account=`, the same
 * KYC person gate as both membership paths (eligibility.ts checkKycPerson). The sponsor
 * authenticates with ITS OWN service secret (`Authorization: Bearer`), one entry of identity's
 * MEMBERSHIP_KYC_STATUS_SECRETS; it never holds or forwards a user token. The secret is a FILE on
 * the host (SPONSOR_KYC_STATUS_SECRET_FILE: regular file, not a symlink, owned by the service
 * user, owner-only), never env or argv, and never logged.
 *
 * Transport: the same PQ TLS policy as the chain RPC (TLS 1.3, X25519MLKEM768 only when
 * `required`); plain http only for a private devnet address when PAYMASTER_RPC_ALLOW_PLAINTEXT_LOCAL.
 *
 * Fail closed: only a 200 whose `status` is exactly "verified" for exactly the account asked lets
 * the mint through. Expired -> `kyc_expired`; any other gate code -> that code; 404 ->
 * `kyc_no_identity`; 409 -> `kyc_ambiguous`; anything else (unreachable, timeout, 5xx, malformed,
 * oversized, another account) -> `kyc_unavailable`.
 */
import { closeSync, constants as fsConstants, fstatSync, openSync, readSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import { decodeFunctionData, getAddress, isAddressEqual, type Address, type Hex } from 'viem';

import { PQ_ACCOUNT_EXEC_ABI } from './calldata-policy.js';
import { isPrivateHost, PQ_GROUP, type PqTlsMode } from './chain.js';

/** MemberSBTv2.mint(address,(bytes,bytes,bytes),address). */
export const MEMBER_MINT_SELECTOR = '0x0c8e0e23';
const KYC_TIMEOUT_MS = 5_000;
const MAX_RESPONSE_BYTES = 4096;
const GATE_CODES = new Set(['kyc_not_verified', 'kyc_expired', 'not_adult', 'no_person', 'person_revoked']);

export type KycVerdict =
  | 'verified'
  | 'kyc_not_verified'
  | 'kyc_expired'
  | 'not_adult'
  | 'no_person'
  | 'person_revoked'
  | 'kyc_no_identity'
  | 'kyc_ambiguous'
  | 'kyc_unavailable';

/** Whether the member has paid (identity's `payment`, from core-membership); anything but "paid" refuses. */
export type PaymentVerdict = 'paid' | 'not_paid' | 'unknown';

export interface KycChecker {
  /** The member's verdict; the sponsor proceeds only on "verified". Never throws. */
  check(account: Address): Promise<KycVerdict>;
  /**
   * MEMBER-TOKEN-064 (owner 2026-12-20, option 1(a)): the member's payment, from the same
   * identity answer. Absent (an old checker) answers "unknown", so the sponsor refuses. Never throws.
   */
  payment?(account: Address): Promise<PaymentVerdict>;
}

/** MemberSBTv2.reprove(uint256,(bytes,bytes,bytes)): the 30-day re-proof. */
export const MEMBER_REPROVE_SELECTOR = '0xc2f397d9';

/** True when any call the op makes is a MemberSBTv2 re-proof. Undecodable = not a call list. */
export function hasMemberReprove(callData: Hex): boolean {
  if (callData === '0x') return false;
  try {
    const d = decodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, data: callData });
    const datas: readonly Hex[] = d.functionName === 'execute' ? [d.args[2] as Hex] : (d.args[2] as readonly Hex[]);
    return datas.some((x) => x.slice(0, 10).toLowerCase() === MEMBER_REPROVE_SELECTOR);
  } catch {
    return false;
  }
}

/** True when any call the op makes is a MemberSBTv2 member mint. Undecodable = not a call list. */
export function hasMemberMint(callData: Hex): boolean {
  if (callData === '0x') return false;
  try {
    const d = decodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, data: callData });
    const datas: readonly Hex[] = d.functionName === 'execute' ? [d.args[2] as Hex] : (d.args[2] as readonly Hex[]);
    return datas.some((x) => x.slice(0, 10).toLowerCase() === MEMBER_MINT_SELECTOR);
  } catch {
    return false;
  }
}

/**
 * The `to` of every member mint in the op (MINT ABI V2: mint(address to, (bytes,bytes,bytes) p,
 * address attestor), so `to` is the first word). Null when any mint call is too short or its first
 * word is not a 20-byte address. The KYC check is about the SENDER, so a sponsored member mint must
 * mint to the sender itself: otherwise a verified member could carry an expired member's mint.
 */
export function memberMintRecipients(callData: Hex): Address[] | null {
  let datas: readonly Hex[];
  try {
    const d = decodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, data: callData });
    datas = d.functionName === 'execute' ? [d.args[2] as Hex] : (d.args[2] as readonly Hex[]);
  } catch {
    return [];
  }
  const out: Address[] = [];
  for (const x of datas) {
    if (x.slice(0, 10).toLowerCase() !== MEMBER_MINT_SELECTOR) continue;
    const word = x.slice(10, 10 + 64);
    if (word.length !== 64 || !/^0{24}[0-9a-fA-F]{40}$/.test(word)) return null;
    out.push(getAddress(`0x${word.slice(24)}`));
  }
  return out;
}

export class KycSecretError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KycSecretError';
  }
}

/**
 * Read the service secret from `path`: a regular file opened with O_NOFOLLOW, owned by the
 * service uid, owner-only, holding 16..512 printable characters (one optional trailing newline).
 * Errors name the path and the rule, never a byte of the file.
 */
export function loadKycSecret(path: string, opts: { uid?: number } = {}): string {
  const uid = opts.uid ?? process.getuid?.();
  let fd: number;
  try {
    fd = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ELOOP') throw new KycSecretError(`${path}: must be a regular file (not a symlink)`);
    throw new KycSecretError(`${path}: cannot be read`);
  }
  const buf = Buffer.alloc(515);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new KycSecretError(`${path}: must be a regular file (not a symlink)`);
    if (uid !== undefined && st.uid !== uid) throw new KycSecretError(`${path}: must be owned by the service user`);
    if ((st.mode & 0o077) !== 0) throw new KycSecretError(`${path}: must be owner-only (0400 or 0600)`);
    const n = readSync(fd, buf, 0, buf.length, 0);
    const text = buf.subarray(0, n).toString('utf8').replace(/\r?\n$/, '');
    if (!/^[\x21-\x7e]{16,512}$/.test(text)) {
      throw new KycSecretError(`${path}: must hold one secret of 16..512 printable characters`);
    }
    return text;
  } finally {
    buf.fill(0);
    closeSync(fd);
  }
}

export interface KycCheckerOptions {
  url: string;
  secret: string;
  tls: PqTlsMode;
  allowPlaintextLocal: boolean;
  /** Extra CA (PEM) for a devnet/test TLS endpoint. */
  ca?: string;
}

/** A checker over HTTP(S) to identity's /membership/kyc-status. */
export function createKycChecker(opts: KycCheckerOptions): KycChecker {
  const base = new URL(opts.url);
  if (base.protocol === 'http:') {
    if (!opts.allowPlaintextLocal || !isPrivateHost(base.hostname)) {
      throw new Error('SPONSOR_KYC_STATUS_URL must be https (plain http only for a local devnet)');
    }
  } else if (base.protocol !== 'https:') {
    throw new Error('SPONSOR_KYC_STATUS_URL must be https');
  }
  const agent =
    base.protocol === 'https:'
      ? new HttpsAgent({
          keepAlive: true,
          minVersion: 'TLSv1.3',
          ecdhCurve: opts.tls === 'required' ? PQ_GROUP : `${PQ_GROUP}:X25519`,
          ...(opts.ca ? { ca: opts.ca } : {}),
        })
      : undefined;

  function get(account: Address): Promise<{ status: number; body: unknown }> {
    // Only the account: identity resolves the member from proof of control of the account itself
    // (REVIEWER-C3 on #95/#25; co-signer addresses in a config prove nothing).
    const u = new URL(base.toString());
    u.search = '';
    u.searchParams.set('account', account);
    return new Promise((resolve, reject) => {
      const send = u.protocol === 'https:' ? httpsRequest : httpRequest;
      const req = send(
        u,
        {
          method: 'GET',
          headers: { authorization: `Bearer ${opts.secret}`, accept: 'application/json' },
          timeout: KYC_TIMEOUT_MS,
          ...(agent ? { agent } : {}),
        },
        (res) => {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', (c: Buffer) => {
            size += c.length;
            if (size > MAX_RESPONSE_BYTES) {
              req.destroy(new Error('response too large'));
              return;
            }
            chunks.push(c);
          });
          res.on('end', () => {
            let body: unknown = null;
            try {
              body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            } catch {
              body = null;
            }
            resolve({ status: res.statusCode ?? 0, body });
          });
          res.on('error', reject);
        },
      );
      req.on('timeout', () => req.destroy(new Error('timed out')));
      req.on('error', reject);
      req.end();
    });
  }

  return {
    async payment(account) {
      let r: { status: number; body: unknown };
      try {
        r = await get(getAddress(account));
      } catch {
        return 'unknown';
      }
      if (r.status !== 200 || typeof r.body !== 'object' || r.body === null) return 'unknown';
      const b = r.body as { account?: unknown; payment?: unknown };
      if (typeof b.account !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(b.account) || !isAddressEqual(b.account as Address, account)) {
        return 'unknown';
      }
      return b.payment === 'paid' ? 'paid' : b.payment === 'not_paid' ? 'not_paid' : 'unknown';
    },
    async check(account) {
      let r: { status: number; body: unknown };
      try {
        r = await get(getAddress(account));
      } catch {
        return 'kyc_unavailable';
      }
      if (r.status === 404) return 'kyc_no_identity';
      if (r.status === 409) return 'kyc_ambiguous';
      if (r.status !== 200 || typeof r.body !== 'object' || r.body === null) return 'kyc_unavailable';
      const b = r.body as { account?: unknown; status?: unknown };
      if (typeof b.account !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(b.account) || !isAddressEqual(b.account as Address, account)) {
        return 'kyc_unavailable';
      }
      if (b.status === 'verified') return 'verified';
      if (typeof b.status === 'string' && GATE_CODES.has(b.status)) return b.status as KycVerdict;
      return 'kyc_unavailable';
    },
  };
}
