/**
 * Test fixtures only (Rule 1: doubles live in tests, never in src). Test keys only: every seed
 * here is a fixed pattern or a public ACVP vector, never a real key.
 */
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import RedisMock from 'ioredis-mock';
import { getAddress, keccak256, toHex, type Address, type Hex } from 'viem';

import { cloneRuntime, encodeCreateAccount, MODE_HYBRID, predictAccount, type AccountCreation } from '../src/account-origin.js';
import { type ChainReader, type PaymasterState } from '../src/chain.js';
import { loadConfig, type SponsorConfig } from '../src/config.js';
import { type LimitsRedis } from '../src/limits.js';
import { type KycChecker } from '../src/kyc-check.js';
import { type Logger } from '../src/log.js';
import { sponsorDigest } from '../src/paymaster.js';
import { sponsorKeyFromSeed, type SponsorKey } from '../src/sponsor-key.js';
import { type PackedUserOp } from '../src/userop.js';

export const CHAIN_ID = 40204n;
export const ENTRY_POINT = getAddress('0x0000000071727de22e5e9d8baf0edac6f37da032');
export const FACTORY = getAddress('0xfac7000000000000000000000000000000000001');
export const IMPL = getAddress('0x1111111111111111111111111111111111111111');
export const PAYMASTER = getAddress('0x9a70000000000000000000000000000000000001');
export const MEMBER_SBT = getAddress('0x5b70000000000000000000000000000000000001');
export const MINT_SELECTOR: Hex = '0x0c8e0e23'; // MemberSBTv2.mint(address,(bytes,bytes,bytes),address)
export const ROTATE_SELECTOR: Hex = '0x7353a2b1'; // PQAccount.rotate(Config)

/** A fixed test seed pattern (bytes 1..32). Test key only. */
export function testSeed(offset = 1): Uint8Array {
  return Uint8Array.from({ length: 32 }, (_, i) => (i + offset) & 0xff);
}

export function testSeedHex(offset = 1): string {
  return Buffer.from(testSeed(offset)).toString('hex');
}

export function testKey(offset = 1): SponsorKey {
  return sponsorKeyFromSeed(testSeed(offset));
}

export function writeSeedFile(hex: string, mode = 0o600): string {
  const dir = mkdtempSync(join(tmpdir(), 'pwf-sponsor-'));
  const p = join(dir, 'sponsor.seed');
  writeFileSync(p, hex + '\n', { mode });
  return p;
}

export function creation(n = 1): AccountCreation {
  const signer = keccak256(toHex(`signer-${n}`));
  const g1 = keccak256(toHex(`guardian-a-${n}`));
  const g2 = keccak256(toHex(`guardian-b-${n}`));
  const [ga, gb] = BigInt(g1) < BigInt(g2) ? [g1, g2] : [g2, g1];
  return {
    cfg: {
      signers: [signer],
      signerCosigners: [getAddress(`0x${'c0'.repeat(19)}${n.toString(16).padStart(2, '0')}`)],
      threshold: 1,
      mode: MODE_HYBRID,
      guardians: [ga, gb],
      guardianCosigners: [getAddress(`0x${'6a'.repeat(19)}01`), getAddress(`0x${'6a'.repeat(19)}02`)],
      guardianThreshold: 2,
      recoveryDelay: 14 * 24 * 3600,
    },
    userSalt: toHex(n, { size: 32 }),
  };
}

export function accountOf(c: AccountCreation): Address {
  return predictAccount(FACTORY, IMPL, c);
}

export function rpcOp(over: Record<string, unknown> = {}): Record<string, unknown> {
  const c = creation();
  return {
    sender: accountOf(c),
    nonce: '0x0',
    factory: FACTORY,
    factoryData: encodeCreateAccount(c),
    callData: '0x',
    callGasLimit: '0x0',
    verificationGasLimit: '0x7a120',
    preVerificationGas: '0x186a0',
    maxFeePerGas: '0x3b9aca00',
    maxPriorityFeePerGas: '0x3b9aca00',
    ...over,
  };
}

export const ALLOW_RULES = JSON.stringify([
  { name: 'account-setup', target: 'self', selectors: [ROTATE_SELECTOR] },
  { name: 'membership-mint', target: MEMBER_SBT, selectors: [MINT_SELECTOR] },
  { name: 'transfer', nativeTransfer: true, members: true },
]);

export function baseEnv(over: Record<string, string | undefined> = {}): Record<string, string | undefined> {
  return {
    PAYMASTER_CHAIN_ID: CHAIN_ID.toString(),
    PAYMASTER_RPC_URL: 'https://rpc.example.invalid',
    PAYMASTER_ADDRESS: PAYMASTER,
    PAYMASTER_ENTRY_POINT: ENTRY_POINT,
    PQ_ACCOUNT_FACTORY: FACTORY,
    PQ_ACCOUNT_IMPLEMENTATION: IMPL,
    PAYMASTER_SPONSOR_SEED_FILE: '/run/secrets/sponsor.seed',
    SPONSOR_ALLOW_RULES: ALLOW_RULES,
    SPONSOR_DAILY_BUDGET_WEI: (10n ** 18n).toString(),
    SPONSOR_DEPOSIT_FLOOR_WEI: (10n ** 17n).toString(),
    SPONSOR_MAX_COST_PER_OP_WEI: (10n ** 16n).toString(),
    SPONSOR_REDIS_URL: 'redis://localhost:6379',
    SPONSOR_STATE_CACHE_MS: '0',
    SPONSOR_KYC_STATUS_URL: 'https://auth.example.invalid/membership/kyc-status',
    SPONSOR_KYC_STATUS_SECRET_FILE: '/run/secrets/kyc-status.secret',
    ...over,
  };
}

export function testConfig(over: Record<string, string | undefined> = {}): SponsorConfig {
  return loadConfig(baseEnv(over));
}

/** In-memory chain double: code map + paymaster state, digest computed like the contract. */
/** Identity's KYC check answering "verified" for everyone (tests that are not about KYC). */
export const KYC_VERIFIED: KycChecker = { check: async () => 'verified' };

export class FakeChain implements ChainReader {
  code = new Map<string, Hex>();
  /** Execution-phase simulation (STARK-SOAK F4): 'revert' answers revert; 'down' throws. */
  sim: 'ok' | 'revert' | 'down' = 'ok';
  simulated: { from: Address; to: Address; data: Hex; gas: bigint; value?: bigint }[] = [];
  async simulate(call: { from: Address; to: Address; data: Hex; gas: bigint; value?: bigint }): Promise<'ok' | 'revert'> {
    this.simulated.push(call);
    if (this.sim === 'down') throw new Error('eth_call from a contract account is not allowed');
    return this.sim;
  }
  state: PaymasterState;
  calls = 0;
  failState = false;
  digestOverride: Hex | null = null;
  /** Latest block timestamp; null = the sponsor tests' wall clock (2026-12-09T08:00Z). */
  chainTime: bigint | null = null;
  failTime = false;
  constructor(key: SponsorKey) {
    this.state = {
      sponsorPkHash: key.publicKeyHash,
      paused: false,
      maxCostPerOp: 10n ** 17n,
      entryPoint: ENTRY_POINT,
      deposit: 10n ** 19n,
    };
  }
  deploy(c: AccountCreation): Address {
    const a = accountOf(c);
    this.code.set(a.toLowerCase(), cloneRuntime(IMPL));
    return a;
  }
  async chainId() {
    return CHAIN_ID;
  }
  /** The chain tip eth_blockNumber reports (the wrapped re-proof clock); null = unreadable. */
  tip: bigint | null = 722_935n;
  tipReads = 0;
  async blockNumber() {
    this.tipReads += 1;
    if (this.tip === null) throw new Error('rpc down');
    return this.tip;
  }
  async latestTimestamp() {
    if (this.failTime) throw new Error('rpc down');
    return this.chainTime ?? BigInt(Date.UTC(2026, 11, 9, 8, 0, 0) / 1000);
  }
  async getCode(a: Address) {
    return this.code.get(a.toLowerCase()) ?? '0x';
  }
  async paymasterState() {
    this.calls += 1;
    if (this.failState) throw new Error('rpc down');
    return { ...this.state };
  }
  async factoryImplementation() {
    return IMPL;
  }
  async sponsorDigest(op: PackedUserOp) {
    return this.digestOverride ?? sponsorDigest(op, CHAIN_ID, PAYMASTER);
  }
}

let redisPort = 40000;
/** ioredis-mock shares state per host:port, so every double gets its own port (isolation). */
export function memRedis(): LimitsRedis & { ping(): Promise<string>; flushall(): Promise<unknown> } {
  redisPort += 1;
  return new RedisMock({ port: redisPort }) as never;
}

export function captureLogger(): { log: Logger; lines: string[] } {
  const lines: string[] = [];
  return {
    lines,
    log: (level, msg, fields = {}) => lines.push(JSON.stringify({ level, msg, ...fields })),
  };
}
