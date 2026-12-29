/**
 * The sponsorship decision (ERC-7677 `pm_getPaymasterStubData` / `pm_getPaymasterData` for the
 * TOK1B block-0 Tok1bVerifyingPaymaster). Order of checks, cheapest first, all fail closed:
 *
 *  1. entry point and chain id are ours;                       (-32602 otherwise)
 *  2. per-IP rate limit with exponential lockout;               (-32005)
 *  3. the op parses (v0.7 unpacked form);                       (-32602)
 *  4. the paymaster is live: not paused, its sponsorPkHash is our key, its entryPoint is ours;
 *  5. the sender is (or the op deploys) a block-0-factory PQAccount;
 *  6. every call is on the allow-list; a member mint (0x0c8e0e23), and any call under a
 *     `members` rule (PQ-SEND: member WorkMarket join/withdraw), also needs identity's KYC
 *     verdict "verified" for the sender (owner 2026-12-09; kyc-check.ts);
 *  7. maxCost <= min(service cap, on-chain maxCostPerOp), and the deposit stays >= floor + maxCost;
 *  -- the stub stops here (no signature, nothing spent) --
 *  8. per-account rate limit with exponential lockout; the op's total gas within SPONSOR_MAX_OP_GAS;
 *     a member mint's, or a `members` rule call's, execution phase simulated by eth_call (a revert
 *     is never sponsored: the paymaster would pay for the failed op, STARK-SOAK F4);
 *  9. today's budget reserves maxCost (released on any later failure);
 * 10. the local sponsor digest equals the paymaster's own sponsorDigest(op) (eth_call);
 * 11. sign (ML-DSA-65, ctx citrate-paymaster/v1, verified locally) and return paymasterData.
 *
 * Logs carry the sender, the reason, maxCost and the digest; never key material.
 */
import { decodeFunctionData, encodeFunctionData, getAddress, hexToBytes, isAddressEqual, type Address, type Hex } from 'viem';

import { checkAccountOrigin, isCloneOf, parseCreationContext } from './account-origin.js';
import { hasMemberMint, hasMemberReprove, MEMBER_REPROVE_SELECTOR, memberMintRecipients, type KycChecker } from './kyc-check.js';
import { checkCalls, PQ_ACCOUNT_EXEC_ABI, senderLimitPerHour, usesMemberRule } from './calldata-policy.js';
import { RpcError, type ChainReader, type PaymasterState } from './chain.js';
import { type SponsorConfig } from './config.js';
import { createReproveClock } from './reprove-activation.js';
import { hitRate, reserveBudget, type LimitsRedis } from './limits.js';
import { type Logger } from './log.js';
import {
  MLDSA65_PK_BYTES,
  MLDSA65_SIG_BYTES,
  paymasterData,
  signedPrefix,
  sponsorDigest,
  validityWindow,
} from './paymaster.js';
import { type SponsorKey } from './sponsor-key.js';
import {
  MAX_BYTES_FIELD,
  MAX_INIT_CODE_BYTES,
  MAX_LARGE_TX_DATA_BYTES,
  MAX_MINT_CALL_DATA_BYTES,
  MAX_SIGNATURE_BYTES,
  MAX_TX_DATA_BYTES,
  TOK1B_PAYMASTER_AND_DATA_BYTES,
  wholeOpBytes,
  firstOpInnerGas,
  maxCostWei,
  packUserOp,
  parseRpcUserOp,
  paymasterHead,
  UserOpError,
  type RpcUserOp,
} from './userop.js';

/** MemberSBTv2.mint(address,(bytes,bytes,bytes),address) (citrate-chain#566 MINT ABI V2). */
export const MINT_V2_SELECTOR = '0x0c8e0e23';

/** True when `callData` decodes as execute/executeBatch AND re-encodes to exactly itself. */
export function isCanonicalExec(callData: Hex): boolean {
  try {
    const d = decodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, data: callData });
    const again = encodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, functionName: d.functionName, args: d.args } as never);
    return again.toLowerCase() === callData.toLowerCase();
  } catch {
    return false;
  }
}

/** MemberSBTv2.reprove(uint256,(bytes,bytes,bytes)) (NonRevocationReproof): the 30-day re-proof. */
export const REPROVE_SELECTOR = MEMBER_REPROVE_SELECTOR;

/**
 * True when `callData` is exactly execute(mint, 0, <inner>) to the configured mint contract with
 * an inner selector in `selectors` (default: the mint only).
 */
export function isMintCall(callData: Hex, mint: Address | null, selectors: readonly string[] = [MINT_V2_SELECTOR]): boolean {
  if (!mint) return false;
  try {
    const d = decodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, data: callData });
    if (d.functionName !== 'execute') return false;
    const [dest, value, data] = d.args;
    return isAddressEqual(dest, mint) && value === 0n && selectors.includes(data.slice(0, 10).toLowerCase());
  } catch {
    return false;
  }
}

/**
 * The calls whose proof makes the op large: the mint always; the re-proof only once the chain's
 * transaction-size rule admits a wrapped re-proof for the next block (citrate-chain tx_size, from
 * SPONSOR_REPROVE_ACTIVATION_HEIGHT; before it the chain refuses it and a sponsored one would
 * stall the bundler).
 */
export function largeMembershipSelectors(largeReprove: boolean): readonly string[] {
  return largeReprove ? [MINT_V2_SELECTOR, REPROVE_SELECTOR] : [MINT_V2_SELECTOR];
}

export const ERR_INVALID_PARAMS = -32602;
export const ERR_REFUSED = -32001;
export const ERR_RATE_LIMITED = -32005;
export const ERR_INTERNAL = -32603;

export class SponsorError extends Error {
  constructor(
    readonly code: number,
    readonly reason: string,
    readonly retryAfterSec?: number,
  ) {
    super(reason);
    this.name = 'SponsorError';
  }
}

export interface SponsorDeps {
  config: SponsorConfig;
  key: SponsorKey;
  chain: ChainReader;
  redis: LimitsRedis;
  log: Logger;
  now?: () => number;
  /** Identity's membership KYC check; without it every member mint is refused (fail closed). */
  kyc?: KycChecker;
}

export interface PaymasterResult {
  paymaster: Address;
  paymasterData: Hex;
  paymasterVerificationGasLimit: Hex;
  paymasterPostOpGasLimit: Hex;
  isFinal?: boolean;
}

/**
 * Safe structured fields for an RPC/chain failure log (citrate-bundler#31): reports error class,
 * failure kind, HTTP status, JSON-RPC error code, and network errno code without ever logging the
 * RPC URL or raw error message.
 */
export function chainErrorFields(stage: string, e: unknown): Record<string, unknown> {
  const errorClass = e instanceof Error ? e.name || e.constructor.name || 'Error' : typeof e;
  if (e instanceof RpcError) {
    return {
      stage,
      errorClass,
      kind: e.kind ?? 'unknown',
      ...(e.httpStatus !== undefined ? { httpStatus: e.httpStatus } : {}),
      ...(e.rpcCode !== undefined ? { rpcCode: e.rpcCode } : {}),
      ...(e.causeCode !== undefined ? { causeCode: e.causeCode } : {}),
    };
  }
  const causeCode =
    typeof e === 'object' && e !== null && typeof (e as { code?: unknown }).code === 'string'
      ? (e as { code: string }).code
      : undefined;
  return {
    stage,
    errorClass,
    kind: 'unknown',
    ...(causeCode !== undefined ? { causeCode } : {}),
  };
}

export function createSponsor(deps: SponsorDeps) {
  const { config, key, chain, redis, log } = deps;
  const now = deps.now ?? Date.now;
  // The chain's wrapped re-proof rule: active once the next block is at or above the height.
  const reprove = createReproveClock({
    height: config.reproveActivationHeight ?? undefined,
    blockNumber: () => chain.blockNumber(),
    now,
    onError: (e) => log('warn', 'sponsor.reprove_tip_unreadable', { error: String(e) }),
  });
  let cached: { at: number; state: PaymasterState } | null = null;

  async function paymasterState(): Promise<PaymasterState> {
    const t = now();
    if (cached && t - cached.at < config.stateCacheMs) return cached.state;
    const state = await chain.paymasterState();
    cached = { at: t, state };
    return state;
  }

  async function isPqAccount(addr: Address): Promise<boolean> {
    return isCloneOf(await chain.getCode(addr), config.implementation);
  }

  function refuse(reason: string, sender?: Address): never {
    log('info', 'sponsor.refused', { reason, ...(sender ? { sender } : {}) });
    throw new SponsorError(ERR_REFUSED, reason);
  }

  /** The paymaster verification gas this op is signed with: the mint setting for a large membership call. */
  function pmVerificationGasFor(largeMembershipCall: boolean): bigint {
    return largeMembershipCall ? config.pmVerificationGasMint : config.pmVerificationGas;
  }

  /** Whether `op` is a large membership call: a mint, or a re-proof once the chain admits it. */
  async function isLargeMembershipCall(op: RpcUserOp): Promise<boolean> {
    if (isMintCall(op.callData, config.mintContract, largeMembershipSelectors(false))) return true;
    // Only a re-proof reads the chain tip.
    if (!isMintCall(op.callData, config.mintContract, [REPROVE_SELECTOR])) return false;
    return reprove.active();
  }

  async function precheck(params: unknown, clientIp: string): Promise<{ op: RpcUserOp; maxCost: bigint; pmVerificationGas: bigint }> {
    if (!Array.isArray(params) || params.length < 3) throw new SponsorError(ERR_INVALID_PARAMS, 'params: [userOp, entryPoint, chainId, context?]');
    const [rawOp, ep, cid, context] = params as [unknown, unknown, unknown, unknown];
    if (typeof ep !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(ep) || !isAddressEqual(ep as Address, config.entryPoint)) {
      throw new SponsorError(ERR_INVALID_PARAMS, 'unsupported entry point');
    }
    if (typeof cid !== 'string' || !/^0x[0-9a-fA-F]{1,16}$/.test(cid) || BigInt(cid) !== config.chainId) {
      throw new SponsorError(ERR_INVALID_PARAMS, 'unsupported chain id');
    }
    const ipHit = await hitRate(
      redis,
      'ip',
      clientIp,
      { limit: config.ipLimitPerMinute, windowSec: 60 },
      { baseSec: config.backoffBaseSec, maxSec: config.backoffMaxSec },
      now(),
    );
    if (!ipHit.ok) {
      log('warn', 'sponsor.rate_limited', { bucket: 'ip', reason: ipHit.reason });
      throw new SponsorError(ERR_RATE_LIMITED, ipHit.reason, ipHit.retryAfterSec);
    }
    let op: RpcUserOp;
    try {
      op = parseRpcUserOp(rawOp, { maxCallData: MAX_MINT_CALL_DATA_BYTES });
    } catch (e) {
      if (e instanceof UserOpError) throw new SponsorError(ERR_INVALID_PARAMS, e.message);
      throw e;
    }

    // Owner round 8 item 5: callData over the normal field cap only for a STARK mint,
    // execute(SPONSOR_MINT_CONTRACT, 0, mint(...)); the allow rules still decide below.
    const callBytes = (op.callData.length - 2) / 2;
    const mint = await isLargeMembershipCall(op);
    if (callBytes > MAX_BYTES_FIELD && !mint) refuse('call_data_too_large', op.sender);
    // REVIEWER-C2 on #19: the chain judges exact bytes, viem's decoder is lenient (trailing
    // bytes, skewed offsets); only callData that re-encodes to itself is sponsored.
    if (op.callData !== '0x' && !isCanonicalExec(op.callData)) refuse('call_data_not_canonical', op.sender);
    const initBytes = op.factory ? 20 + (op.factoryData.length - 2) / 2 : 0;
    if (initBytes > MAX_INIT_CODE_BYTES) refuse('init_code_too_large', op.sender);
    // The whole op as the chain will see it: the bundler sends a large op alone, with our
    // paymaster data and at most the bounded signature.
    const whole = wholeOpBytes({ initCode: initBytes, callData: callBytes, paymasterAndData: TOK1B_PAYMASTER_AND_DATA_BYTES, signature: MAX_SIGNATURE_BYTES });
    if (whole > MAX_LARGE_TX_DATA_BYTES || (whole > MAX_TX_DATA_BYTES && !mint)) refuse('op_over_chain_size_cap', op.sender);

    let state: PaymasterState;
    try {
      state = await paymasterState();
    } catch (e) {
      log('error', 'sponsor.chain_unavailable', chainErrorFields('paymasterState', e));
      throw new SponsorError(ERR_REFUSED, 'chain_unavailable');
    }
    if (state.paused) refuse('paymaster_paused');
    if (state.sponsorPkHash.toLowerCase() !== key.publicKeyHash.toLowerCase()) refuse('sponsor_key_mismatch');
    if (!isAddressEqual(state.entryPoint, config.entryPoint)) refuse('paymaster_entry_point_mismatch');

    const contextCreation = parseCreationContext(context);
    const origin = await checkAccountOrigin(
      { factory: config.factory, implementation: config.implementation, getCode: (a) => chain.getCode(a) },
      op,
      contextCreation,
    );
    if (origin) refuse(origin, op.sender);
    // PQ-SEND: a `members` rule asks identity's KYC verdict for the sender (one generic refusal
    // to the client, the verdict only in the operator log, as for the mint below).
    const isVerifiedMember = async (sender: Address): Promise<boolean> => {
      const verdict = deps.kyc ? await deps.kyc.check(sender) : 'kyc_check_unconfigured';
      if (verdict !== 'verified') log('info', 'sponsor.member_kyc_refused', { sender, verdict });
      return verdict === 'verified';
    };
    const calls = await checkCalls(config.allowRules, op.sender, op.callData, op.factory !== null, isPqAccount, isVerifiedMember);
    if (calls) refuse(calls, op.sender);

    // Owner decision 2026-12-09: no sponsored member mint unless identity says the member's KYC
    // passes the membership gate. The config was verified against the sender's CREATE2 address
    // above, so its co-signers are the member's wallets.
    if (hasMemberMint(op.callData)) {
      const recipients = memberMintRecipients(op.callData);
      if (recipients === null) refuse('mint_call_malformed', op.sender);
      // MEMBER-TOKEN-064: identity's attestor account relays a member's mint (the proof binds
      // `to`, the member's own PQAccount; MemberSBTv2.mint is permissionless), so the member's
      // device signs nothing after ID verification. Then the KYC asked about is the RECIPIENT's,
      // each one, and the attestor never mints to itself. Every other sender mints to itself.
      const relayed = config.attestor !== null && isAddressEqual(op.sender, config.attestor.account);
      const subjects = relayed ? recipients : [op.sender];
      if (relayed) {
        if (recipients.length === 0 || recipients.some((to) => isAddressEqual(to, op.sender))) refuse('mint_recipient_not_member', op.sender);
      } else if (recipients.some((to) => !isAddressEqual(to, op.sender))) {
        refuse('mint_recipient_not_sender', op.sender);
      }
      // REVIEWER-C3 on #25: ONE generic reason to the client for every KYC outcome (stub and
      // sign), so the sponsor is no KYC oracle; the detail goes to the operator log only.
      for (const who of subjects) {
        const verdict = deps.kyc ? await deps.kyc.check(who) : 'kyc_check_unconfigured';
        if (verdict !== 'verified') {
          log('info', 'sponsor.mint_kyc_refused', { sender: op.sender, ...(relayed ? { recipient: who } : {}), verdict });
          refuse('kyc_refused', op.sender);
        }
      }
    }

    // MEMBER-TOKEN-064 (owner 2026-12-20, option 1(a)): a member's own re-proof is sponsored only
    // while identity says they are KYC verified AND paid. A cancellation or an expiry keeps the
    // leaf, so this (with identity's relay refusing the same) lets an unpaid member's token
    // lapse. The attestor account's relayed re-proof is gated by identity before it is sent.
    // One generic reason to the client (no KYC or payment oracle); the detail goes to the log.
    if (hasMemberReprove(op.callData) && !(config.attestor !== null && isAddressEqual(op.sender, config.attestor.account))) {
      const verdict = deps.kyc ? await deps.kyc.check(op.sender) : 'kyc_check_unconfigured';
      const payment = deps.kyc?.payment ? await deps.kyc.payment(op.sender) : 'unknown';
      if (verdict !== 'verified' || payment !== 'paid') {
        log('info', 'sponsor.reprove_refused', { sender: op.sender, verdict, payment });
        refuse('reprove_refused', op.sender);
      }
    }

    const pmVerificationGas = pmVerificationGasFor(mint);
    const maxCost = maxCostWei(op, pmVerificationGas, config.pmPostOpGas);
    // The attestor account has its own service cap (sized for a mint) under a fee ceiling;
    // the on-chain maxCostPerOp still bounds every op.
    const att = config.attestor && isAddressEqual(op.sender, config.attestor.account) ? config.attestor : null;
    if (att && op.maxFeePerGas > att.maxFeePerGasWei) refuse('fee_above_attestor_ceiling', op.sender);
    // A relayed member mint (or re-proof) costs what the member's own would: the member cap.
    const service = att && !mint ? att.maxCostPerOpWei : config.maxCostPerOpWei;
    const cap = service < state.maxCostPerOp ? service : state.maxCostPerOp;
    if (maxCost === 0n) refuse('zero_cost_op', op.sender);
    if (maxCost > cap) refuse('cost_above_cap', op.sender);
    if (state.deposit < config.depositFloorWei + maxCost) {
      log('error', 'sponsor.deposit_below_floor', { deposit: state.deposit.toString() });
      refuse('deposit_below_floor', op.sender);
    }
    return { op, maxCost, pmVerificationGas };
  }

  /**
   * validUntil / validAfter are checked against block.timestamp, so the window is built from the
   * chain's latest block time, never the host clock (a chain whose time differs from the host's
   * would otherwise reject every sponsorship with AA32).
   */
  async function window(): Promise<Hex> {
    let t: bigint;
    try {
      t = await chain.latestTimestamp();
    } catch (e) {
      log('error', 'sponsor.chain_unavailable', chainErrorFields('latestTimestamp', e));
      throw new SponsorError(ERR_REFUSED, 'chain_unavailable');
    }
    if (config.maxChainClockDriftSec !== null) {
      const host = BigInt(Math.floor(now() / 1000));
      const drift = t > host ? t - host : host - t;
      if (drift > BigInt(config.maxChainClockDriftSec)) {
        log('error', 'sponsor.chain_clock_drift', { driftSec: drift.toString() });
        throw new SponsorError(ERR_REFUSED, 'chain_clock_drift');
      }
    }
    const after = t > 60n ? t - 60n : 0n;
    return validityWindow(t + BigInt(config.validitySec), after);
  }

  function result(data: Hex, pmVerificationGas: bigint, isFinal?: boolean): PaymasterResult {
    return {
      paymaster: getAddress(config.paymaster),
      paymasterData: data,
      paymasterVerificationGasLimit: `0x${pmVerificationGas.toString(16)}`,
      paymasterPostOpGasLimit: `0x${config.pmPostOpGas.toString(16)}`,
      ...(isFinal === undefined ? {} : { isFinal }),
    };
  }

  /**
   * Simulate a mint op's execution phase with the op's callGasLimit: a deployed sender as the
   * EntryPoint's call into it; a first-op deploy as each execute/executeBatch call made FROM the
   * sender (msg.sender is the same). Any revert, or no answer, refuses.
   */
  async function simulateMint(op: RpcUserOp): Promise<void> {
    const runs: { from: Address; to: Address; data: Hex; gas: bigint; value?: bigint }[] = [];
    if (op.factory === null) {
      runs.push({ from: config.entryPoint, to: op.sender, data: op.callData, gas: op.callGasLimit });
    } else {
      const d = decodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, data: op.callData });
      if (d.functionName === 'execute') {
        runs.push({ from: op.sender, to: d.args[0], value: d.args[1], data: d.args[2], gas: firstOpInnerGas(op.callGasLimit) });
      } else {
        d.args[0].forEach((to, i) => runs.push({ from: op.sender, to, value: d.args[1][i] ?? 0n, data: d.args[2][i] ?? '0x', gas: firstOpInnerGas(op.callGasLimit) }));
      }
    }
    for (const r of runs) {
      let v: 'ok' | 'revert';
      try {
        v = await chain.simulate(r);
      } catch (e) {
        log('error', 'sponsor.mint_simulation_unavailable', { sender: op.sender, ...chainErrorFields('simulate', e) });
        refuse('mint_simulation_unavailable', op.sender);
      }
      if (v === 'revert') refuse('mint_would_revert', op.sender);
    }
  }

  /**
   * The hourly bucket a signed request is counted in. An account named in a rule's `senders` (a
   * service account) and the attestor account are counted per account AND source address, with
   * the rule's own limitPerHour when it sets one; every other account is counted per account.
   */
  function accountBucket(sender: Address, clientIp: string): [string, string, { limit: number; windowSec: number }] {
    const attestor = config.attestor && isAddressEqual(sender, config.attestor.account) ? config.attestor : null;
    const named = senderLimitPerHour(config.allowRules, sender);
    const limit = attestor ? attestor.limitPerHour : (named.limitPerHour ?? config.accountLimitPerHour);
    const rule = { limit, windowSec: 3600 };
    return named.named || attestor
      ? ['account-src', `${sender.toLowerCase()}|${clientIp}`, rule]
      : ['account', sender.toLowerCase(), rule];
  }

  /** ERC-7677 stub: the real layout and length with a zero signature, for gas estimation. */
  async function stub(params: unknown, clientIp: string): Promise<PaymasterResult> {
    const { pmVerificationGas } = await precheck(params, clientIp);
    return result(paymasterData(await window(), key.publicKey, new Uint8Array(MLDSA65_SIG_BYTES)), pmVerificationGas, false);
  }

  async function sign(params: unknown, clientIp: string): Promise<PaymasterResult> {
    const { op, maxCost, pmVerificationGas } = await precheck(params, clientIp);
    const acct = await hitRate(
      redis,
      ...accountBucket(op.sender, clientIp),
      { baseSec: config.backoffBaseSec, maxSec: config.backoffMaxSec },
      now(),
    );
    if (!acct.ok) {
      log('warn', 'sponsor.rate_limited', { bucket: 'account', sender: op.sender, reason: acct.reason });
      throw new SponsorError(ERR_RATE_LIMITED, acct.reason, acct.retryAfterSec);
    }
    // STARK-SOAK F5: every sponsored op fits one bundle and one block.
    const opGas = op.verificationGasLimit + op.callGasLimit + op.preVerificationGas + pmVerificationGas + config.pmPostOpGas;
    if (opGas > config.maxOpGas) refuse('op_gas_above_cap', op.sender);
    // STARK-SOAK F4: a mint whose execution phase reverts would still be paid by the paymaster.
    // PQ-SEND: the same for a member's WorkMarket join/withdraw (offer full, past deadline,
    // wrong bond or nothing to withdraw would revert after the paymaster paid).
    if (hasMemberMint(op.callData) || usesMemberRule(config.allowRules, op.sender, op.callData, op.factory !== null)) {
      await simulateMint(op);
    }
    const budget = await reserveBudget(redis, maxCost, config.dailyBudgetWei, now());
    if (!budget.ok) refuse(budget.reason, op.sender);
    try {
      const win = await window();
      const prefix = signedPrefix(paymasterHead(config.paymaster, pmVerificationGas, config.pmPostOpGas), win);
      const placeholder = `${prefix}${'00'.repeat(MLDSA65_PK_BYTES + MLDSA65_SIG_BYTES)}` as Hex;
      const packed = packUserOp(op, placeholder);
      const digest = sponsorDigest(packed, config.chainId, config.paymaster);
      let onChain: Hex;
      try {
        onChain = await chain.sponsorDigest(packed);
      } catch (e) {
        log('error', 'sponsor.chain_unavailable', chainErrorFields('sponsorDigest', e));
        throw new SponsorError(ERR_REFUSED, 'chain_unavailable');
      }
      if (onChain.toLowerCase() !== digest.toLowerCase()) {
        log('error', 'sponsor.digest_mismatch', { sender: op.sender, digest });
        throw new SponsorError(ERR_REFUSED, 'digest_mismatch');
      }
      const sig = key.signDigest(hexToBytes(digest));
      log('info', 'sponsor.signed', {
        sender: op.sender,
        deploy: op.factory !== null,
        maxCost: maxCost.toString(),
        digest,
      });
      return result(paymasterData(win, key.publicKey, sig), pmVerificationGas);
    } catch (e) {
      await budget.reservation.release();
      if (e instanceof SponsorError) throw e;
      log('error', 'sponsor.sign_failed', { sender: op.sender });
      throw new SponsorError(ERR_INTERNAL, 'sign_failed');
    }
  }

  return { stub, sign, paymasterState };
}

export type Sponsor = ReturnType<typeof createSponsor>;
