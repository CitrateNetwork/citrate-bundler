/**
 * The sponsorship decision (ERC-7677 `pm_getPaymasterStubData` / `pm_getPaymasterData` for the
 * TOK1B block-0 Tok1bVerifyingPaymaster). Order of checks, cheapest first, all fail closed:
 *
 *  1. entry point and chain id are ours;                       (-32602 otherwise)
 *  2. per-IP rate limit with exponential lockout;               (-32005)
 *  3. the op parses (v0.7 unpacked form);                       (-32602)
 *  4. the paymaster is live: not paused, its sponsorPkHash is our key, its entryPoint is ours;
 *  5. the sender is (or the op deploys) a block-0-factory PQAccount;
 *  6. every call is on the allow-list;
 *  7. maxCost <= min(service cap, on-chain maxCostPerOp), and the deposit stays >= floor + maxCost;
 *  -- the stub stops here (no signature, nothing spent) --
 *  8. per-account rate limit with exponential lockout;
 *  9. today's budget reserves maxCost (released on any later failure);
 * 10. the local sponsor digest equals the paymaster's own sponsorDigest(op) (eth_call);
 * 11. sign (ML-DSA-65, ctx citrate-paymaster/v1, verified locally) and return paymasterData.
 *
 * Logs carry the sender, the reason, maxCost and the digest; never key material.
 */
import { decodeFunctionData, getAddress, hexToBytes, isAddressEqual, type Address, type Hex } from 'viem';

import { checkAccountOrigin, isCloneOf, parseCreationContext } from './account-origin.js';
import { checkCalls, PQ_ACCOUNT_EXEC_ABI } from './calldata-policy.js';
import { type ChainReader, type PaymasterState } from './chain.js';
import { type SponsorConfig } from './config.js';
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
  MAX_MINT_CALL_DATA_BYTES,
  maxCostWei,
  packUserOp,
  parseRpcUserOp,
  paymasterHead,
  UserOpError,
  type RpcUserOp,
} from './userop.js';

/** MemberSBTv2.mint(address,(bytes,bytes,bytes),address) (citrate-chain#566 MINT ABI V2). */
export const MINT_V2_SELECTOR = '0x0c8e0e23';

/** True when `callData` is exactly execute(mint, 0, mint(...)) to the configured mint contract. */
export function isMintCall(callData: Hex, mint: Address | null): boolean {
  if (!mint) return false;
  try {
    const d = decodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, data: callData });
    if (d.functionName !== 'execute') return false;
    const [dest, value, data] = d.args;
    return isAddressEqual(dest, mint) && value === 0n && data.slice(0, 10).toLowerCase() === MINT_V2_SELECTOR;
  } catch {
    return false;
  }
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
}

export interface PaymasterResult {
  paymaster: Address;
  paymasterData: Hex;
  paymasterVerificationGasLimit: Hex;
  paymasterPostOpGasLimit: Hex;
  isFinal?: boolean;
}

export function createSponsor(deps: SponsorDeps) {
  const { config, key, chain, redis, log } = deps;
  const now = deps.now ?? Date.now;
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

  async function precheck(params: unknown, clientIp: string): Promise<{ op: RpcUserOp; maxCost: bigint }> {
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
    if ((op.callData.length - 2) / 2 > MAX_BYTES_FIELD && !isMintCall(op.callData, config.mintContract)) {
      refuse('call_data_too_large', op.sender);
    }

    let state: PaymasterState;
    try {
      state = await paymasterState();
    } catch {
      log('error', 'sponsor.chain_unavailable', {});
      throw new SponsorError(ERR_REFUSED, 'chain_unavailable');
    }
    if (state.paused) refuse('paymaster_paused');
    if (state.sponsorPkHash.toLowerCase() !== key.publicKeyHash.toLowerCase()) refuse('sponsor_key_mismatch');
    if (!isAddressEqual(state.entryPoint, config.entryPoint)) refuse('paymaster_entry_point_mismatch');

    const origin = await checkAccountOrigin(
      { factory: config.factory, implementation: config.implementation, getCode: (a) => chain.getCode(a) },
      op,
      parseCreationContext(context),
    );
    if (origin) refuse(origin, op.sender);
    const calls = await checkCalls(config.allowRules, op.sender, op.callData, op.factory !== null, isPqAccount);
    if (calls) refuse(calls, op.sender);

    const maxCost = maxCostWei(op, config.pmVerificationGas, config.pmPostOpGas);
    // The attestor account has its own service cap (sized for a mint) under a fee ceiling;
    // the on-chain maxCostPerOp still bounds every op.
    const att = config.attestor && isAddressEqual(op.sender, config.attestor.account) ? config.attestor : null;
    if (att && op.maxFeePerGas > att.maxFeePerGasWei) refuse('fee_above_attestor_ceiling', op.sender);
    const service = att ? att.maxCostPerOpWei : config.maxCostPerOpWei;
    const cap = service < state.maxCostPerOp ? service : state.maxCostPerOp;
    if (maxCost === 0n) refuse('zero_cost_op', op.sender);
    if (maxCost > cap) refuse('cost_above_cap', op.sender);
    if (state.deposit < config.depositFloorWei + maxCost) {
      log('error', 'sponsor.deposit_below_floor', { deposit: state.deposit.toString() });
      refuse('deposit_below_floor', op.sender);
    }
    return { op, maxCost };
  }

  function window(): Hex {
    const t = BigInt(Math.floor(now() / 1000));
    const after = t > 60n ? t - 60n : 0n;
    return validityWindow(t + BigInt(config.validitySec), after);
  }

  function result(data: Hex, isFinal?: boolean): PaymasterResult {
    return {
      paymaster: getAddress(config.paymaster),
      paymasterData: data,
      paymasterVerificationGasLimit: `0x${config.pmVerificationGas.toString(16)}`,
      paymasterPostOpGasLimit: `0x${config.pmPostOpGas.toString(16)}`,
      ...(isFinal === undefined ? {} : { isFinal }),
    };
  }

  /** ERC-7677 stub: the real layout and length with a zero signature, for gas estimation. */
  async function stub(params: unknown, clientIp: string): Promise<PaymasterResult> {
    await precheck(params, clientIp);
    return result(paymasterData(window(), key.publicKey, new Uint8Array(MLDSA65_SIG_BYTES)), false);
  }

  async function sign(params: unknown, clientIp: string): Promise<PaymasterResult> {
    const { op, maxCost } = await precheck(params, clientIp);
    const acct = await hitRate(
      redis,
      'account',
      op.sender.toLowerCase(),
      {
        limit:
          config.attestor && isAddressEqual(op.sender, config.attestor.account) ? config.attestor.limitPerHour : config.accountLimitPerHour,
        windowSec: 3600,
      },
      { baseSec: config.backoffBaseSec, maxSec: config.backoffMaxSec },
      now(),
    );
    if (!acct.ok) {
      log('warn', 'sponsor.rate_limited', { bucket: 'account', sender: op.sender, reason: acct.reason });
      throw new SponsorError(ERR_RATE_LIMITED, acct.reason, acct.retryAfterSec);
    }
    const budget = await reserveBudget(redis, maxCost, config.dailyBudgetWei, now());
    if (!budget.ok) refuse(budget.reason, op.sender);
    try {
      const win = window();
      const prefix = signedPrefix(paymasterHead(config.paymaster, config.pmVerificationGas, config.pmPostOpGas), win);
      const placeholder = `${prefix}${'00'.repeat(MLDSA65_PK_BYTES + MLDSA65_SIG_BYTES)}` as Hex;
      const packed = packUserOp(op, placeholder);
      const digest = sponsorDigest(packed, config.chainId, config.paymaster);
      let onChain: Hex;
      try {
        onChain = await chain.sponsorDigest(packed);
      } catch {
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
      return result(paymasterData(win, key.publicKey, sig));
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
