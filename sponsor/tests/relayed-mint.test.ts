/**
 * MEMBER-TOKEN-064 (0.6.4, owner 2026-12-20: the member token is made with no member action once
 * ID verification completes). MemberSBTv2.mint is permissionless and the STARK proof binds `to`,
 * so identity's attestor PQAccount relays the member's mint: execute(MemberSBTv2, 0, mint(to, ...))
 * with `to` = the member's own PQAccount. The sponsor:
 *  - asks identity's KYC verdict for each RECIPIENT of a relayed mint (never for the attestor);
 *  - refuses a relayed mint to the attestor itself, and keeps refusing a non-attestor sender's
 *    mint to anyone but itself;
 *  - prices a relayed mint with the member cap (a mint costs what it costs), not the attestor's
 *    small service cap;
 *  - treats a wrapped reprove as large only once the next block is at or above the chain's
 *    activation height (SPONSOR_REPROVE_ACTIVATION_HEIGHT; citrate-chain tx_size).
 * Test keys and addresses only.
 */
import { describe, expect, it } from 'vitest';
import { encodeFunctionData, getAddress, toHex, type Address, type Hex } from 'viem';

import { encodeCreateAccount } from '../src/account-origin.js';
import { PQ_ACCOUNT_EXEC_ABI } from '../src/calldata-policy.js';
import { loadConfig } from '../src/config.js';
import type { KycChecker, KycVerdict } from '../src/kyc-check.js';
import { createLogger } from '../src/log.js';
import { createSponsor, isMintCall, largeMembershipSelectors, REPROVE_SELECTOR, SponsorError } from '../src/sponsor.js';
import { accountOf, baseEnv, CHAIN_ID, creation, ENTRY_POINT, FakeChain, MEMBER_SBT, MINT_SELECTOR, memRedis, rpcOp, testKey } from './helpers.js';

const T0 = Date.UTC(2026, 11, 20, 8, 0, 0);
const CID = toHex(CHAIN_ID);
const GWEI = 1_000_000_000n;

/** A checker answering from a map, recording who was asked. */
function mapChecker(verdicts: Map<string, KycVerdict>, asked: string[]): KycChecker {
  return {
    async check(account: Address) {
      asked.push(getAddress(account));
      return verdicts.get(getAddress(account)) ?? 'kyc_no_identity';
    },
  };
}

const mintTo = (to: Address): Hex =>
  encodeFunctionData({
    abi: PQ_ACCOUNT_EXEC_ABI,
    functionName: 'execute',
    args: [MEMBER_SBT, 0n, `${MINT_SELECTOR}${to.slice(2).toLowerCase().padStart(64, '0')}${'00'.repeat(64)}` as Hex],
  });

function setup(verdicts: Map<string, KycVerdict>, over: Record<string, string> = {}) {
  const key = testKey();
  const chain = new FakeChain(key);
  const att = creation(7);
  const attestor = chain.deploy(att);
  const env = baseEnv({
    SPONSOR_ALLOW_RULES: JSON.stringify([{ name: 'membership-mint', target: MEMBER_SBT, selectors: [MINT_SELECTOR] }]),
    SPONSOR_MINT_CONTRACT: MEMBER_SBT,
    SPONSOR_ATTESTOR_ACCOUNT: attestor,
    SPONSOR_ATTESTOR_MAX_FEE_PER_GAS_WEI: GWEI.toString(),
    // the attestor's service cap: enough for its own small ops, far too small for a STARK mint
    SPONSOR_ATTESTOR_MAX_COST_PER_OP_WEI: (5_000_000n * GWEI).toString(),
    ...over,
  });
  const config = loadConfig(env);
  const asked: string[] = [];
  const lines: string[] = [];
  const sponsor = createSponsor({ kyc: mapChecker(verdicts, asked), config, key, chain, redis: memRedis(), log: createLogger((l) => lines.push(l)), now: () => T0 });
  const relayOp = (to: Address, callGas = '0x16e360') =>
    rpcOp({ sender: attestor, factory: undefined, factoryData: undefined, nonce: '0x1', callGasLimit: callGas, callData: mintTo(to) });
  const ctx = { pqAccount: { factoryData: encodeCreateAccount(att) } };
  return { sponsor, attestor, asked, lines, relayOp, ctx, config };
}

async function reason(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof SponsorError) return e.reason;
    throw e;
  }
  return 'ok';
}

describe('a member mint relayed by the attestor account', () => {
  it('is sponsored when the RECIPIENT is a verified member; identity is asked about the recipient only', async () => {
    const member = accountOf(creation(3));
    const { sponsor, asked, relayOp, ctx, attestor } = setup(new Map([[member, 'verified']]));
    expect(await reason(sponsor.sign([relayOp(member), ENTRY_POINT, CID, ctx], '203.0.113.7'))).toBe('ok');
    expect(asked).toEqual([member]);
    expect(asked).not.toContain(getAddress(attestor));
  });

  it('is refused with the one generic reason when the recipient is not verified', async () => {
    const member = accountOf(creation(3));
    for (const v of ['kyc_expired', 'kyc_not_verified', 'no_person', 'kyc_no_identity', 'kyc_unavailable'] as const) {
      const { sponsor, relayOp, ctx, lines } = setup(new Map([[member, v]]));
      expect(await reason(sponsor.sign([relayOp(member), ENTRY_POINT, CID, ctx], '203.0.113.7'))).toBe('kyc_refused');
      expect(await reason(sponsor.stub([relayOp(member), ENTRY_POINT, CID, ctx], '203.0.113.7'))).toBe('kyc_refused');
      expect(lines.join()).toMatch(new RegExp(v));
    }
  });

  it('never mints to the attestor itself', async () => {
    const { sponsor, relayOp, ctx, attestor, asked } = setup(new Map());
    expect(await reason(sponsor.sign([relayOp(attestor as Address), ENTRY_POINT, CID, ctx], '203.0.113.7'))).toBe('mint_recipient_not_member');
    expect(asked).toHaveLength(0);
  });

  it('is priced with the member cap, not the attestor service cap', async () => {
    const member = accountOf(creation(3));
    // 6M call gas at 1 gwei is above the attestor's 5M-gwei service cap and under the member cap
    const { sponsor, relayOp, ctx } = setup(new Map([[member, 'verified']]));
    expect(await reason(sponsor.sign([relayOp(member, toHex(6_000_000n)), ENTRY_POINT, CID, ctx], '203.0.113.7'))).toBe('ok');
    // the same gas on a non-mint attestor op is still held to the attestor cap
    const { sponsor: s2, attestor, ctx: c2 } = setup(new Map(), {
      SPONSOR_ALLOW_RULES: JSON.stringify([{ name: 'self', target: 'self', selectors: ['0x7353a2b1'] }]),
      SPONSOR_KYC_STATUS_URL: '',
      SPONSOR_KYC_STATUS_SECRET_FILE: '',
    });
    const rotate = encodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, functionName: 'execute', args: [attestor as Address, 0n, '0x7353a2b1' as Hex] });
    const op = rpcOp({ sender: attestor, factory: undefined, factoryData: undefined, nonce: '0x1', callGasLimit: toHex(6_000_000n), callData: rotate });
    expect(await reason(s2.sign([op, ENTRY_POINT, CID, c2], '203.0.113.7'))).toBe('cost_above_cap');
  });

  it('a non-attestor sender still mints only to itself (unchanged)', async () => {
    const member = accountOf(creation());
    const other = accountOf(creation(9));
    const { sponsor } = setup(new Map([[member, 'verified'], [other, 'verified']]));
    const op = rpcOp({ callData: mintTo(other), callGasLimit: '0x30d40' });
    expect(await reason(sponsor.sign([op, ENTRY_POINT, CID, {}], '203.0.113.7'))).toBe('mint_recipient_not_sender');
  });
});

describe('the re-proof is large only from the chain activation height (SPONSOR_REPROVE_ACTIVATION_HEIGHT)', () => {
  const H = 2_400_000n;
  const reproveCall = (proofBytes: number, dest: Address = MEMBER_SBT, value = 0n): Hex =>
    encodeFunctionData({
      abi: PQ_ACCOUNT_EXEC_ABI,
      functionName: 'execute',
      args: [dest, value, `${REPROVE_SELECTOR}${'00'.repeat(32)}${'ab'.repeat(proofBytes)}` as Hex],
    });
  const reprove = reproveCall(64);
  const REPROVE_RULES = JSON.stringify([
    { name: 'membership-mint', target: MEMBER_SBT, selectors: [MINT_SELECTOR] },
    { name: 'membership-reprove', target: MEMBER_SBT, selectors: [REPROVE_SELECTOR] },
  ]);
  /** A relayed STARK-sized re-proof (over the 16 KiB field cap) from the attestor account. */
  function reproveSetup(tip: bigint | null, height: string | null = H.toString()) {
    const key = testKey();
    const chain = new FakeChain(key);
    chain.tip = tip;
    const att = creation(7);
    const attestor = chain.deploy(att);
    const config = loadConfig(
      baseEnv({
        SPONSOR_ALLOW_RULES: REPROVE_RULES,
        SPONSOR_MINT_CONTRACT: MEMBER_SBT,
        SPONSOR_ATTESTOR_ACCOUNT: attestor,
        SPONSOR_ATTESTOR_MAX_FEE_PER_GAS_WEI: GWEI.toString(),
        SPONSOR_ATTESTOR_MAX_COST_PER_OP_WEI: (5_000_000n * GWEI).toString(),
        ...(height === null ? {} : { SPONSOR_REPROVE_ACTIVATION_HEIGHT: height }),
      }),
    );
    const sponsor = createSponsor({ kyc: mapChecker(new Map(), []), config, key, chain, redis: memRedis(), log: createLogger(() => {}), now: () => T0 });
    const op = (callData: Hex) =>
      rpcOp({ sender: attestor, factory: undefined, factoryData: undefined, nonce: '0x1', callGasLimit: '0x16e360', callData });
    const ctx = { pqAccount: { factoryData: encodeCreateAccount(att) } };
    return { sponsor, chain, op, ctx, config };
  }

  it('selector is reprove(uint256,(bytes,bytes,bytes))', () => {
    expect(REPROVE_SELECTOR).toBe('0xc2f397d9');
  });

  it('parses the height; unset = never; the old switch and bad values refuse to start', () => {
    expect(loadConfig(baseEnv()).reproveActivationHeight).toBeNull();
    expect(loadConfig(baseEnv({ SPONSOR_REPROVE_ACTIVATION_HEIGHT: '2400000' })).reproveActivationHeight).toBe(H);
    for (const bad of ['0', '-1', '1.5', 'soon', '0x1b7740']) {
      expect(() => loadConfig(baseEnv({ SPONSOR_REPROVE_ACTIVATION_HEIGHT: bad })), bad).toThrow(/SPONSOR_REPROVE_ACTIVATION_HEIGHT/);
    }
    for (const old of ['true', 'false']) {
      expect(() => loadConfig(baseEnv({ SPONSOR_LARGE_REPROVE: old }))).toThrow(/SPONSOR_LARGE_REPROVE is replaced/);
    }
  });

  it('the selector lists: the mint always, the re-proof only when the rule is active', () => {
    expect(isMintCall(reprove, MEMBER_SBT, largeMembershipSelectors(false))).toBe(false);
    expect(isMintCall(mintTo(MEMBER_SBT), MEMBER_SBT, largeMembershipSelectors(false))).toBe(true);
    expect(isMintCall(reprove, MEMBER_SBT, largeMembershipSelectors(true))).toBe(true);
    expect(isMintCall(reprove, getAddress('0x5b70000000000000000000000000000000000002'), largeMembershipSelectors(true))).toBe(false);
  });

  it('before the height a STARK-sized re-proof is refused as too large (the chain would refuse it)', async () => {
    // next block H - 1: below the height
    const { sponsor, op, ctx, chain } = reproveSetup(H - 2n);
    expect(await reason(sponsor.sign([op(reproveCall(600_000)), ENTRY_POINT, CID, ctx], '203.0.113.7'))).toBe('call_data_too_large');
    expect(chain.tipReads).toBe(1);
  });

  it('from the height (next block = H) the same re-proof passes the size rules', async () => {
    const { sponsor, op, ctx } = reproveSetup(H - 1n);
    expect(await reason(sponsor.sign([op(reproveCall(600_000)), ENTRY_POINT, CID, ctx], '203.0.113.7'))).toBe('ok');
    const later = reproveSetup(H + 10_000n);
    expect(await reason(later.sponsor.sign([later.op(reproveCall(600_000)), ENTRY_POINT, CID, later.ctx], '203.0.113.7'))).toBe('ok');
  });

  it('after the height a look-alike stays refused: another contract, or value', async () => {
    const { sponsor, op, ctx } = reproveSetup(H + 10n);
    const other = getAddress('0x5b70000000000000000000000000000000000002');
    expect(await reason(sponsor.sign([op(reproveCall(600_000, other)), ENTRY_POINT, CID, ctx], '203.0.113.7'))).toBe('call_data_too_large');
    expect(await reason(sponsor.sign([op(reproveCall(600_000, MEMBER_SBT, 1n)), ENTRY_POINT, CID, ctx], '203.0.113.7'))).toBe('call_data_too_large');
  });

  it('fails closed: no height configured, or the chain tip unreadable', async () => {
    const unset = reproveSetup(H + 10n, null);
    expect(await reason(unset.sponsor.sign([unset.op(reproveCall(600_000)), ENTRY_POINT, CID, unset.ctx], '203.0.113.7'))).toBe('call_data_too_large');
    expect(unset.chain.tipReads).toBe(0);
    const down = reproveSetup(null);
    expect(await reason(down.sponsor.sign([down.op(reproveCall(600_000)), ENTRY_POINT, CID, down.ctx], '203.0.113.7'))).toBe('call_data_too_large');
  });

  it('a mint is unaffected by the height setting', async () => {
    const member = accountOf(creation(3));
    const { sponsor, relayOp, ctx } = setup(new Map([[member, 'verified']]), { SPONSOR_REPROVE_ACTIVATION_HEIGHT: H.toString() });
    expect(await reason(sponsor.sign([relayOp(member), ENTRY_POINT, CID, ctx], '203.0.113.7'))).toBe('ok');
  });
});
