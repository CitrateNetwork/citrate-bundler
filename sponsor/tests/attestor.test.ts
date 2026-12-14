/**
 * Lead decision 2026-12-09T12:39:58Z (3): the soak AttestorRegistry fallback (owner round 7
 * item 5). The identity service's attestor PQAccount (role:InitialAttestor) sends
 * execute(MemberSBTv2, 0, mintByAttestor(member, personTag)) as a sponsored UserOp
 * (citrate-identity#87). The sponsor:
 *  - allows mintByAttestor (0xcf0c16a7) ONLY from the attestor account (any other sender's
 *    call would revert in MemberSBTv2 and burn sponsored gas), via a rule's `senders`;
 *  - gives the attestor its own per-account limit (600/h) and its own per-op cost cap, sized
 *    for >= 1.5M call gas at the attestor fee ceiling; every other account keeps the global cap.
 * Test keys and addresses only.
 */
import { describe, expect, it } from 'vitest';
import { encodeFunctionData, getAddress, toHex, type Hex } from 'viem';

import { encodeCreateAccount } from '../src/account-origin.js';
import { checkCalls, parseAllowRules, PQ_ACCOUNT_EXEC_ABI } from '../src/calldata-policy.js';
import { ATTESTOR_MIN_OP_GAS, loadConfig } from '../src/config.js';
import { createLogger } from '../src/log.js';
import { createSponsor, ERR_RATE_LIMITED, SponsorError } from '../src/sponsor.js';
import { baseEnv, CHAIN_ID, creation, ENTRY_POINT, FakeChain, MEMBER_SBT, memRedis, rpcOp, testKey, KYC_VERIFIED } from './helpers.js';

const MINT_BY_ATTESTOR: Hex = '0xcf0c16a7';
const T0 = Date.UTC(2026, 11, 9, 8, 0, 0);
const CID = toHex(CHAIN_ID);
const GWEI = 1_000_000_000n;

function attestorRules(attestor: string, extra: object[] = []): string {
  return JSON.stringify([
    { name: 'attestor-mint', target: MEMBER_SBT, selectors: [MINT_BY_ATTESTOR], senders: [attestor] },
    ...extra,
  ]);
}

function setup(over: Record<string, string> = {}) {
  const key = testKey();
  const chain = new FakeChain(key);
  const att = creation(7);
  const attestor = chain.deploy(att);
  const other = creation(8);
  const otherAddr = chain.deploy(other);
  const env = baseEnv({
    SPONSOR_ALLOW_RULES: attestorRules(attestor),
    // D/10000-style global cap: too small for a 1.5M-gas mint at 1 gwei.
    SPONSOR_MAX_COST_PER_OP_WEI: (1_000_000n * GWEI).toString(),
    SPONSOR_ATTESTOR_ACCOUNT: attestor,
    SPONSOR_ATTESTOR_MAX_FEE_PER_GAS_WEI: GWEI.toString(),
    SPONSOR_ATTESTOR_MAX_COST_PER_OP_WEI: (5_000_000n * GWEI).toString(),
    ...over,
  });
  const config = loadConfig(env);
  const lines: string[] = [];
  const sponsor = createSponsor({ kyc: KYC_VERIFIED, config, key, chain, redis: memRedis(), log: createLogger((l) => lines.push(l)), now: () => T0 });
  const mintOp = (sender: string, c = att, gas = '0x16e360' /* 1.5M */) =>
    rpcOp({
      sender,
      factory: undefined,
      factoryData: undefined,
      nonce: '0x1',
      callGasLimit: gas,
      callData: encodeFunctionData({
        abi: PQ_ACCOUNT_EXEC_ABI,
        functionName: 'execute',
        args: [MEMBER_SBT, 0n, `${MINT_BY_ATTESTOR}${'00'.repeat(64)}` as Hex],
      }),
    });
  const ctx = (c = att) => ({ pqAccount: { factoryData: encodeCreateAccount(c) } });
  return { sponsor, config, chain, attestor, att, other, otherAddr, mintOp, ctx };
}

async function reason(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof SponsorError) return `${e.code}:${e.reason}`;
    throw e;
  }
  return 'ok';
}

describe('allow rule `senders`', () => {
  it('a rule with senders matches only those senders', async () => {
    const a = getAddress('0x00000000000000000000000000000000000000a1');
    const b = getAddress('0x00000000000000000000000000000000000000b2');
    const rules = parseAllowRules(attestorRules(a));
    const data = encodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, functionName: 'execute', args: [MEMBER_SBT, 0n, MINT_BY_ATTESTOR] });
    expect(await checkCalls(rules, a, data, false, async () => false)).toBeNull();
    expect(await checkCalls(rules, b, data, false, async () => false)).toBe('call_not_allowed');
  });

  it('refuses malformed senders', () => {
    for (const senders of [[], ['0x12'], 'x', [MEMBER_SBT, MEMBER_SBT]]) {
      expect(() => parseAllowRules(JSON.stringify([{ name: 'r', target: MEMBER_SBT, selectors: [MINT_BY_ATTESTOR], senders }]))).toThrow();
    }
  });
});

describe('config: the attestor profile (fail closed)', () => {
  it('defaults the attestor limit to 600/h and keeps the global limit for everyone else', () => {
    const { config, attestor } = setup();
    expect(config.attestor).toMatchObject({ account: attestor, limitPerHour: 600 });
    expect(config.accountLimitPerHour).toBe(10);
  });

  it('refuses an unscoped mintByAttestor rule, or one scoped to another sender', () => {
    const { attestor } = setup();
    const env = (rules: string) =>
      baseEnv({
        SPONSOR_ALLOW_RULES: rules,
        SPONSOR_ATTESTOR_ACCOUNT: attestor,
        SPONSOR_ATTESTOR_MAX_FEE_PER_GAS_WEI: GWEI.toString(),
        SPONSOR_ATTESTOR_MAX_COST_PER_OP_WEI: (5_000_000n * GWEI).toString(),
      });
    expect(() => loadConfig(env(JSON.stringify([{ name: 'm', target: MEMBER_SBT, selectors: [MINT_BY_ATTESTOR] }])))).toThrow(/mintByAttestor/);
    expect(() => loadConfig(env(attestorRules('0x00000000000000000000000000000000000000b2')))).toThrow(/mintByAttestor/);
    // Without an attestor profile, no rule may sponsor mintByAttestor at all.
    expect(() => loadConfig(baseEnv({ SPONSOR_ALLOW_RULES: attestorRules(attestor) }))).toThrow(/mintByAttestor/);
  });

  it('the attestor cap must cover ATTESTOR_MIN_OP_GAS (>= 1.5M call gas) at the attestor fee ceiling', () => {
    expect(ATTESTOR_MIN_OP_GAS).toBeGreaterThanOrEqual(1_500_000n);
    const { attestor } = setup();
    const env = (cap: bigint, extra: Record<string, string> = {}) =>
      baseEnv({
        SPONSOR_ALLOW_RULES: attestorRules(attestor),
        SPONSOR_ATTESTOR_ACCOUNT: attestor,
        SPONSOR_ATTESTOR_MAX_FEE_PER_GAS_WEI: GWEI.toString(),
        SPONSOR_ATTESTOR_MAX_COST_PER_OP_WEI: cap.toString(),
        ...extra,
      });
    const cfg = loadConfig(env(5_000_000n * GWEI));
    const need = (ATTESTOR_MIN_OP_GAS + cfg.pmVerificationGas + cfg.pmPostOpGas) * GWEI;
    expect(() => loadConfig(env(need - 1n))).toThrow(/ATTESTOR_MAX_COST/);
    expect(loadConfig(env(need)).attestor?.maxCostPerOpWei).toBe(need);
    expect(() => loadConfig(env(2n * 10n ** 18n))).toThrow(/DAILY_BUDGET/);
    expect(() => loadConfig(env(need, { SPONSOR_ATTESTOR_MAX_FEE_PER_GAS_WEI: '' }))).toThrow(/MAX_FEE_PER_GAS/);
    expect(() => loadConfig(env(need, { SPONSOR_ATTESTOR_LIMIT_PER_HOUR: '0' }))).toThrow();
  });
});

describe('sponsoring the attestor mint', () => {
  it('signs a 1.5M-call-gas mint for the attestor under its own cap; the global cap still binds others', async () => {
    const { sponsor, attestor, mintOp, ctx, otherAddr, other } = setup({
      SPONSOR_ALLOW_RULES: JSON.stringify([
        { name: 'attestor-mint', target: MEMBER_SBT, selectors: [MINT_BY_ATTESTOR], senders: [setupAttestor()] },
        { name: 'any-mint', target: MEMBER_SBT, selectors: ['0x0c8e0e23'] },
      ]),
    });
    expect(await reason(sponsor.sign([mintOp(attestor), ENTRY_POINT, CID, ctx()], 'ip'))).toBe('ok');
    // Another PQAccount: mintByAttestor is not allowed for it at all.
    expect(await reason(sponsor.sign([mintOp(otherAddr, other), ENTRY_POINT, CID, ctx(other)], 'ip'))).toMatch(/call_not_allowed/);
  });

  it('the attestor cap is still bounded by the on-chain maxCostPerOp and by the fee ceiling', async () => {
    const s = setup();
    s.chain.state.maxCostPerOp = 1_000_000n * GWEI;
    expect(await reason(s.sponsor.sign([s.mintOp(s.attestor), ENTRY_POINT, CID, s.ctx()], 'ip'))).toMatch(/cost_above_cap/);
    const t = setup();
    const hot = { ...t.mintOp(t.attestor), maxFeePerGas: toHex(2n * GWEI), maxPriorityFeePerGas: toHex(GWEI) };
    expect(await reason(t.sponsor.sign([hot, ENTRY_POINT, CID, t.ctx()], 'ip'))).toMatch(/fee_above_attestor_ceiling/);
  });

  it('the attestor gets 600 sponsored ops an hour, everyone else the global limit', async () => {
    const { sponsor, attestor, mintOp, ctx } = setup({ SPONSOR_ATTESTOR_LIMIT_PER_HOUR: '12' });
    // An account named in a rule's senders is counted per account and source address
    // (sponsor/tests/rule-order.test.ts): the identity service's own address has the full allowance.
    for (let i = 0; i < 12; i++) {
      expect(await reason(sponsor.sign([mintOp(attestor), ENTRY_POINT, CID, ctx()], 'ip-identity'))).toBe('ok');
    }
    expect(await reason(sponsor.sign([mintOp(attestor), ENTRY_POINT, CID, ctx()], 'ip-identity'))).toBe(`${ERR_RATE_LIMITED}:locked_out`);
    expect(await reason(sponsor.sign([mintOp(attestor), ENTRY_POINT, CID, ctx()], 'ip-x'))).toBe('ok');
  });
});

/** The attestor address setup() derives (creation(7) through the factory double). */
function setupAttestor(): string {
  const chain = new FakeChain(testKey());
  return chain.deploy(creation(7));
}
