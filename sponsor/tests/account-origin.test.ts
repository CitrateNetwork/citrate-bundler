import { describe, expect, it } from 'vitest';
import { getAddress, toHex, type Hex } from 'viem';

import {
  checkAccountOrigin,
  cloneRuntime,
  configHash,
  decodeCreateAccount,
  encodeCreateAccount,
  isCloneOf,
  MODE_HYBRID,
  parseCreationContext,
  predictAccount,
  type AccountCreation,
} from '../src/account-origin.js';
import { accountOf, creation, FACTORY, IMPL } from './helpers.js';

/** PQAccountGolden.t.sol `_cfg()` (citrate-chain contracts/test/aa/pq). */
function goldenCreation(): AccountCreation {
  const w = (b: string) => `0x${b.repeat(32)}` as Hex;
  return {
    cfg: {
      signers: [w('11'), w('22')],
      signerCosigners: [getAddress('0x000000000000000000000000000000000000c051'), getAddress('0x000000000000000000000000000000000000c052')],
      threshold: 2,
      mode: MODE_HYBRID,
      guardians: [w('33'), w('44')],
      guardianCosigners: [getAddress('0x0000000000000000000000000000000000006a01'), getAddress('0x0000000000000000000000000000000000006a02')],
      guardianThreshold: 2,
      recoveryDelay: 14 * 24 * 3600,
    },
    userSalt: toHex(1, { size: 32 }),
  };
}

describe('PQAccount factory address (goldens shared with the contracts)', () => {
  it('configHash equals GOLDEN_CONFIG_HASH', () => {
    expect(configHash(goldenCreation().cfg)).toBe('0x99815600fe3815718a957b2c2ca12d8af08ef684cc9322a4c152cb2540975c8b');
  });

  it('getAddress equals GOLDEN_ADDRESS (LibClone CREATE2 of the 44-byte clone)', () => {
    const a = predictAccount(
      getAddress('0xFac7000000000000000000000000000000000001'),
      getAddress('0x1111111111111111111111111111111111111111'),
      goldenCreation(),
    );
    expect(a).toBe(getAddress('0x5aD411c52aF440461aDC66C13078aFb6801Ba843'));
  });

  it('the clone runtime is 44 bytes with the implementation at bytes 11..31', () => {
    const r = cloneRuntime(IMPL);
    expect((r.length - 2) / 2).toBe(44);
    expect(r.slice(2 + 22, 2 + 62)).toBe(IMPL.slice(2).toLowerCase());
  });
});

describe('createAccount factoryData', () => {
  it('round-trips and refuses trailing bytes or another selector', () => {
    const c = creation(3);
    const fd = encodeCreateAccount(c);
    expect(decodeCreateAccount(fd)?.userSalt).toBe(c.userSalt);
    expect(decodeCreateAccount(`${fd}00` as Hex)).toBeNull();
    expect(decodeCreateAccount(`0xdeadbeef${fd.slice(10)}` as Hex)).toBeNull();
    expect(decodeCreateAccount('0x')).toBeNull();
  });

  it('parses the ERC-7677 context only in its exact shape', () => {
    const fd = encodeCreateAccount(creation(4));
    expect(parseCreationContext({ pqAccount: { factoryData: fd } })?.userSalt).toBe(creation(4).userSalt);
    expect(parseCreationContext({ pqAccount: { factoryData: 'zz' } })).toBeNull();
    expect(parseCreationContext({ factoryData: fd })).toBeNull();
    expect(parseCreationContext(null)).toBeNull();
  });
});

describe('isCloneOf', () => {
  it('accepts the exact runtime and zero padding only', () => {
    const r = cloneRuntime(IMPL);
    expect(isCloneOf(r, IMPL)).toBe(true);
    expect(isCloneOf(`${r}0000` as Hex, IMPL)).toBe(true);
    expect(isCloneOf(`${r}01` as Hex, IMPL)).toBe(false);
    expect(isCloneOf(cloneRuntime(FACTORY), IMPL)).toBe(false);
    expect(isCloneOf('0x', IMPL)).toBe(false);
  });
});

describe('checkAccountOrigin', () => {
  const code = new Map<string, Hex>();
  const deps = { factory: FACTORY, implementation: IMPL, getCode: async (a: string) => code.get(a.toLowerCase()) ?? ('0x' as Hex) };

  it('accepts the op that deploys the predicted account through the block-0 factory', async () => {
    const c = creation(5);
    expect(await checkAccountOrigin(deps, { sender: accountOf(c), factory: FACTORY, factoryData: encodeCreateAccount(c) }, null)).toBeNull();
  });

  it('refuses another factory, another call, or a sender that is not the CREATE2 address', async () => {
    const c = creation(6);
    const fd = encodeCreateAccount(c);
    const other = getAddress('0x00000000000000000000000000000000000000f1');
    expect(await checkAccountOrigin(deps, { sender: accountOf(c), factory: other, factoryData: fd }, null)).toBe('factory_not_block0');
    expect(await checkAccountOrigin(deps, { sender: accountOf(c), factory: FACTORY, factoryData: '0x12345678' }, null)).toBe(
      'factory_data_not_create_account',
    );
    expect(await checkAccountOrigin(deps, { sender: accountOf(creation(7)), factory: FACTORY, factoryData: fd }, null)).toBe(
      'sender_not_factory_address',
    );
  });

  it('refuses a deploy op for an account that already has code', async () => {
    const c = creation(8);
    code.set(accountOf(c).toLowerCase(), cloneRuntime(IMPL));
    expect(await checkAccountOrigin(deps, { sender: accountOf(c), factory: FACTORY, factoryData: encodeCreateAccount(c) }, null)).toBe(
      'account_already_deployed',
    );
  });

  it('a deployed account needs its creation in the context, the right address and clone code', async () => {
    const c = creation(9);
    const a = accountOf(c);
    const op = { sender: a, factory: null, factoryData: '0x' as Hex };
    expect(await checkAccountOrigin(deps, op, null)).toBe('account_creation_required');
    expect(await checkAccountOrigin(deps, op, c)).toBe('account_not_deployed');
    code.set(a.toLowerCase(), cloneRuntime(FACTORY));
    expect(await checkAccountOrigin(deps, op, c)).toBe('account_not_a_factory_clone');
    code.set(a.toLowerCase(), cloneRuntime(IMPL));
    expect(await checkAccountOrigin(deps, op, c)).toBeNull();
    expect(await checkAccountOrigin(deps, op, creation(10))).toBe('sender_not_factory_address');
  });

  it('an EOA or any other contract is never a sponsorable sender', async () => {
    const eoa = getAddress('0x00000000000000000000000000000000000000e0');
    expect(await checkAccountOrigin(deps, { sender: eoa, factory: null, factoryData: '0x' }, creation(11))).toBe(
      'sender_not_factory_address',
    );
  });
});

describe('selectors (cast sig, citrate-chain ABI)', () => {
  it('createAccount, execute and executeBatch match the contracts', async () => {
    const { PQ_ACCOUNT_EXEC_ABI } = await import('../src/calldata-policy.js');
    const { toFunctionSelector } = await import('viem');
    expect(encodeCreateAccount(creation(1)).slice(0, 10)).toBe('0x4e81f650');
    expect(toFunctionSelector(PQ_ACCOUNT_EXEC_ABI[0])).toBe('0xb61d27f6');
    expect(toFunctionSelector(PQ_ACCOUNT_EXEC_ABI[1])).toBe('0x47e1da2a');
  });
});
