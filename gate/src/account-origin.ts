/**
 * "Is this sender a PQAccount the block-0 PQAccountFactory created?" (sponsorship policy rule 1).
 *
 * Source of truth: citrate-chain contracts/src/aa/pq/PQAccountFactory.sol + PQAccount.sol
 * (ADR_PQ_ACCOUNTS 3.3 / 13.1). The factory deploys Solady LibClone minimal proxies of ONE
 * immutable implementation by CREATE2 with
 *   salt = keccak256(abi.encodePacked(configHash(cfg), userSalt)),
 * so an address is a pure function of (factory, implementation, config, userSalt). Two proofs
 * are accepted, both offline except for one eth_getCode:
 *
 * - deploy op: `factory == FACTORY`, `factoryData == createAccount(cfg, userSalt)`, and
 *   CREATE2(FACTORY, salt, initCodeHash(IMPL)) == sender (the op deploys exactly that clone);
 * - deployed account: the caller names the account's creation (cfg, userSalt) in the ERC-7677
 *   context, the same CREATE2 address equals sender, and the code at sender is the 44-byte
 *   clone runtime of IMPL (only the factory can have put code at its CREATE2 address).
 *
 * Goldens: PQAccountGolden.t.sol (GOLDEN_CONFIG_HASH, GOLDEN_ADDRESS) are asserted in
 * tests/account-origin.test.ts, so this file cannot drift from the contracts silently.
 */
import {
  concat,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionData,
  encodePacked,
  getAddress,
  getContractAddress,
  isAddressEqual,
  keccak256,
  toBytes,
  type Address,
  type Hex,
} from 'viem';

export const MODE_PQ_ONLY = 0;
export const MODE_HYBRID = 1;

export const CONFIG_V2_COMPONENTS = [
  { name: 'signers', type: 'bytes32[]' },
  { name: 'signerCosigners', type: 'address[]' },
  { name: 'threshold', type: 'uint8' },
  { name: 'mode', type: 'uint8' },
  { name: 'guardians', type: 'bytes32[]' },
  { name: 'guardianCosigners', type: 'address[]' },
  { name: 'guardianThreshold', type: 'uint8' },
  { name: 'recoveryDelay', type: 'uint32' },
] as const;

export const FACTORY_ABI = [
  {
    type: 'function',
    name: 'createAccount',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'cfg', type: 'tuple', components: CONFIG_V2_COMPONENTS },
      { name: 'userSalt', type: 'bytes32' },
    ],
    outputs: [{ name: 'account', type: 'address' }],
  },
] as const;

export interface PqConfigV2 {
  signers: readonly Hex[];
  signerCosigners: readonly Address[];
  threshold: number;
  mode: number;
  guardians: readonly Hex[];
  guardianCosigners: readonly Address[];
  guardianThreshold: number;
  recoveryDelay: number;
}

export interface AccountCreation {
  cfg: PqConfigV2;
  userSalt: Hex;
}

/** PQAccount.CONFIG_TAG */
export const CONFIG_TAG: Hex = keccak256(toBytes('citrate.pq-account.config.v1'));

/** PQAccount.configHash(cfg) */
export function configHash(cfg: PqConfigV2): Hex {
  return keccak256(
    encodeAbiParameters(
      [
        { type: 'bytes32' },
        { type: 'bytes32[]' },
        { type: 'address[]' },
        { type: 'uint8' },
        { type: 'uint8' },
        { type: 'bytes32[]' },
        { type: 'address[]' },
        { type: 'uint8' },
        { type: 'uint32' },
      ],
      [
        CONFIG_TAG,
        cfg.signers,
        cfg.signerCosigners.map((a) => getAddress(a)),
        cfg.threshold,
        cfg.mode,
        cfg.guardians,
        cfg.guardianCosigners.map((a) => getAddress(a)),
        cfg.guardianThreshold,
        cfg.recoveryDelay,
      ],
    ),
  );
}

/** Solady LibClone minimal proxy: creation 602c3d8160093d39f3 + the 44-byte runtime. */
export function cloneRuntime(implementation: Address): Hex {
  return concat(['0x3d3d3d3d363d3d37363d73', getAddress(implementation), '0x5af43d3d93803e602a57fd5bf3']).toLowerCase() as Hex;
}

export function cloneInitCodeHash(implementation: Address): Hex {
  return keccak256(concat(['0x602c3d8160093d39f3', cloneRuntime(implementation)]));
}

/** PQAccountFactory.getAddress(cfg, userSalt), offline. */
export function predictAccount(factory: Address, implementation: Address, c: AccountCreation): Address {
  const salt = keccak256(encodePacked(['bytes32', 'bytes32'], [configHash(c.cfg), c.userSalt]));
  return getContractAddress({
    opcode: 'CREATE2',
    from: getAddress(factory),
    salt: toBytes(salt),
    bytecodeHash: cloneInitCodeHash(implementation),
  });
}

/** Decode `createAccount(cfg, userSalt)` factoryData; null when it is anything else. */
export function decodeCreateAccount(factoryData: Hex): AccountCreation | null {
  try {
    const d = decodeFunctionData({ abi: FACTORY_ABI, data: factoryData });
    if (d.functionName !== 'createAccount') return null;
    const [cfg, userSalt] = d.args;
    const c: AccountCreation = { cfg: cfg as PqConfigV2, userSalt };
    // Canonical encoding only: no trailing bytes, nothing a second decoder could read differently.
    if (encodeCreateAccount(c).toLowerCase() !== factoryData.toLowerCase()) return null;
    return c;
  } catch {
    return null;
  }
}

export function encodeCreateAccount(c: AccountCreation): Hex {
  return encodeFunctionData({ abi: FACTORY_ABI, functionName: 'createAccount', args: [c.cfg as never, c.userSalt] });
}

/**
 * True when `code` (eth_getCode) is the clone runtime of `implementation`. The Citrate node may
 * return the code zero-padded, so trailing zero bytes after the 44 bytes are accepted and
 * nothing else is.
 */
export function isCloneOf(code: Hex, implementation: Address): boolean {
  const want = cloneRuntime(implementation).slice(2);
  const got = code.toLowerCase().replace(/^0x/, '');
  if (!got.startsWith(want)) return false;
  return /^0*$/.test(got.slice(want.length));
}

export type OriginRefusal =
  | 'factory_not_block0'
  | 'factory_data_not_create_account'
  | 'sender_not_factory_address'
  | 'account_already_deployed'
  | 'account_not_deployed'
  | 'account_not_a_factory_clone'
  | 'account_creation_required';

export interface OriginDeps {
  factory: Address;
  implementation: Address;
  getCode(address: Address): Promise<Hex>;
}

/**
 * Null when `sender` is (or this op deploys) a block-0-factory PQAccount; else the refusal.
 * `creation` is the ERC-7677 context's account creation, required only for a deployed account.
 */
export async function checkAccountOrigin(
  deps: OriginDeps,
  op: { sender: Address; factory: Address | null; factoryData: Hex },
  creation: AccountCreation | null,
): Promise<OriginRefusal | null> {
  if (op.factory !== null) {
    if (!isAddressEqual(op.factory, deps.factory)) return 'factory_not_block0';
    const c = decodeCreateAccount(op.factoryData);
    if (!c) return 'factory_data_not_create_account';
    if (!isAddressEqual(predictAccount(deps.factory, deps.implementation, c), op.sender)) {
      return 'sender_not_factory_address';
    }
    const code = await deps.getCode(op.sender);
    if (!/^0x0*$/.test(code)) return 'account_already_deployed';
    return null;
  }
  if (!creation) return 'account_creation_required';
  if (!isAddressEqual(predictAccount(deps.factory, deps.implementation, creation), op.sender)) {
    return 'sender_not_factory_address';
  }
  const code = await deps.getCode(op.sender);
  if (/^0x0*$/.test(code)) return 'account_not_deployed';
  if (!isCloneOf(code, deps.implementation)) return 'account_not_a_factory_clone';
  return null;
}

/** Parse the ERC-7677 context member `pqAccount: { factoryData }` (the account's createAccount call). */
export function parseCreationContext(context: unknown): AccountCreation | null {
  if (typeof context !== 'object' || context === null) return null;
  const pq = (context as Record<string, unknown>).pqAccount;
  if (typeof pq !== 'object' || pq === null) return null;
  const fd = (pq as Record<string, unknown>).factoryData;
  if (typeof fd !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(fd) || fd.length > 2 + 2 * 16384) return null;
  return decodeCreateAccount(fd as Hex);
}
