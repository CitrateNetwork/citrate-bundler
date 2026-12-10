/**
 * Devnet integration (build host only, test keys only). Runs when SPONSOR_IT_RPC is set, against
 * a Citrate devnet started from a TOK1B rehearsal genesis (citrate-chain#639 rehearsal path) whose
 * block 0 holds the EntryPoint, PQAccount + PQAccountFactory and the Tok1bVerifyingPaymaster
 * with sponsorPkHash = keccak256 of the TEST sponsor key in SPONSOR_IT_SEED_FILE.
 *
 *   SPONSOR_IT_RPC, SPONSOR_IT_CHAIN_ID, SPONSOR_IT_ENTRY_POINT, SPONSOR_IT_FACTORY, SPONSOR_IT_IMPL,
 *   SPONSOR_IT_PAYMASTER, SPONSOR_IT_SEED_FILE
 *
 * SPONSOR_IT_PRECOMPILE=absent runs the same flow on a chain WITHOUT 0x0123 (anvil with the real
 * contract bytecode): the digest cross-check and signing still pass, and the paymaster must then
 * fail closed (sigFailed = 1 even for the valid signature).
 *
 * What it proves with the real contracts and the real 0x0123 precompile:
 *  1. the service's local digest equals the deployed paymaster's sponsorDigest(op) (checked inside
 *     sponsor.sign), and the service signs;
 *  2. the EntryPoint-only `validatePaymasterUserOp` (eth_call from the EntryPoint address) accepts
 *     the returned paymasterAndData: sigFailed = 0, the signed validity window comes back;
 *  3. one flipped signature byte, or a changed gas field, makes it return sigFailed = 1.
 */
import { describe, expect, it } from 'vitest';
import { decodeFunctionResult, encodeFunctionData, getAddress, hexToBigInt, slice, toHex, type Address, type Hex } from 'viem';

import { encodeCreateAccount, predictAccount, MODE_HYBRID } from '../src/account-origin.js';
import { createChainReader, createRpc } from '../src/chain.js';
import { createLogger } from '../src/log.js';
import { createSponsor } from '../src/sponsor.js';
import { loadSponsorKey } from '../src/sponsor-key.js';
import { packUserOp, parseRpcUserOp, paymasterHead, type PackedUserOp } from '../src/userop.js';
import { ALLOW_RULES, memRedis, testConfig, KYC_VERIFIED } from './helpers.js';

const env = process.env;
const run = Boolean(env.SPONSOR_IT_RPC);

const VALIDATE_ABI = [
  {
    type: 'function',
    name: 'validatePaymasterUserOp',
    stateMutability: 'nonpayable',
    inputs: [
      {
        name: 'userOp',
        type: 'tuple',
        components: [
          { name: 'sender', type: 'address' },
          { name: 'nonce', type: 'uint256' },
          { name: 'initCode', type: 'bytes' },
          { name: 'callData', type: 'bytes' },
          { name: 'accountGasLimits', type: 'bytes32' },
          { name: 'preVerificationGas', type: 'uint256' },
          { name: 'gasFees', type: 'bytes32' },
          { name: 'paymasterAndData', type: 'bytes' },
          { name: 'signature', type: 'bytes' },
        ],
      },
      { name: 'userOpHash', type: 'bytes32' },
      { name: 'maxCost', type: 'uint256' },
    ],
    outputs: [
      { name: 'context', type: 'bytes' },
      { name: 'validationData', type: 'uint256' },
    ],
  },
] as const;

describe.skipIf(!run)('devnet: the deployed Tok1bVerifyingPaymaster accepts what the service signs', () => {
  it('validates, and refuses a tampered signature or gas field', async () => {
    const rpc = createRpc({ url: env.SPONSOR_IT_RPC as string, tls: 'required', allowPlaintextLocal: true });
    const config = testConfig({
      PAYMASTER_CHAIN_ID: env.SPONSOR_IT_CHAIN_ID,
      PAYMASTER_RPC_URL: env.SPONSOR_IT_RPC,
      PAYMASTER_RPC_ALLOW_PLAINTEXT_LOCAL: 'true',
      PAYMASTER_ADDRESS: env.SPONSOR_IT_PAYMASTER,
      PAYMASTER_ENTRY_POINT: env.SPONSOR_IT_ENTRY_POINT,
      PQ_ACCOUNT_FACTORY: env.SPONSOR_IT_FACTORY,
      PQ_ACCOUNT_IMPLEMENTATION: env.SPONSOR_IT_IMPL,
      PAYMASTER_SPONSOR_SEED_FILE: env.SPONSOR_IT_SEED_FILE,
      SPONSOR_ALLOW_RULES: ALLOW_RULES,
    });
    const chain = createChainReader(rpc, { paymaster: config.paymaster, entryPoint: config.entryPoint, factory: config.factory });
    expect(await chain.chainId()).toBe(config.chainId);
    expect((await chain.factoryImplementation()).toLowerCase()).toBe(config.implementation.toLowerCase());
    const key = loadSponsorKey(config.seedFile);
    expect((await chain.paymasterState()).sponsorPkHash).toBe(key.publicKeyHash.toLowerCase());

    const sponsor = createSponsor({ kyc: KYC_VERIFIED, config, key, chain, redis: memRedis(), log: createLogger(() => {}) });
    const salt = toHex(BigInt(Date.now()), { size: 32 });
    const creation = {
      cfg: {
        signers: [toHex(BigInt(Date.now()) | (1n << 255n), { size: 32 })],
        signerCosigners: [getAddress('0x00000000000000000000000000000000000c0051')],
        threshold: 1,
        mode: MODE_HYBRID,
        guardians: [] as Hex[],
        guardianCosigners: [] as Address[],
        guardianThreshold: 0,
        recoveryDelay: 14 * 24 * 3600,
      },
      userSalt: salt,
    };
    const sender = predictAccount(config.factory, config.implementation, creation);
    const raw = {
      sender,
      nonce: '0x0',
      factory: config.factory,
      factoryData: encodeCreateAccount(creation),
      callData: '0x',
      callGasLimit: '0x0',
      verificationGasLimit: '0x7a120',
      preVerificationGas: '0x186a0',
      maxFeePerGas: '0x1',
      maxPriorityFeePerGas: '0x1',
    };
    const res = await sponsor.sign([raw, config.entryPoint, toHex(config.chainId), {}], '127.0.0.1');
    const pmd = `${paymasterHead(config.paymaster, config.pmVerificationGas, config.pmPostOpGas)}${res.paymasterData.slice(2)}` as Hex;
    const op = packUserOp(parseRpcUserOp(raw), pmd);

    const validate = async (o: PackedUserOp): Promise<bigint> => {
      const data = encodeFunctionData({ abi: VALIDATE_ABI, functionName: 'validatePaymasterUserOp', args: [o, `0x${'00'.repeat(32)}`, 1n] });
      const out = (await rpc('eth_call', [{ from: config.entryPoint, to: config.paymaster, data }, 'latest'])) as Hex;
      const [, vd] = decodeFunctionResult({ abi: VALIDATE_ABI, functionName: 'validatePaymasterUserOp', data: out }) as [Hex, bigint];
      return vd;
    };
    const vd = await validate(op);
    if (env.SPONSOR_IT_PRECOMPILE === 'absent') {
      // No ML-DSA precompile: the paymaster refuses even a valid sponsorship (fail closed).
      expect(vd & 1n).toBe(1n);
      return;
    }
    expect(vd & ((1n << 160n) - 1n)).toBe(0n);
    expect(vd >> 160n & ((1n << 48n) - 1n)).toBe(hexToBigInt(slice(res.paymasterData, 0, 6)));

    const flipped = (`${pmd.slice(0, -2)}${pmd.endsWith('00') ? '01' : '00'}`) as Hex;
    expect((await validate({ ...op, paymasterAndData: flipped })) & 1n).toBe(1n);
    expect((await validate({ ...op, preVerificationGas: op.preVerificationGas + 1n })) & 1n).toBe(1n);
  }, 60_000);
});
