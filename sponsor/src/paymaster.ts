/**
 * Tok1bVerifyingPaymaster wire format (citrate-chain contracts/src/aa/pq/Tok1bVerifyingPaymaster.sol).
 *
 *   paymasterAndData = paymaster (20) | verification gas (16) | postOp gas (16)
 *                    | validUntil (6) | validAfter (6) | sponsor ML-DSA-65 pk (1952)
 *                    | ML-DSA-65 signature (3309)                     = 5325 bytes
 *
 * The sponsor signs `sponsorDigest(op)` with FIPS 204 context "citrate-paymaster/v1":
 *
 *   keccak256(abi.encode(sender, nonce, keccak256(initCode), keccak256(callData),
 *     accountGasLimits, preVerificationGas, gasFees, keccak256(paymasterAndData[0:64]),
 *     block.chainid, address(this)))
 *
 * The local digest is the one that gets signed; the service also asks the
 * paymaster for its own `sponsorDigest(op)` by eth_call and refuses on any
 * mismatch (chain.ts), so a layout drift fails closed instead of signing a
 * digest the contract would not accept.
 */
import { concat, encodeAbiParameters, getAddress, keccak256, pad, slice, toHex, type Address, type Hex } from 'viem';

import { type PackedUserOp } from './userop.js';

export const SPONSOR_CONTEXT = 'citrate-paymaster/v1';
export const MLDSA65_PK_BYTES = 1952;
export const MLDSA65_SIG_BYTES = 3309;
export const HEAD_BYTES = 52;
export const SIGNED_PREFIX_BYTES = 64;
export const PAYMASTER_AND_DATA_BYTES = SIGNED_PREFIX_BYTES + MLDSA65_PK_BYTES + MLDSA65_SIG_BYTES; // 5325
/** `paymasterData` as ERC-7677 returns it: everything after the 52-byte head. */
export const PAYMASTER_DATA_BYTES = PAYMASTER_AND_DATA_BYTES - HEAD_BYTES; // 5273

const U48 = (1n << 48n) - 1n;

/** validUntil (6) | validAfter (6). */
export function validityWindow(validUntil: bigint, validAfter: bigint): Hex {
  if (validUntil > U48 || validAfter > U48 || validAfter >= validUntil) {
    throw new Error('validity window out of range');
  }
  return concat([pad(toHex(validUntil), { size: 6 }), pad(toHex(validAfter), { size: 6 })]);
}

/** The first 64 bytes of paymasterAndData (what the digest commits to). */
export function signedPrefix(head: Hex, window: Hex): Hex {
  const p = concat([head, window]).toLowerCase() as Hex;
  if ((p.length - 2) / 2 !== SIGNED_PREFIX_BYTES) throw new Error('paymasterAndData prefix must be 64 bytes');
  return p;
}

export function sponsorDigest(op: PackedUserOp, chainId: bigint, paymaster: Address): Hex {
  const prefix = slice(op.paymasterAndData, 0, SIGNED_PREFIX_BYTES);
  return keccak256(
    encodeAbiParameters(
      [
        { type: 'address' },
        { type: 'uint256' },
        { type: 'bytes32' },
        { type: 'bytes32' },
        { type: 'bytes32' },
        { type: 'uint256' },
        { type: 'bytes32' },
        { type: 'bytes32' },
        { type: 'uint256' },
        { type: 'address' },
      ],
      [
        getAddress(op.sender),
        op.nonce,
        keccak256(op.initCode),
        keccak256(op.callData),
        op.accountGasLimits,
        op.preVerificationGas,
        op.gasFees,
        keccak256(prefix),
        chainId,
        getAddress(paymaster),
      ],
    ),
  );
}

/** ERC-7677 `paymasterData` (bytes 52.. of paymasterAndData). */
export function paymasterData(window: Hex, publicKey: Uint8Array, signature: Uint8Array): Hex {
  if (publicKey.length !== MLDSA65_PK_BYTES) throw new Error('sponsor public key must be 1952 bytes');
  if (signature.length !== MLDSA65_SIG_BYTES) throw new Error('sponsor signature must be 3309 bytes');
  return concat([window, toHex(publicKey), toHex(signature)]).toLowerCase() as Hex;
}
