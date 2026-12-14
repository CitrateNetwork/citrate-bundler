/**
 * Chain reads for the sponsorship service (Rule 7 data sources: all eth_call / eth_getCode /
 * eth_chainId against PAYMASTER_RPC_URL, the Citrate RPC; nothing else is called outbound).
 *
 * Transport: pq-rpc.ts (TLS 1.3 only, the hybrid X25519MLKEM768 group required in production;
 * the same file the gate uses).
 */
import {
  decodeFunctionResult,
  encodeFunctionData,
  getAddress,
  type Address,
  type Hex,
} from 'viem';

import { RpcError, type RpcRequest } from './pq-rpc.js';
import { type PackedUserOp } from './userop.js';

export { createRpc, isPrivateHost, PQ_GROUP, RpcError, type PqTlsMode, type RpcRequest, type RpcTransportOptions } from './pq-rpc.js';

const PAYMASTER_ABI = [
  { type: 'function', name: 'sponsorPkHash', stateMutability: 'view', inputs: [], outputs: [{ type: 'bytes32' }] },
  { type: 'function', name: 'paused', stateMutability: 'view', inputs: [], outputs: [{ type: 'bool' }] },
  { type: 'function', name: 'maxCostPerOp', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint256' }] },
  { type: 'function', name: 'entryPoint', stateMutability: 'view', inputs: [], outputs: [{ type: 'address' }] },
  {
    type: 'function',
    name: 'sponsorDigest',
    stateMutability: 'view',
    inputs: [
      {
        name: 'op',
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
    ],
    outputs: [{ type: 'bytes32' }],
  },
] as const;

const ENTRYPOINT_ABI = [
  { type: 'function', name: 'balanceOf', stateMutability: 'view', inputs: [{ type: 'address' }], outputs: [{ type: 'uint256' }] },
] as const;

const FACTORY_VIEW_ABI = [
  { type: 'function', name: 'implementation', stateMutability: 'view', inputs: [], outputs: [{ type: 'address' }] },
] as const;

export interface PaymasterState {
  sponsorPkHash: Hex;
  paused: boolean;
  maxCostPerOp: bigint;
  entryPoint: Address;
  deposit: bigint;
}

export interface ChainReader {
  chainId(): Promise<bigint>;
  /** The latest block's timestamp (what the paymaster's validUntil / validAfter are checked against). */
  latestTimestamp(): Promise<bigint>;
  getCode(address: Address): Promise<Hex>;
  paymasterState(): Promise<PaymasterState>;
  factoryImplementation(): Promise<Address>;
  sponsorDigest(op: PackedUserOp): Promise<Hex>;
  /**
   * eth_call of one execution-phase call (STARK-SOAK F4): 'ok', or 'revert' when the node says the
   * call reverts; throws RpcError when the node cannot answer (e.g. EIP-3607 before chain#646).
   */
  simulate(call: { from: Address; to: Address; data: Hex; gas: bigint; value?: bigint }): Promise<'ok' | 'revert'>;
}

export function createChainReader(
  rpc: RpcRequest,
  addrs: { paymaster: Address; entryPoint: Address; factory: Address },
): ChainReader {
  async function call<T>(to: Address, abi: readonly unknown[], functionName: string, args: readonly unknown[] = []): Promise<T> {
    const data = encodeFunctionData({ abi, functionName, args } as never);
    const out = (await rpc('eth_call', [{ to, data }, 'latest'])) as Hex;
    if (typeof out !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(out) || out === '0x') {
      throw new RpcError(`eth_call ${functionName} returned no data`);
    }
    return decodeFunctionResult({ abi, functionName, data: out } as never) as T;
  }
  return {
    async chainId() {
      const v = await rpc('eth_chainId', []);
      if (typeof v !== 'string') throw new RpcError('eth_chainId returned no quantity');
      return BigInt(v);
    },
    async latestTimestamp() {
      const b = (await rpc('eth_getBlockByNumber', ['latest', false])) as { timestamp?: unknown } | null;
      if (!b || typeof b.timestamp !== 'string' || !/^0x[0-9a-fA-F]{1,16}$/.test(b.timestamp)) {
        throw new RpcError('eth_getBlockByNumber returned no timestamp');
      }
      return BigInt(b.timestamp);
    },
    async getCode(address) {
      const v = await rpc('eth_getCode', [address, 'latest']);
      if (typeof v !== 'string' || !/^0x[0-9a-fA-F]*$/.test(v)) throw new RpcError('eth_getCode returned no bytes');
      return v.toLowerCase() as Hex;
    },
    async paymasterState() {
      const [sponsorPkHash, paused, maxCostPerOp, entryPoint, deposit] = await Promise.all([
        call<Hex>(addrs.paymaster, PAYMASTER_ABI, 'sponsorPkHash'),
        call<boolean>(addrs.paymaster, PAYMASTER_ABI, 'paused'),
        call<bigint>(addrs.paymaster, PAYMASTER_ABI, 'maxCostPerOp'),
        call<Address>(addrs.paymaster, PAYMASTER_ABI, 'entryPoint'),
        call<bigint>(addrs.entryPoint, ENTRYPOINT_ABI, 'balanceOf', [addrs.paymaster]),
      ]);
      return { sponsorPkHash: sponsorPkHash.toLowerCase() as Hex, paused, maxCostPerOp, entryPoint: getAddress(entryPoint), deposit };
    },
    async factoryImplementation() {
      return getAddress(await call<Address>(addrs.factory, FACTORY_VIEW_ABI, 'implementation'));
    },
    async simulate(call) {
      try {
        await rpc('eth_call', [
          {
            from: call.from,
            to: call.to,
            data: call.data,
            gas: `0x${call.gas.toString(16)}`,
            ...(call.value ? { value: `0x${call.value.toString(16)}` } : {}),
          },
          'latest',
        ]);
        return 'ok';
      } catch (e) {
        if (e instanceof RpcError && /revert/i.test(e.message)) return 'revert';
        throw e;
      }
    },
    async sponsorDigest(op) {
      const v = await call<Hex>(addrs.paymaster, PAYMASTER_ABI, 'sponsorDigest', [op]);
      return v.toLowerCase() as Hex;
    },
  };
}
