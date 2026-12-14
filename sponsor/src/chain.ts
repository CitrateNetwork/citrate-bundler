/**
 * Chain reads for the sponsorship service (Rule 7 data sources: all eth_call / eth_getCode /
 * eth_chainId against PAYMASTER_RPC_URL, the Citrate RPC; nothing else is called outbound).
 *
 * Transport: node:https with TLS 1.3 only and the hybrid post-quantum key exchange
 * X25519MLKEM768 (owner R3 item 7). `required` (the default and the only production setting)
 * offers ONLY X25519MLKEM768, so a server without it fails the handshake; `preferred` offers
 * X25519MLKEM768 then X25519 for an endpoint that does not support it yet (never in production).
 * Plain http is accepted only for a loopback or private devnet address and only when the
 * config allows it (tests, the build-host devnet).
 */
import { request as httpRequest } from 'node:http';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import { isIP } from 'node:net';
import {
  decodeFunctionResult,
  encodeFunctionData,
  getAddress,
  type Address,
  type Hex,
} from 'viem';

import { intrinsicGas, type PackedUserOp } from './userop.js';

export type PqTlsMode = 'required' | 'preferred';

export const PQ_GROUP = 'X25519MLKEM768';
const RPC_TIMEOUT_MS = 5_000;
const MAX_RESPONSE_BYTES = 1 << 20;

export class RpcError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RpcError';
  }
}

export function isPrivateHost(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, '').toLowerCase();
  if (h === 'localhost' || h === '::1') return true;
  if (isIP(h) === 4) {
    const [a, b] = h.split('.').map(Number) as [number, number];
    return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  return false;
}

export interface RpcTransportOptions {
  url: string;
  tls: PqTlsMode;
  allowPlaintextLocal: boolean;
  /** Extra CA for a devnet/test TLS endpoint (PEM). */
  ca?: string;
}

export type RpcRequest = (method: string, params: unknown[]) => Promise<unknown>;

/** A JSON-RPC client over the PQ TLS policy above. */
export function createRpc(opts: RpcTransportOptions): RpcRequest {
  const u = new URL(opts.url);
  if (u.protocol === 'http:') {
    if (!opts.allowPlaintextLocal || !isPrivateHost(u.hostname)) {
      throw new RpcError('the RPC must be https (plain http only for a local devnet with PAYMASTER_RPC_ALLOW_PLAINTEXT_LOCAL)');
    }
  } else if (u.protocol !== 'https:') {
    throw new RpcError('the RPC URL must be https');
  }
  const agent =
    u.protocol === 'https:'
      ? new HttpsAgent({
          keepAlive: true,
          minVersion: 'TLSv1.3',
          ecdhCurve: opts.tls === 'required' ? PQ_GROUP : `${PQ_GROUP}:X25519`,
          ...(opts.ca ? { ca: opts.ca } : {}),
        })
      : undefined;
  let id = 0;
  return (method, params) =>
    new Promise((resolve, reject) => {
      const body = JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params });
      const send = u.protocol === 'https:' ? httpsRequest : httpRequest;
      const req = send(
        u,
        {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
          timeout: RPC_TIMEOUT_MS,
          ...(agent ? { agent } : {}),
        },
        (res) => {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', (c: Buffer) => {
            size += c.length;
            if (size > MAX_RESPONSE_BYTES) {
              req.destroy(new RpcError('RPC response too large'));
              return;
            }
            chunks.push(c);
          });
          res.on('end', () => {
            try {
              const j = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { result?: unknown; error?: { message?: string } };
              if (j.error) reject(new RpcError(`RPC error: ${String(j.error.message ?? 'unknown')}`));
              else resolve(j.result);
            } catch {
              reject(new RpcError('RPC returned non-JSON'));
            }
          });
        },
      );
      req.on('timeout', () => req.destroy(new RpcError('RPC timed out')));
      req.on('error', (e) => reject(e instanceof RpcError ? e : new RpcError(`RPC unreachable: ${e.message}`)));
      req.end(body);
    });
}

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
   * `gas` is the op's callGasLimit; the reader adds the data's intrinsic cost on the wire.
   */
  simulate(call: { from: Address; to: Address; data: Hex; gas: bigint; value?: bigint }): Promise<'ok' | 'revert'>;
}

/**
 * The node's ceiling on the gas one eth_call may name (citrate-chain RPC gas cap). The default of
 * SPONSOR_READ_CALL_GAS: every read names it, because with no gas named the node simulates with
 * a small default that the data of a membership mint op alone exceeds.
 */
export const DEFAULT_READ_CALL_GAS = 50_000_000n;

export function createChainReader(
  rpc: RpcRequest,
  addrs: { paymaster: Address; entryPoint: Address; factory: Address },
  opts: { readCallGas?: bigint } = {},
): ChainReader {
  const readCallGas = opts.readCallGas ?? DEFAULT_READ_CALL_GAS;
  const gasHex = (g: bigint): Hex => `0x${g.toString(16)}`;
  async function call<T>(to: Address, abi: readonly unknown[], functionName: string, args: readonly unknown[] = []): Promise<T> {
    const data = encodeFunctionData({ abi, functionName, args } as never);
    const out = (await rpc('eth_call', [{ to, data, gas: gasHex(readCallGas) }, 'latest'])) as Hex;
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
      // The op's own limit for the call, plus the intrinsic cost the node charges a top-level
      // eth_call for the data (the EntryPoint's inner call does not pay it); never above the
      // node's ceiling.
      const withIntrinsic = call.gas + intrinsicGas(call.data);
      const gas = withIntrinsic > readCallGas ? readCallGas : withIntrinsic;
      try {
        await rpc('eth_call', [
          {
            from: call.from,
            to: call.to,
            data: call.data,
            gas: gasHex(gas),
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
