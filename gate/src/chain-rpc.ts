/**
 * The gate's one door to the chain RPC (BUNDLER_NETWORK_RPC): every chain read in the gate
 * (paymaster pre-check, inner-call simulation, anonymous-sponsored checks, balance gauges) goes
 * through `chainRpcPost`, so they all share the transport policy in pq-rpc.ts: TLS 1.3 with the
 * hybrid X25519MLKEM768 group, required unless the process was explicitly configured otherwise.
 *
 * The policy is process-wide and set once at boot from the validated config (`loadConfig`
 * refuses anything but `required` and no plaintext in production). Until it is set, the
 * strictest policy applies, so a code path that forgets to configure it fails closed.
 */
import { createRpcPost, type PqTlsMode, type RpcPost, type RpcReply } from './pq-rpc.js';

export { RpcError, type RpcReply } from './pq-rpc.js';

export interface ChainRpcPolicy {
  tls: PqTlsMode;
  /** Plain http to a loopback or private address (tests, a build-host devnet). Never in production. */
  allowPlaintextLocal: boolean;
  /** Extra CA for a devnet/test TLS endpoint (PEM). */
  ca?: string;
}

export const STRICT_CHAIN_RPC_POLICY: ChainRpcPolicy = Object.freeze({ tls: 'required', allowPlaintextLocal: false });

let policy: ChainRpcPolicy = STRICT_CHAIN_RPC_POLICY;
const transports = new Map<string, RpcPost>();

/** Set the process-wide policy (boot, or a test). Drops every cached connection pool. */
export function setChainRpcPolicy(p: ChainRpcPolicy): void {
  policy = { ...p };
  transports.clear();
}

export function chainRpcPolicy(): Readonly<ChainRpcPolicy> {
  return policy;
}

/**
 * One JSON-RPC call to the chain RPC at `url` under the process policy. Resolves with the node's
 * reply (a node-level `error` is data); rejects with RpcError when the URL is not allowed by the
 * policy, the TLS handshake cannot use the required group, or the call fails or times out.
 */
export async function chainRpcPost(url: string, method: string, params: unknown[], timeoutMs: number): Promise<RpcReply> {
  let post = transports.get(url);
  if (!post) {
    post = createRpcPost({ url, tls: policy.tls, allowPlaintextLocal: policy.allowPlaintextLocal, ...(policy.ca ? { ca: policy.ca } : {}) });
    transports.set(url, post);
  }
  return post(method, params, timeoutMs);
}
