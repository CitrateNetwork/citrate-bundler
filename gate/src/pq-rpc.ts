/**
 * JSON-RPC transport to the Citrate chain RPC with the hybrid post-quantum TLS policy.
 *
 * This file is shared: gate/src/pq-rpc.ts and sponsor/src/pq-rpc.ts are byte-identical (each
 * service has its own Docker build context; a test in gate/tests pins the two copies together).
 *
 * Transport: node:https with TLS 1.3 only and the hybrid post-quantum key exchange
 * X25519MLKEM768 (owner R3 item 7). `required` (the default and the only production setting)
 * offers ONLY X25519MLKEM768, so a server without it fails the handshake; `preferred` offers
 * X25519MLKEM768 then X25519 for an endpoint that does not support it yet (never in production).
 * Plain http is accepted only for a loopback or private devnet address and only when the
 * caller allows it (tests, the build-host devnet). Needs Node 24 (OpenSSL 3.5) for the group.
 */
import { request as httpRequest } from 'node:http';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import { isIP } from 'node:net';

export type PqTlsMode = 'required' | 'preferred';

export const PQ_GROUP = 'X25519MLKEM768';
const RPC_TIMEOUT_MS = 5_000;
const MAX_RESPONSE_BYTES = 1 << 20;

export type RpcErrorKind = 'timeout' | 'http' | 'rpc' | 'network' | 'protocol';

export interface RpcErrorMeta {
  kind?: RpcErrorKind;
  httpStatus?: number;
  rpcCode?: number;
  causeCode?: string;
}

export class RpcError extends Error {
  readonly kind?: RpcErrorKind;
  readonly httpStatus?: number;
  readonly rpcCode?: number;
  readonly causeCode?: string;

  constructor(message: string, meta?: RpcErrorMeta) {
    super(message);
    this.name = 'RpcError';
    if (meta?.kind !== undefined) this.kind = meta.kind;
    if (meta?.httpStatus !== undefined) this.httpStatus = meta.httpStatus;
    if (meta?.rpcCode !== undefined) this.rpcCode = meta.rpcCode;
    if (meta?.causeCode !== undefined) this.causeCode = meta.causeCode;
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

/** The JSON-RPC reply as the node sent it (a node-level error is data, not a throw). */
export interface RpcReply {
  result?: unknown;
  error?: { code?: number; message?: string };
}

/** One JSON-RPC call; `timeoutMs` bounds the whole call (default 5 s). Rejects with RpcError. */
export type RpcPost = (method: string, params: unknown[], timeoutMs?: number) => Promise<RpcReply>;

export type RpcRequest = (method: string, params: unknown[]) => Promise<unknown>;

/** A JSON-RPC transport over the PQ TLS policy above: the raw reply, transport failures throw. */
export function createRpcPost(opts: RpcTransportOptions): RpcPost {
  const u = new URL(opts.url);
  if (u.protocol === 'http:') {
    if (!opts.allowPlaintextLocal || !isPrivateHost(u.hostname)) {
      throw new RpcError('the RPC must be https (plain http only for a local devnet with the explicit plaintext-local setting)');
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
  return (method, params, timeoutMs = RPC_TIMEOUT_MS) =>
    new Promise((resolve, reject) => {
      const body = JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params });
      const send = u.protocol === 'https:' ? httpsRequest : httpRequest;
      // Every path out of this call goes through `done` or `fail`, each of which settles the
      // promise itself, once, and releases the timer and the socket. Nothing relies on a later
      // event from a request or response that may already be gone.
      let settled = false;
      let deadline: NodeJS.Timeout | undefined;
      const finish = (): boolean => {
        if (settled) return false;
        settled = true;
        if (deadline) clearTimeout(deadline);
        return true;
      };
      const done = (v: RpcReply): void => {
        if (finish()) resolve(v);
      };
      const fail = (e: RpcError): void => {
        if (!finish()) return;
        reject(e);
        req.destroy();
      };
      const req = send(
        u,
        {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
          timeout: timeoutMs,
          ...(agent ? { agent } : {}),
        },
        (res) => {
          const httpStatus = res.statusCode;
          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', (c: Buffer) => {
            size += c.length;
            if (size > MAX_RESPONSE_BYTES) {
              fail(new RpcError('RPC response too large', { kind: 'protocol', ...(httpStatus !== undefined ? { httpStatus } : {}) }));
              return;
            }
            chunks.push(c);
          });
          res.on('end', () => {
            if (!res.complete) {
              fail(new RpcError('RPC unreachable: the response ended before it was complete', { kind: 'network', ...(httpStatus !== undefined ? { httpStatus } : {}) }));
              return;
            }
            let j: unknown;
            try {
              j = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            } catch {
              if (httpStatus !== undefined && httpStatus >= 400) {
                fail(new RpcError(`RPC HTTP ${httpStatus}`, { kind: 'http', httpStatus }));
              } else {
                fail(new RpcError('RPC returned non-JSON', { kind: 'protocol', ...(httpStatus !== undefined ? { httpStatus } : {}) }));
              }
              return;
            }
            if (typeof j !== 'object' || j === null) {
              if (httpStatus !== undefined && httpStatus >= 400) {
                fail(new RpcError(`RPC HTTP ${httpStatus}`, { kind: 'http', httpStatus }));
              } else {
                fail(new RpcError('RPC returned non-JSON', { kind: 'protocol', ...(httpStatus !== undefined ? { httpStatus } : {}) }));
              }
              return;
            }
            const reply = j as RpcReply;
            if (httpStatus !== undefined && httpStatus >= 400 && !reply.error) {
              fail(new RpcError(`RPC HTTP ${httpStatus}`, { kind: 'http', httpStatus }));
              return;
            }
            done(reply);
          });
          // A response that stops part-way (the connection closes after the headers) emits
          // `aborted`/`error`/`close` on the response, not on the request.
          res.on('aborted', () => fail(new RpcError('RPC unreachable: the connection closed mid-response', { kind: 'network', ...(httpStatus !== undefined ? { httpStatus } : {}) })));
          res.on('error', (e) => {
            const causeCode = (e as NodeJS.ErrnoException).code;
            fail(new RpcError(`RPC unreachable: ${e.message}`, { kind: 'network', ...(httpStatus !== undefined ? { httpStatus } : {}), ...(causeCode ? { causeCode } : {}) }));
          });
          res.on('close', () => fail(new RpcError('RPC unreachable: the connection closed mid-response', { kind: 'network', ...(httpStatus !== undefined ? { httpStatus } : {}) })));
        },
      );
      // The socket `timeout` above is an idle timer; this bounds the whole call.
      deadline = setTimeout(() => fail(new RpcError('RPC timed out', { kind: 'timeout' })), timeoutMs);
      req.on('timeout', () => fail(new RpcError('RPC timed out', { kind: 'timeout' })));
      req.on('error', (e) => {
        if (e instanceof RpcError) {
          fail(e);
          return;
        }
        const causeCode = (e as NodeJS.ErrnoException).code;
        fail(new RpcError(`RPC unreachable: ${e.message}`, { kind: 'network', ...(causeCode ? { causeCode } : {}) }));
      });
      req.end(body);
    });
}

/**
 * The whole-call bound of the client below (the sponsor's). 10 s, not the 5 s default: this
 * client carries the mint-sized digest read and mint simulation (about 1.3 MB of JSON each),
 * and the bound covers handshake, upload and node time together. It is the same bound the gate
 * gives the same simulation. Reasoned, not measured against a live node.
 */
export const RPC_CLIENT_TIMEOUT_MS = 10_000;

/** A JSON-RPC client over the PQ TLS policy above: the result, a node-level error throws. */
export function createRpc(opts: RpcTransportOptions): RpcRequest {
  const post = createRpcPost(opts);
  return async (method, params) => {
    const j = await post(method, params, RPC_CLIENT_TIMEOUT_MS);
    if (j.error) {
      throw new RpcError(`RPC error: ${String(j.error.message ?? 'unknown')}`, {
        kind: 'rpc',
        ...(typeof j.error.code === 'number' ? { rpcCode: j.error.code } : {}),
      });
    }
    return j.result;
  };
}
