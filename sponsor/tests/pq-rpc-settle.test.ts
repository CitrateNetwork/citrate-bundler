/**
 * The shared RPC transport (pq-rpc.ts) settles every call, exactly once, inside its deadline,
 * whatever the far end does with the connection. Byte-identical in gate/tests and
 * sponsor/tests, like the transport itself.
 *
 * Red first: at the parent commit the "closes after the headers" case never settles.
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { RPC_CLIENT_TIMEOUT_MS, RpcError, createRpc, createRpcPost } from '../src/pq-rpc.js';

type Shape = 'ok' | 'close-after-headers' | 'close-mid-body' | 'stall' | 'trickle' | 'oversize' | 'not-json' | 'http-502' | 'rpc-err';

let server: Server;
let base: string;

beforeAll(async () => {
  server = createServer((req, res) => {
    const shape = (req.url ?? '/').slice(1) as Shape;
    req.resume();
    req.on('end', () => {
      if (shape === 'ok') {
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x1' }));
      } else if (shape === 'close-after-headers') {
        res.writeHead(200, { 'content-type': 'application/json', 'content-length': '64' });
        res.flushHeaders();
        setTimeout(() => res.socket?.destroy(), 30);
      } else if (shape === 'close-mid-body') {
        res.writeHead(200, { 'content-type': 'application/json', 'content-length': '64' });
        res.write('{"jsonrpc":"2.0",');
        setTimeout(() => res.socket?.destroy(), 30);
      } else if (shape === 'stall') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.write('{"jsonrpc":');
      } else if (shape === 'trickle') {
        res.writeHead(200, { 'content-type': 'application/json' });
        const t = setInterval(() => res.write(' '), 50);
        res.on('close', () => clearInterval(t));
      } else if (shape === 'oversize') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(Buffer.alloc((1 << 20) + 1024, 0x20));
      } else if (shape === 'http-502') {
        res.writeHead(502, { 'content-type': 'text/plain' });
        res.end('Bad Gateway');
      } else if (shape === 'rpc-err') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, error: { code: -32000, message: 'busy' } }));
      } else {
        res.end('<html>');
      }
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise<void>((r) => server.close(() => r()));
});

/** The call's outcome, or 'never settled' if it is still pending `graceMs` after its deadline. */
async function outcome(shape: Shape, timeoutMs: number, graceMs = 1_500): Promise<string> {
  const post = createRpcPost({ url: `${base}/${shape}`, tls: 'required', allowPlaintextLocal: true });
  let timer: NodeJS.Timeout | undefined;
  const pending = new Promise<string>((r) => {
    timer = setTimeout(() => r('never settled'), timeoutMs + graceMs);
  });
  const call = post('eth_chainId', [], timeoutMs).then(
    (v) => `resolved ${JSON.stringify(v.result)}`,
    (e: unknown) => (e instanceof RpcError ? `rejected ${e.message}` : `rejected (not RpcError) ${String(e)}`),
  );
  const out = await Promise.race([call, pending]);
  if (timer) clearTimeout(timer);
  return out;
}

describe('pq-rpc: every call settles inside its deadline', () => {
  it('a complete answer resolves', async () => {
    expect(await outcome('ok', 1_000)).toBe('resolved "0x1"');
  });

  it('a connection that closes after the response headers rejects', async () => {
    expect(await outcome('close-after-headers', 1_000)).toMatch(/^rejected RPC unreachable/);
  });

  it('a connection that closes part-way through the body rejects', async () => {
    expect(await outcome('close-mid-body', 1_000)).toMatch(/^rejected RPC unreachable/);
  });

  it('a response that stalls rejects at the deadline', async () => {
    expect(await outcome('stall', 400)).toBe('rejected RPC timed out');
  });

  it('a response that trickles for ever rejects at the deadline', async () => {
    expect(await outcome('trickle', 400)).toBe('rejected RPC timed out');
  });

  it('an oversized response rejects', async () => {
    expect(await outcome('oversize', 2_000)).toBe('rejected RPC response too large');
  });

  it('a non-JSON answer rejects', async () => {
    expect(await outcome('not-json', 1_000)).toBe('rejected RPC returned non-JSON');
  });

  it('twenty calls in a row against a closing connection all settle (a later call is never starved)', async () => {
    const all = await Promise.all(Array.from({ length: 20 }, () => outcome('close-after-headers', 1_000)));
    expect(all.filter((o) => o.startsWith('rejected RPC unreachable')).length).toBe(20);
  });
});

describe('pq-rpc: the client bound and structured failure metadata', () => {
  it('the client (createRpc) allows 10 s for a whole call, the bound the gate gives the same simulation', async () => {
    expect(RPC_CLIENT_TIMEOUT_MS).toBe(10_000);
    const rpc = createRpc({ url: `${base}/ok`, tls: 'required', allowPlaintextLocal: true });
    expect(await rpc('eth_chainId', [])).toBe('0x1');
  });

  it('attaches kind, httpStatus and rpcCode to RpcError for diagnostics (#31)', async () => {
    const httpErr = await createRpcPost({ url: `${base}/http-502`, tls: 'required', allowPlaintextLocal: true })('eth_chainId', [], 1_000).catch((e: unknown) => e);
    expect(httpErr).toBeInstanceOf(RpcError);
    expect(httpErr).toMatchObject({ kind: 'http', httpStatus: 502 });

    const rpcErr = await createRpc({ url: `${base}/rpc-err`, tls: 'required', allowPlaintextLocal: true })('eth_chainId', []).catch((e: unknown) => e);
    expect(rpcErr).toBeInstanceOf(RpcError);
    expect(rpcErr).toMatchObject({ kind: 'rpc', rpcCode: -32000 });

    const timeoutErr = await createRpcPost({ url: `${base}/stall`, tls: 'required', allowPlaintextLocal: true })('eth_chainId', [], 150).catch((e: unknown) => e);
    expect(timeoutErr).toBeInstanceOf(RpcError);
    expect(timeoutErr).toMatchObject({ kind: 'timeout' });

    const netErr = await createRpcPost({ url: `${base}/close-after-headers`, tls: 'required', allowPlaintextLocal: true })('eth_chainId', [], 1_000).catch((e: unknown) => e);
    expect(netErr).toBeInstanceOf(RpcError);
    expect(netErr).toMatchObject({ kind: 'network' });
  });
});
