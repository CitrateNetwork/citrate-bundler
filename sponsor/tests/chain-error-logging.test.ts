/**
 * citrate-bundler#31: sponsor.chain_unavailable logs safe structured failure metadata
 * (error class, kind, HTTP status, JSON-RPC code, errno code) and never logs the RPC URL.
 */
import { describe, expect, it } from 'vitest';

import { RpcError } from '../src/pq-rpc.js';
import { chainErrorFields } from '../src/sponsor.js';

describe('chainErrorFields (#31)', () => {
  it('reports kind, httpStatus, rpcCode and causeCode without leaking any URL or message text', () => {
    const url = 'https://secret-rpc.internal:38545/token-xyz';
    const timeout = chainErrorFields('paymasterState', new RpcError(`RPC timed out at ${url}`, { kind: 'timeout' }));
    expect(timeout).toEqual({ stage: 'paymasterState', errorClass: 'RpcError', kind: 'timeout' });
    expect(JSON.stringify(timeout)).not.toContain('secret-rpc');

    const http = chainErrorFields('paymasterState', new RpcError(`RPC HTTP 502 from ${url}`, { kind: 'http', httpStatus: 502 }));
    expect(http).toEqual({ stage: 'paymasterState', errorClass: 'RpcError', kind: 'http', httpStatus: 502 });
    expect(JSON.stringify(http)).not.toContain('secret-rpc');

    const rpc = chainErrorFields('sponsorDigest', new RpcError(`RPC error from ${url}`, { kind: 'rpc', rpcCode: -32000 }));
    expect(rpc).toEqual({ stage: 'sponsorDigest', errorClass: 'RpcError', kind: 'rpc', rpcCode: -32000 });
    expect(JSON.stringify(rpc)).not.toContain('secret-rpc');

    const net = chainErrorFields('latestTimestamp', new RpcError(`connect ECONNRESET ${url}`, { kind: 'network', causeCode: 'ECONNRESET' }));
    expect(net).toEqual({ stage: 'latestTimestamp', errorClass: 'RpcError', kind: 'network', causeCode: 'ECONNRESET' });
    expect(JSON.stringify(net)).not.toContain('secret-rpc');
  });

  it('handles non-RpcError failures safely', () => {
    const err = Object.assign(new TypeError('failed to connect to http://172.17.0.1:38545'), { code: 'EPIPE' });
    const fields = chainErrorFields('paymasterState', err);
    expect(fields).toEqual({ stage: 'paymasterState', errorClass: 'TypeError', kind: 'unknown', causeCode: 'EPIPE' });
    expect(JSON.stringify(fields)).not.toContain('172.17.0.1');
  });
});
