/**
 * Tripwires: the sponsor reaches the chain RPC through one transport (pq-rpc.ts), built once
 * in main.ts and handed to every reader. A new chain read added anywhere in sponsor/src is
 * held to the same rule by these scans.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const here = dirname(fileURLToPath(import.meta.url));
const SRC = join(here, '..', 'src');
const sources = readdirSync(SRC).filter((f) => f.endsWith('.ts'));
const read = (f: string) => readFileSync(join(SRC, f), 'utf8');
/** A file's code with comment lines dropped. */
const code = (f: string) =>
  read(f)
    .split('\n')
    .filter((l) => !/^\s*(\*|\/\/|\/\*)/.test(l))
    .join('\n');

describe('tripwires: one transport for the sponsor chain RPC', () => {
  it('no sponsor source uses the global fetch', () => {
    expect(sources.filter((f) => code(f).includes('fetch('))).toEqual([]);
  });

  it('only main.ts builds the chain client, from the configured TLS setting', () => {
    const builders = sources.filter((f) => f !== 'pq-rpc.ts' && /createRpc(Post)?\(/.test(code(f))).sort();
    expect(builders).toEqual(['main.ts']);
    expect(read('main.ts')).toContain(
      'createRpc({ url: config.rpcUrl, tls: config.rpcTls, allowPlaintextLocal: config.rpcAllowPlaintextLocal })',
    );
  });

  it('every source that names a chain method sends it through the injected client', () => {
    const naming = sources.filter((f) => f !== 'pq-rpc.ts' && /'eth_[A-Za-z]+'/.test(code(f))).sort();
    expect(naming).toEqual(['chain.ts']);
    const calls = code('chain.ts').match(/[A-Za-z_.]+\(\s*'eth_[A-Za-z]+'/g) ?? [];
    expect(calls.length).toBeGreaterThanOrEqual(5);
    for (const c of calls) expect(c).toMatch(/^rpc\(\s*'eth_/);
  });

  it('only pq-rpc.ts and the KYC status client open an outbound socket; neither is given the chain RPC URL elsewhere', () => {
    const outbound = sources
      .filter((f) => /from 'node:https'|request as httpRequest/.test(read(f)))
      .sort();
    expect(outbound).toEqual(['kyc-check.ts', 'pq-rpc.ts']);
    expect(read('kyc-check.ts')).not.toMatch(/rpcUrl|PAYMASTER_RPC_URL/);
  });
});
