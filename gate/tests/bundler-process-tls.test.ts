/**
 * The bundler process's own chain RPC hop (its provider reads: the handleOps pre-flight, the
 * paged event scan, receipt lookups, sends) is TLS 1.3 with the hybrid X25519MLKEM768 group
 * only. The process is the upstream bundler; its HTTP client is not ours, so the rule is set
 * for the whole process by a preload (scripts/pq-tls-preload.cjs) the entrypoint always loads.
 *
 * Red first: at the parent commit there is no preload, the launch line does not load one and
 * the runtime image floats on node:22.
 *
 * No mocks: real local TLS 1.3 servers (one offering only the hybrid group, one only X25519)
 * with a throwaway certificate, and a real child `node --require <preload>` making requests the
 * way the upstream client does (https.request on the default agent, no TLS options).
 */
import { execFile, execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer as createHttpsServer } from 'node:https';
import { type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, '..', '..');
const PRELOAD = join(ROOT, 'scripts', 'pq-tls-preload.cjs');

interface Endpoint {
  port: number;
  requests(): number;
  close(): Promise<void>;
}

let dir = '';
let caFile = '';
let hybrid: Endpoint;
let classical: Endpoint;

function endpoint(pem: { cert: string; key: string }, groups: string): Promise<Endpoint> {
  let n = 0;
  const srv = createHttpsServer({ ...pem, ecdhCurve: groups, minVersion: 'TLSv1.3' }, (req, res) => {
    req.resume();
    req.on('end', () => {
      n += 1;
      res.setHeader('content-type', 'application/json');
      res.end('{"jsonrpc":"2.0","id":1,"result":"0x1"}');
    });
  });
  return new Promise((resolve) =>
    srv.listen(0, '127.0.0.1', () =>
      resolve({
        port: (srv.address() as AddressInfo).port,
        requests: () => n,
        close: () =>
          new Promise<void>((r) => {
            srv.closeAllConnections?.();
            srv.close(() => r());
          }),
      }),
    ),
  );
}

/**
 * One JSON-RPC POST from a child node process, made the way the upstream client makes it
 * (https.request, default agent). `tlsOptions` is spliced into the request options, to show a
 * caller cannot ask for a weaker handshake. Prints `OK <status>` or `ERR <code>`.
 */
function childPost(
  port: number,
  opts: {
    preload: boolean;
    tlsOptions?: string;
    viaFetch?: boolean;
    /** Also name the preload in NODE_OPTIONS, as the entrypoint's launch line does. */
    nodeOptions?: boolean;
    /** Make the request from a spawned node child, or a Worker started with no exec arguments. */
    from?: 'spawned-child' | 'worker';
  },
) {
  const request = opts.viaFetch
    ? `fetch('https://127.0.0.1:${port}/', { method: 'POST', body: '{}' })
         .then((r) => console.log('OK ' + r.status), (e) => console.log('ERR ' + ((e.cause && e.cause.code) || e.code || e.message)));`
    : `const https = require('https');
       const req = https.request({ protocol: 'https:', hostname: '127.0.0.1', port: ${port}, path: '/', method: 'POST',
         headers: { 'content-type': 'application/json' } ${opts.tlsOptions ? `, ${opts.tlsOptions}` : ''} }, (res) => {
         res.resume(); res.on('end', () => { console.log('OK ' + res.statusCode); process.exit(0); });
       });
       req.on('error', (e) => { console.log('ERR ' + (e.code || e.message)); process.exit(0); });
       req.end('{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}');`;
  const name = () => join(dir, `child-${Math.random().toString(16).slice(2)}.cjs`);
  let file = name();
  writeFileSync(file, request);
  if (opts.from) {
    const inner = file;
    file = name();
    writeFileSync(
      file,
      opts.from === 'worker'
        ? `new (require('worker_threads').Worker)(${JSON.stringify(inner)}, { execArgv: [] });`
        : `require('child_process').execFile(process.execPath, [${JSON.stringify(inner)}], { env: process.env },
             (_e, out, err) => { process.stdout.write(out); process.stderr.write(err); });`,
    );
  }
  // Not spawnSync: the endpoints live in this process and must keep answering while the child runs.
  return new Promise<{ status: number | null; out: string; err: string }>((resolve) => {
    const child = execFile(
      process.execPath,
      [...(opts.preload ? ['--require', PRELOAD] : []), file],
      {
        env: {
          PATH: process.env.PATH ?? '',
          NODE_EXTRA_CA_CERTS: caFile,
          ...(opts.nodeOptions ? { NODE_OPTIONS: `--require ${PRELOAD}` } : {}),
        },
        encoding: 'utf8',
        timeout: 20_000,
      },
      (_e, stdout, stderr) => resolve({ status: child.exitCode, out: `${stdout}`.trim(), err: `${stderr}`.trim() }),
    );
  });
}

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'bundler-tls-'));
  // Throwaway self-signed test certificate, generated per run (never committed).
  execFileSync(
    'openssl',
    [
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
      '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
      '-keyout', join(dir, 'k.pem'), '-out', join(dir, 'c.pem'),
    ],
    { stdio: 'ignore' },
  );
  caFile = join(dir, 'c.pem');
  const pem = { cert: readFileSync(caFile, 'utf8'), key: readFileSync(join(dir, 'k.pem'), 'utf8') };
  // The two TLS group lists the test endpoints offer.
  hybrid = await endpoint(pem, 'X25519MLKEM768');
  classical = await endpoint(pem, 'X25519');
});

afterAll(async () => {
  await hybrid?.close();
  await classical?.close();
});

describe('bundler process: outbound TLS is 1.3 with the hybrid group only', () => {
  it('fixture: without the preload, a default client reaches the classical-only endpoint', async () => {
    const r = await childPost(classical.port, { preload: false });
    expect(r.out).toBe('OK 200');
  });

  it('with the preload, a default https.request completes against the hybrid endpoint', async () => {
    const before = hybrid.requests();
    const r = await childPost(hybrid.port, { preload: true });
    expect(r.err).toBe('');
    expect(r.out).toBe('OK 200');
    expect(hybrid.requests()).toBe(before + 1);
  });

  it('with the preload, a classical-only endpoint is refused and no request reaches it', async () => {
    const before = classical.requests();
    const r = await childPost(classical.port, { preload: true });
    expect(r.out).toMatch(/^ERR /);
    expect(r.out).not.toContain('ENOENT');
    expect(classical.requests()).toBe(before);
  });

  it('a caller cannot ask for a weaker handshake: its own group list and version are overridden', async () => {
    const before = classical.requests();
    for (const tlsOptions of [
      `ecdhCurve: 'X25519'`,
      `ecdhCurve: 'X25519MLKEM768:X25519'`,
      `ecdhCurve: 'auto'`,
      `minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2'`,
      `agent: new https.Agent({ ecdhCurve: 'X25519' })`,
    ]) {
      const r = await childPost(classical.port, { preload: true, tlsOptions });
      expect(r.out, tlsOptions).toMatch(/^ERR /);
    }
    expect(classical.requests()).toBe(before);
    // The same options against the hybrid endpoint still complete (they are overridden, not fatal).
    expect((await childPost(hybrid.port, { preload: true, tlsOptions: `ecdhCurve: 'X25519'` })).out).toBe('OK 200');
  });

  it('the global fetch in the same process is held to the same rule', async () => {
    const before = classical.requests();
    expect((await childPost(classical.port, { preload: true, viaFetch: true })).out).toMatch(/^ERR /);
    expect(classical.requests()).toBe(before);
    expect((await childPost(hybrid.port, { preload: true, viaFetch: true })).out).toBe('OK 200');
  });

  it('fixture: with the preload on the command line only, a spawned node child is not held to the rule', async () => {
    const r = await childPost(classical.port, { preload: true, from: 'spawned-child' });
    expect(r.out).toBe('OK 200');
  });

  it('with the preload also in NODE_OPTIONS, a spawned node child and a Worker with no exec arguments are held to it', async () => {
    const before = classical.requests();
    for (const from of ['spawned-child', 'worker'] as const) {
      const refused = await childPost(classical.port, { preload: true, nodeOptions: true, from });
      expect(refused.out, from).toMatch(/^ERR /);
      const ok = await childPost(hybrid.port, { preload: true, nodeOptions: true, from });
      expect(ok.err, from).toBe('');
      expect(ok.out, from).toBe('OK 200');
    }
    expect(classical.requests()).toBe(before);
  });

  it('naming the preload twice (command line and NODE_OPTIONS) starts cleanly and holds the rule', async () => {
    const ok = await childPost(hybrid.port, { preload: true, nodeOptions: true });
    expect(ok.err).toBe('');
    expect(ok.out).toBe('OK 200');
    expect((await childPost(classical.port, { preload: true, nodeOptions: true })).out).toMatch(/^ERR /);
  });

  it('a runtime without the group refuses to start instead of falling back', () => {
    const r = spawnSync(process.execPath, ['--require', PRELOAD, '-e', 'console.log("started")'], {
      env: { PATH: process.env.PATH ?? '', CITRATE_PQ_TLS_GROUP_SELFTEST: 'NOT_A_GROUP' },
      encoding: 'utf8',
    });
    expect(r.status).toBe(1);
    expect(r.stdout).not.toContain('started');
    expect(r.stderr).toContain('FATAL [PQ-TLS]');
  });
});

describe('tripwires: the bundler always starts under the preload, on a pinned runtime', () => {
  const entrypoint = readFileSync(join(ROOT, 'scripts', 'citrate-bundler-entrypoint.sh'), 'utf8');
  const dockerfile = readFileSync(join(ROOT, 'Dockerfile'), 'utf8');

  it('the launch line loads the preload, with no setting that turns it off', () => {
    // On the command line for the bundler itself, and in NODE_OPTIONS so a node child or a
    // Worker it starts loads the same preload. Set in the launch line, so a NODE_OPTIONS
    // handed to the container cannot put another preload in front or leave this one out.
    expect(entrypoint).toContain(
      `LAUNCH="NODE_OPTIONS='--require \${PQ_TLS_PRELOAD}' node --require \${PQ_TLS_PRELOAD} dist/src/exec.js --config \${CFG_DIR}/bundler.config.json \${UNSAFE_FLAG} --auto"`,
    );
    expect(entrypoint).toContain('PQ_TLS_PRELOAD=/usr/local/lib/citrate/pq-tls-preload.cjs');
    // One launch line; the path is a constant, not read from the environment.
    expect(entrypoint.match(/^LAUNCH=/gm)).toHaveLength(1);
    expect(entrypoint).not.toMatch(/PQ_TLS_PRELOAD="?\$\{/);
    expect(entrypoint.match(/NODE_OPTIONS/g)).toHaveLength(1);
  });

  it('the entrypoint refuses to start when the preload is missing', () => {
    expect(entrypoint).toMatch(/if \[ ! -r "\$\{PQ_TLS_PRELOAD\}" \]; then\n\s+echo "FATAL \[PQ-TLS\]/);
  });

  it('the runtime image is pinned to a Node 22 patch release that has the group, and ships the preload', () => {
    const runtime = dockerfile.split('\n').filter((l) => /^FROM .* AS runtime$/.test(l));
    expect(runtime).toHaveLength(1);
    const m = /^FROM node:22\.(\d+)\.(\d+)-alpine(@sha256:[0-9a-f]{64})? AS runtime$/.exec(runtime[0] as string);
    expect(m, runtime[0]).not.toBeNull();
    // 22.24.0 is the release the running container was read at (OpenSSL 3.5, which has ML-KEM).
    expect(Number((m as RegExpExecArray)[1])).toBeGreaterThanOrEqual(24);
    expect(dockerfile).toContain(
      'COPY --chown=root:root scripts/pq-tls-preload.cjs /usr/local/lib/citrate/pq-tls-preload.cjs',
    );
  });

  it('the preload sets the version floor and the one group, and has no off switch', () => {
    const src = readFileSync(PRELOAD, 'utf8');
    expect(src).toContain("const GROUP = 'X25519MLKEM768';");
    expect(src).toContain("const MIN_VERSION = 'TLSv1.3';");
    expect(src).not.toMatch(/process\.env\.(?!CITRATE_PQ_TLS_GROUP_SELFTEST\b)/);
  });
});
