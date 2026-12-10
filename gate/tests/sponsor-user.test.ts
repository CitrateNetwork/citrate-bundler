/**
 * CUT-339 (owner 2026-12-09T23:38Z item 2): the paymaster sponsor runs under its OWN system user,
 * never the uid the gate and the bundler use (the image `node` user, uid 1000), and never root.
 * Red first. Reads the real deploy descriptors (the deploy-descriptors.test.ts precedent).
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

/** The text of one top-level compose service block (two-space indent). */
function service(compose: string, name: string): string {
  const lines = compose.split('\n');
  const start = lines.findIndex((l) => l === `  ${name}:`);
  if (start < 0) throw new Error(`no service ${name}`);
  let end = start + 1;
  while (end < lines.length && !/^ {2}[a-z_-]+:\s*$/.test(lines[end] as string) && !/^[a-z]/.test(lines[end] as string)) end++;
  return lines.slice(start, end).join('\n');
}

/** The last USER of a Dockerfile (the runtime user). */
function lastUser(dockerfile: string): string {
  const users = dockerfile.split('\n').filter((l) => /^USER\s+/.test(l)).map((l) => l.replace(/^USER\s+/, '').trim());
  return users[users.length - 1] ?? 'root';
}

describe('CUT-339: the sponsor runs as its own system user', () => {
  const compose = read('docker-compose.yml');
  const sponsor = service(compose, 'sponsor');
  const gate = service(compose, 'gate');

  it('compose runs the sponsor as SPONSOR_UID:SPONSOR_GID (the host citrate-sponsor user)', () => {
    const m = /^\s+user:\s*"\$\{SPONSOR_UID:-([^}]*)\}:\$\{SPONSOR_GID:-([^}]*)\}"\s*$/m.exec(sponsor);
    expect(m, 'sponsor service needs user: "${SPONSOR_UID:-...}:${SPONSOR_GID:-...}"').not.toBeNull();
    // Unset must fail closed: the fallback is not a uid/gid any container could run as.
    expect(m![1]).not.toMatch(/^\d+$/);
    expect(m![2]).not.toMatch(/^\d+$/);
  });

  it('the sponsor image never runs as root or as the gate/bundler uid', () => {
    const user = lastUser(read('sponsor/Dockerfile'));
    expect(user).toMatch(/^\d+:\d+$/);
    const [uid, gid] = user.split(':').map(Number);
    for (const v of [uid, gid]) {
      expect(v).not.toBe(0);
      expect(v).not.toBe(1000);
    }
  });

  it('differs from the gate: the gate runs as the image node user (uid 1000) and has no override', () => {
    expect(lastUser(read('gate/Dockerfile'))).toBe('node');
    expect(gate).not.toMatch(/^\s+user:/m);
    expect(sponsor).not.toMatch(/user:\s*"?(node|root|0|1000)\b/);
  });

  it('the key files reach the sponsor read-only, and only the sponsor', () => {
    expect(sponsor).toMatch(/:\/run\/secrets\/sponsor\.seed:ro/);
    expect(sponsor).toMatch(/:\/run\/secrets\/kyc-status\.secret:ro/);
    for (const other of ['gate', 'bundler', 'caddy', 'redis']) {
      expect(service(compose, other)).not.toMatch(/citrate-paymaster-sponsor|sponsor\.seed|kyc-status\.secret/);
    }
  });

  it('DEPLOY.md hands the key files to citrate-sponsor, never to uid 1000', () => {
    const deploy = read('DEPLOY.md');
    expect(deploy).not.toMatch(/chown 1000:1000 \/etc\/citrate-paymaster-sponsor/);
    expect(deploy).not.toMatch(/install -d -m 700 -o 1000 -g 1000 \/etc\/citrate-paymaster-sponsor/);
    expect(deploy).toMatch(/chown citrate-sponsor:citrate-sponsor \/etc\/citrate-paymaster-sponsor\/sponsor\.seed/);
    expect(deploy).toMatch(/chown citrate-sponsor:citrate-sponsor \/etc\/citrate-paymaster-sponsor\/kyc-status\.secret/);
    expect(deploy).toMatch(/useradd --system[^\n]*citrate-sponsor/);
  });
});
