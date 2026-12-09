/**
 * Review follow-up (REVIEWER-APPS, non-blocking on #16): the seed file is opened with
 * O_NOFOLLOW (no lstat/open race: a symlink swapped in after a check is refused by the open
 * itself), must be owned by the service's own uid, and the checks run on the opened fd.
 * The compose default trusts X-Real-IP only from Caddy's fixed address on the dedicated
 * caddy<->sponsor network, not from every private range.
 */
import { readFileSync, symlinkSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import { loadSponsorKey } from '../src/sponsor-key.js';
import { testSeedHex, writeSeedFile } from './helpers.js';

describe('seed file custody', () => {
  it('refuses a file not owned by the service uid', () => {
    const p = writeSeedFile(testSeedHex(), 0o600);
    const me = process.getuid?.() ?? 0;
    expect(() => loadSponsorKey(p, { uid: me + 1 })).toThrow(/owned by the service user/);
    expect(loadSponsorKey(p, { uid: me }).publicKey.length).toBe(1952);
  });

  it('a symlink is refused by the open itself (O_NOFOLLOW)', () => {
    const p = writeSeedFile(testSeedHex(), 0o600);
    const link = join(dirname(p), 'via-link.seed');
    symlinkSync(p, link);
    expect(() => loadSponsorKey(link)).toThrow(/regular file/);
  });
});

describe('compose: trusted proxy default', () => {
  const compose = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'docker-compose.yml'), 'utf8');
  it('trusts only Caddy on the dedicated sponsor edge network', () => {
    const m = /SPONSOR_TRUSTED_PROXIES: \$\{SPONSOR_TRUSTED_PROXIES:-([^}]*)\}/.exec(compose);
    expect(m?.[1]).toBe('172.31.250.2/32');
    expect(compose).toMatch(/sponsor_edge:[\s\S]*subnet: 172\.31\.250\.0\/29/);
    expect(compose).toMatch(/ipv4_address: 172\.31\.250\.2/);
  });
});
