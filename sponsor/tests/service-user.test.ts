/**
 * CUT-339: the sponsor refuses to run as root or as the uid the gate and the bundler use (1000),
 * and its key files must belong to the uid it runs as (so only it can read them). Red first.
 */
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

import { loadKycSecret } from '../src/kyc-check.js';
import { assertServiceUser, SHARED_UIDS } from '../src/service-user.js';

describe('the sponsor\'s own system user', () => {
  it('refuses root and the shared node uid (1000)', () => {
    expect(SHARED_UIDS).toEqual([0, 1000]);
    expect(() => assertServiceUser(0)).toThrow(/own system user/);
    expect(() => assertServiceUser(1000)).toThrow(/own system user/);
  });

  it('accepts a dedicated uid', () => {
    expect(() => assertServiceUser(10001)).not.toThrow();
    expect(() => assertServiceUser(998)).not.toThrow();
  });

  it('refuses when the uid cannot be known (fail closed)', () => {
    expect(() => assertServiceUser(undefined)).toThrow(/own system user/);
  });

  it('the identity service secret must be owned by the sponsor\'s uid (like the seed)', () => {
    const d = mkdtempSync(join(tmpdir(), 'svc-user-'));
    const f = join(d, 'kyc-status.secret');
    writeFileSync(f, 'sponsor-kyc-fixture-0123456789abcdef', { mode: 0o400 });
    const me = process.getuid?.() ?? 0;
    expect(() => loadKycSecret(f, { uid: me + 1 })).toThrow(/owned by the service user/);
    expect(loadKycSecret(f, { uid: me })).toBe('sponsor-kyc-fixture-0123456789abcdef');
  });
});
