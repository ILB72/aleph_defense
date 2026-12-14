import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import config from '../aleph.config.json' with { type: 'json' };

test('step 10 route config matches the protected backup and restore endpoints', async () => {
  assert.ok(config.step >= 10);
  assert.equal(config.step, 12);
  assert.equal(config.restoreRoute, 'POST /api/notes/restore');
  for (const route of ['POST /api/notes/backup', 'POST /api/notes/restore/preview', 'POST /api/notes/restore']) {
    assert.ok(config.allowedRoutes.includes(route));
  }
  assert.ok(config.allowedRoutes.includes('GET /api/operations'));
  assert.equal(config.identityProvider.issuer, 'https://tqjhovemydjqdgnrtolo.supabase.co/auth/v1');
  assert.equal(config.originalApiUrl, 'https://tqjhovemydjqdgnrtolo.supabase.co/rest/v1/notes');
  const sql = await readFile(new URL('../supabase/notes-backup.sql', import.meta.url), 'utf8');
  assert.match(sql, /enable row level security/iu);
  assert.match(sql, /revoke all .* from public, anon, authenticated/isu);
  assert.match(sql, /grant select, insert, update .* to service_role/isu);
  assert.match(sql, /grant select, insert .* to service_role/isu);
  assert.doesNotMatch(sql, /auth\.users|delete from public\.notes|update public\.notes/iu);
});
