import assert from 'node:assert/strict';
import { test } from 'node:test';
import backupHandler from '../api/notes/backup.js';
import restoreHandler from '../api/notes/restore.js';
import restorePreviewHandler from '../api/notes/restore/preview.js';
import { canManageNoteBackup } from '../src/note-backup-context.mjs';

function response() {
  return { headers: {}, setHeader(key, value) { this.headers[key] = value; },
    status(code) { this.code = code; return this; }, json(body) { this.body = body; return this; } };
}

test('backup and restore endpoints reject anonymous, CSRF and invalid requests', async () => {
  for (const handler of [backupHandler, restoreHandler, restorePreviewHandler]) {
    let res = response();
    await handler({ method: 'POST', headers: { 'content-type': 'application/json',
      origin: 'https://alephdefense.vercel.app', 'x-byteback-request': '1' },
    body: { id: '00000000-0000-4000-8000-000000000001' } }, res);
    assert.equal(res.code, 401);
    assert.deepEqual(res.body, { error: 'UNAUTHORIZED' });

    res = response();
    await handler({ method: 'POST', headers: { 'content-type': 'application/json',
      cookie: '__Host-byteback_session=' + 'a'.repeat(43), origin: 'https://attacker.example' },
    body: { id: '00000000-0000-4000-8000-000000000001' } }, res);
    assert.equal(res.code, 403);
    assert.deepEqual(res.body, { error: 'FORBIDDEN' });

    res = response();
    await handler({ method: 'GET', headers: {} }, res);
    assert.equal(res.code, 405);
    assert.equal(res.headers.Allow, 'POST');
  }
});

test('only the verified B test identity can use the judge-only recovery flow', () => {
  assert.equal(canManageNoteBackup({ kind: 'judge', identity: 'b', userId: '00000000-0000-4000-8000-00000000000b' }), true);
  assert.equal(canManageNoteBackup({ kind: 'judge', identity: 'a', userId: '00000000-0000-4000-8000-00000000000a' }), false);
  assert.equal(canManageNoteBackup({ kind: 'student', userId: 'verified-id' }), true);
  assert.equal(canManageNoteBackup(null), false);
});

test('backup and restore accept only a note identifier in the request body', async () => {
  for (const handler of [backupHandler, restoreHandler, restorePreviewHandler]) {
    const res = response();
    await handler({ method: 'POST', headers: { 'content-type': 'application/json' },
      body: { id: '00000000-0000-4000-8000-000000000001', owner_id: 'forged' } }, res);
    assert.equal(res.code, 400);
    assert.deepEqual(res.body, { error: 'INVALID_REQUEST' });
  }
});
