import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createNoteBackupService, noteSnapshotDigest } from '../src/note-backup-service.mjs';

const id = '00000000-0000-4000-8000-000000000001';
const ownerA = '00000000-0000-4000-8000-00000000000a';
const ownerB = '00000000-0000-4000-8000-00000000000b';

function fixture() {
  const notes = new Map([[id, { id, owner_id: ownerB, title: 'virtual', content: 'training' }]]);
  const backups = new Map();
  const audit = [];
  return {
    notes, backups, audit,
    service: createNoteBackupService({
      getOwnedNote: async (noteId, ownerId) => notes.get(noteId)?.owner_id === ownerId ? { ...notes.get(noteId) } : null,
    saveBackup: async row => backups.set(row.note_id + ':' + row.owner_id, { ...row, created_at: '2026-12-14T00:00:00.000Z' }),
      getBackup: async (noteId, ownerId) => backups.get(noteId + ':' + ownerId) ?? null,
      getNote: async noteId => notes.get(noteId) ?? null,
      updateOwnedNote: async (noteId, ownerId, row) => {
        if (notes.get(noteId)?.owner_id !== ownerId) throw new Error('missing');
        notes.set(noteId, { ...row });
      },
      insertNote: async row => {
        if (notes.has(row.id)) throw new Error('duplicate');
        notes.set(row.id, { ...row });
      },
      writeAudit: async row => audit.push({ ...row }),
    }),
  };
}

test('backs up a caller-owned note privately and restores one exact row with audit', async () => {
  const f = fixture();
  assert.deepEqual(await f.service.backup({ id, ownerId: ownerB }), { status: 201, body: { id } });
  assert.equal(f.backups.size, 1);
  f.notes.get(id).content = 'modified';
  const other = { id: '00000000-0000-4000-8000-000000000002', owner_id: ownerA, title: 'other', content: 'other' };
  f.notes.set(other.id, other);
  assert.deepEqual(await f.service.restore({ id, ownerId: ownerB }), { status: 200, body: { id } });
  assert.equal(f.notes.get(id).content, 'training');
  assert.deepEqual(f.notes.get(other.id), other);
  assert.deepEqual(f.audit.map(event => event.action), ['backup_created', 'restore_succeeded']);
});

test('rejects another owner, missing and tampered backups without returning note content', async () => {
  const f = fixture();
  assert.equal((await f.service.backup({ id, ownerId: ownerA })).status, 404);
  assert.equal((await f.service.restore({ id, ownerId: ownerB })).status, 404);
  await f.service.backup({ id, ownerId: ownerB });
  f.backups.get(id + ':' + ownerB).content = 'tampered';
  const rejected = await f.service.restore({ id, ownerId: ownerB });
  assert.deepEqual(rejected, { status: 409, body: { error: 'BACKUP_INVALID' } });
  assert.equal(JSON.stringify(rejected).includes('tampered'), false);
  assert.equal(f.audit.at(-1).action, 'restore_rejected');
});

test('refuses invalid identifiers and does not overwrite a note owned by someone else', async () => {
  const f = fixture();
  assert.equal((await f.service.backup({ id: 'not-a-uuid', ownerId: ownerB })).status, 400);
  await f.service.backup({ id, ownerId: ownerB });
  f.notes.get(id).owner_id = ownerA;
  const rejected = await f.service.restore({ id, ownerId: ownerB });
  assert.deepEqual(rejected, { status: 404, body: { error: 'NOT_FOUND' } });
  assert.equal(f.notes.get(id).owner_id, ownerA);
});

test('snapshot integrity covers note ID, owner, title and content', () => {
  const note = { id, owner_id: ownerB, title: 'title', content: 'body' };
  const digest = noteSnapshotDigest(note);
  for (const changed of [
    { ...note, id: '00000000-0000-4000-8000-000000000002' },
    { ...note, owner_id: ownerA },
    { ...note, title: 'changed' },
    { ...note, content: 'changed' },
  ]) assert.notEqual(noteSnapshotDigest(changed), digest);
});

test('preview verifies the backup and shows versions and change fields without note contents', async () => {
  const f = fixture();
  await f.service.backup({ id, ownerId: ownerB });
  f.notes.get(id).content = 'modified';
  const preview = await f.service.preview({ id, ownerId: ownerB });
  assert.equal(preview.status, 200);
  assert.equal(preview.body.id, id);
  assert.equal(preview.body.backupVersion, '2026-12-14T00:00:00.000Z');
  assert.deepEqual(preview.body.changedFields, ['body']);
  assert.notEqual(preview.body.backupHash, preview.body.currentHash);
  assert.doesNotMatch(JSON.stringify(preview), /training|modified/u);
  const before = f.notes.get(id).content;
  const rejected = await f.service.restore({ id, ownerId: ownerB, expectedCurrentHash: '0'.repeat(64) });
  assert.equal(rejected.status, 409);
  assert.equal(f.notes.get(id).content, before);
});

test('preview and restore stop before mutation when a private backup is tampered', async () => {
  const f = fixture();
  await f.service.backup({ id, ownerId: ownerB });
  f.notes.delete(id);
  f.backups.get(id + ':' + ownerB).content = 'tampered';
  assert.equal((await f.service.preview({ id, ownerId: ownerB })).status, 409);
  assert.equal((await f.service.restore({ id, ownerId: ownerB })).status, 409);
  assert.equal(f.notes.has(id), false);
});

test('restore of a deleted note requires a deletion preview and preserves the other rows', async () => {
  const f = fixture();
  await f.service.backup({ id, ownerId: ownerB });
  const other = { id: '00000000-0000-4000-8000-000000000002', owner_id: ownerA, title: 'other', content: 'other' };
  f.notes.set(other.id, other);
  f.notes.delete(id);
  const preview = await f.service.preview({ id, ownerId: ownerB });
  assert.equal(preview.status, 200);
  assert.equal(preview.body.currentHash, null);
  assert.deepEqual(preview.body.changedFields, ['note']);
  assert.deepEqual(await f.service.restore({ id, ownerId: ownerB, expectedCurrentHash: null }),
    { status: 200, body: { id } });
  assert.equal(f.notes.get(id).owner_id, ownerB);
  assert.equal(f.notes.get(id).content, 'training');
  assert.deepEqual(f.notes.get(other.id), other);
  assert.deepEqual(f.audit.map(event => event.action), ['backup_created', 'restore_succeeded']);
});
