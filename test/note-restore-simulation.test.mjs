import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeExerciseSnapshot } from '../scripts/policy-backup-simulation.mjs';
import { simulateNoteRestore } from '../scripts/note-restore-simulation.mjs';

test('memory-only restore verifies hash, target and owner without mutating other notes', () => {
  const savedNote = { id: 'exercise-b', owner_id: 'owner-b', title: 'fixture', body: 'fixture' };
  const snapshot = makeExerciseSnapshot(JSON.stringify(savedNote));
  const other = { id: 'exercise-a', owner_id: 'owner-a', title: 'other', body: 'other' };
  const current = { ...savedNote, title: 'changed' };
  const notes = [other, current];
  const args = { notes, snapshot, trustedDigest: snapshot.digest, expectedId: savedNote.id, expectedOwner: savedNote.owner_id };
  const restored = simulateNoteRestore(args);
  assert.equal(restored.ok, true);
  assert.deepEqual(restored.notes, [other, savedNote]);
  assert.equal(current.title, 'changed');
  assert.strictEqual(restored.notes[0], other);
  assert.deepEqual(simulateNoteRestore({ ...args, trustedDigest: '0'.repeat(64) }), { ok: false });
  assert.deepEqual(simulateNoteRestore({ ...args, expectedOwner: 'owner-a' }), { ok: false });
  assert.deepEqual(simulateNoteRestore({ ...args, expectedId: 'exercise-a' }), { ok: false });
  assert.deepEqual(simulateNoteRestore({ ...args, notes: [other, { ...current, owner_id: 'owner-a' }] }), { ok: false });
  assert.deepEqual(simulateNoteRestore({ ...args, notes: [other, current, current] }), { ok: false });
  assert.deepEqual(simulateNoteRestore({ ...args, snapshot: null }), { ok: false });
  const invalid = makeExerciseSnapshot('not-json');
  assert.deepEqual(simulateNoteRestore({ ...args, snapshot: invalid, trustedDigest: invalid.digest }), { ok: false });
  const added = simulateNoteRestore({ ...args, notes: [other] });
  assert.deepEqual(added.notes, [other, savedNote]);
});
