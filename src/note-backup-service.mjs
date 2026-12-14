import { createHash, timingSafeEqual } from 'node:crypto';

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;

export function noteSnapshotDigest(note) {
  const canonical = JSON.stringify([note.id, note.owner_id, note.title, note.content]);
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function validDigest(actual, expected) {
  if (typeof expected !== 'string' || !/^[a-f0-9]{64}$/u.test(expected)) return false;
  return timingSafeEqual(Buffer.from(actual, 'hex'), Buffer.from(expected, 'hex'));
}

function changedFields(saved, current) {
  if (!current) return ['note'];
  const fields = [];
  if (saved.title !== current.title) fields.push('title');
  if (saved.content !== current.content) fields.push('body');
  return fields;
}

export function createNoteBackupService(repository) {
  return {
    async backup({ id, ownerId }) {
      if (!uuid.test(id ?? '') || !uuid.test(ownerId ?? '')) return { status: 400, body: { error: 'INVALID_REQUEST' } };
      let note;
      try { note = await repository.getOwnedNote(id, ownerId); } catch { return { status: 503, body: { error: 'BACKUP_UNAVAILABLE' } }; }
      if (!note) return { status: 404, body: { error: 'NOT_FOUND' } };
      const snapshot = {
        note_id: id, owner_id: ownerId, title: note.title, content: note.content,
        content_sha256: noteSnapshotDigest(note),
      };
      try {
        await repository.saveBackup(snapshot);
        await repository.writeAudit({ note_id: id, owner_id: ownerId, action: 'backup_created' });
      } catch { return { status: 503, body: { error: 'BACKUP_UNAVAILABLE' } }; }
      return { status: 201, body: { id } };
    },

    async restore(input) {
      const { id, ownerId } = input ?? {};
      if (!uuid.test(id ?? '') || !uuid.test(ownerId ?? '')) return { status: 400, body: { error: 'INVALID_REQUEST' } };
      let saved;
      try { saved = await repository.getBackup(id, ownerId); } catch { return { status: 503, body: { error: 'RESTORE_UNAVAILABLE' } }; }
      if (!saved) return { status: 404, body: { error: 'NOT_FOUND' } };
      const note = { id: saved.note_id, owner_id: saved.owner_id, title: saved.title, content: saved.content };
      if (!validDigest(noteSnapshotDigest(note), saved.content_sha256)) {
        try { await repository.writeAudit({ note_id: id, owner_id: ownerId, action: 'restore_rejected' }); } catch { /* generic rejection */ }
        return { status: 409, body: { error: 'BACKUP_INVALID' } };
      }
      try {
        const current = await repository.getNote(id);
        if (current && current.owner_id !== ownerId) return { status: 404, body: { error: 'NOT_FOUND' } };
        const currentHash = current ? noteSnapshotDigest(current) : null;
        if (Object.hasOwn(input, 'expectedCurrentHash') && input.expectedCurrentHash !== currentHash) {
          try { await repository.writeAudit({ note_id: id, owner_id: ownerId, action: 'restore_rejected' }); } catch { /* generic conflict */ }
          return { status: 409, body: { error: 'STATE_CHANGED' } };
        }
        if (current) await repository.updateOwnedNote(id, ownerId, note);
        else await repository.insertNote(note);
        const restored = await repository.getNote(id);
        if (!restored || restored.owner_id !== ownerId
            || !validDigest(noteSnapshotDigest(restored), saved.content_sha256)) throw new Error('restore_verification_failed');
        await repository.writeAudit({ note_id: id, owner_id: ownerId, action: 'restore_succeeded' });
      } catch { return { status: 503, body: { error: 'RESTORE_UNAVAILABLE' } }; }
      return { status: 200, body: { id } };
    },

    async preview({ id, ownerId }) {
      if (!uuid.test(id ?? '') || !uuid.test(ownerId ?? '')) return { status: 400, body: { error: 'INVALID_REQUEST' } };
      let saved;
      try { saved = await repository.getBackup(id, ownerId); } catch { return { status: 503, body: { error: 'RESTORE_UNAVAILABLE' } }; }
      if (!saved) return { status: 404, body: { error: 'NOT_FOUND' } };
      const backup = { id: saved.note_id, owner_id: saved.owner_id, title: saved.title, content: saved.content };
      if (!validDigest(noteSnapshotDigest(backup), saved.content_sha256)) {
        try { await repository.writeAudit({ note_id: id, owner_id: ownerId, action: 'restore_rejected' }); } catch { /* generic rejection */ }
        return { status: 409, body: { error: 'BACKUP_INVALID' } };
      }
      try {
        const current = await repository.getNote(id);
        if (current && current.owner_id !== ownerId) return { status: 404, body: { error: 'NOT_FOUND' } };
        const currentHash = current ? noteSnapshotDigest(current) : null;
        return { status: 200, body: {
          id, backupVersion: saved.created_at, backupHash: saved.content_sha256,
          currentHash, changedFields: changedFields(backup, current),
        } };
      } catch { return { status: 503, body: { error: 'RESTORE_UNAVAILABLE' } }; }
    },
  };
}
