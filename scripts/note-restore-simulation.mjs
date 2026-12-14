import { verifyExerciseSnapshot } from './policy-backup-simulation.mjs';

// Memory-only exercise. It does not access the database or log note contents.
export function simulateNoteRestore({ notes, snapshot, trustedDigest, expectedId, expectedOwner } = {}) {
  if (!Array.isArray(notes) || typeof expectedId !== 'string' || !expectedId
      || typeof expectedOwner !== 'string' || !expectedOwner) return { ok: false };
  const verified = verifyExerciseSnapshot(snapshot, trustedDigest);
  if (!verified.ok) return { ok: false };
  let saved;
  try { saved = JSON.parse(verified.policyText); } catch { return { ok: false }; }
  if (!saved || typeof saved !== 'object' || Array.isArray(saved)
      || saved.id !== expectedId || saved.owner_id !== expectedOwner
      || typeof saved.title !== 'string' || typeof saved.body !== 'string') return { ok: false };
  const matches = notes.filter(note => note?.id === expectedId);
  if (matches.length > 1 || (matches.length === 1 && matches[0].owner_id !== expectedOwner)) return { ok: false };
  const restored = { id: saved.id, owner_id: saved.owner_id, title: saved.title, body: saved.body };
  const result = matches.length === 1 ? notes.map(note => note?.id === expectedId ? restored : note) : [...notes, restored];
  return { ok: true, notes: result };
}
