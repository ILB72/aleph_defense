import { createHash, timingSafeEqual } from 'node:crypto';

// Memory-only exercise. The digest must come from an independently trusted source.
export function makeExerciseSnapshot(policyText) {
  if (typeof policyText !== 'string' || policyText.length === 0 || policyText.length > 1_000_000) {
    throw new TypeError('invalid_policy');
  }
  return { policyText, digest: createHash('sha256').update(policyText, 'utf8').digest('hex') };
}

export function verifyExerciseSnapshot(snapshot, trustedDigest) {
  if (!snapshot || typeof snapshot.policyText !== 'string' || snapshot.policyText.length === 0
      || snapshot.policyText.length > 1_000_000 || typeof trustedDigest !== 'string'
      || !/^[a-f0-9]{64}$/u.test(trustedDigest)) return { ok: false };
  const actual = createHash('sha256').update(snapshot.policyText, 'utf8').digest();
  if (!timingSafeEqual(actual, Buffer.from(trustedDigest, 'hex'))) return { ok: false };
  return { ok: true, policyText: snapshot.policyText };
}

// Returns line numbers only; does not write, restore, or print policy contents.
export function compareExercisePolicy(currentText, snapshot, trustedDigest) {
  if (typeof currentText !== 'string' || currentText.length > 1_000_000) return { ok: false };
  const verified = verifyExerciseSnapshot(snapshot, trustedDigest);
  if (!verified.ok) return { ok: false };
  const savedLines = verified.policyText.split('\n');
  const currentLines = currentText.split('\n');
  const changedLines = [];
  for (let i = 0; i < Math.max(savedLines.length, currentLines.length); i++) {
    if (savedLines[i] !== currentLines[i]) changedLines.push(i + 1);
  }
  return { ok: true, changedLines };
}

// Returns verified text to the caller; it never writes over a live policy file.
export function restoreExercisePolicy(snapshot, trustedDigest) {
  const verified = verifyExerciseSnapshot(snapshot, trustedDigest);
  return verified.ok ? { ok: true, policyText: verified.policyText } : { ok: false };
}
