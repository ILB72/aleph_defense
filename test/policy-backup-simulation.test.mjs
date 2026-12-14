import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compareExercisePolicy, makeExerciseSnapshot, restoreExercisePolicy, verifyExerciseSnapshot } from '../scripts/policy-backup-simulation.mjs';

test('a policy exercise restores only a snapshot matching the independent digest', () => {
  const original = '{"rules":["device_registered","step_up_required"]}';
  const saved = makeExerciseSnapshot(original);
  const trustedDigest = saved.digest;
  const changed = original.replace('step_up_required', 'training_change');
  assert.notEqual(changed, original);
  assert.deepEqual(verifyExerciseSnapshot(saved, trustedDigest), { ok: true, policyText: original });
  assert.deepEqual(verifyExerciseSnapshot({ policyText: changed }, trustedDigest), { ok: false });
  assert.deepEqual(verifyExerciseSnapshot(null, trustedDigest), { ok: false });
  assert.deepEqual(verifyExerciseSnapshot(saved, '0'.repeat(64)), { ok: false });
  assert.deepEqual(verifyExerciseSnapshot(saved, 'invalid'), { ok: false });
  assert.throws(() => makeExerciseSnapshot(''), TypeError);
});

test('policy differences are reported only after validating the saved copy', () => {
  const saved = makeExerciseSnapshot('first\nsecond\nthird');
  assert.deepEqual(compareExercisePolicy('first\nchanged\nthird', saved, saved.digest), { ok: true, changedLines: [2] });
  assert.deepEqual(compareExercisePolicy('first\nsecond\nthird', saved, saved.digest), { ok: true, changedLines: [] });
  assert.deepEqual(compareExercisePolicy('first\nchanged\nthird', saved, '0'.repeat(64)), { ok: false });
  assert.deepEqual(restoreExercisePolicy(saved, saved.digest), { ok: true, policyText: 'first\nsecond\nthird' });
  assert.deepEqual(restoreExercisePolicy(saved, '0'.repeat(64)), { ok: false });
});
