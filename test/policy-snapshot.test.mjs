import assert from 'node:assert/strict';
import { test } from 'node:test';
import { currentPolicyText } from '../scripts/policy-snapshot.mjs';
import { compareExercisePolicy, makeExerciseSnapshot, restoreExercisePolicy, verifyExerciseSnapshot } from '../scripts/policy-backup-simulation.mjs';
import config from '../aleph.config.json' with { type: 'json' };

test('the policy snapshot source includes the decider, explicit routes and database access policy', async () => {
  const text = await currentPolicyText();
  const snapshot = JSON.parse(text);
  assert.ok(snapshot.decider.includes('RULE_IDS'));
  assert.deepEqual(snapshot.allowedRoutes, config.allowedRoutes);
  assert.ok(snapshot.databasePolicy.includes('byteback_note_backups'));
  assert.ok(snapshot.databasePolicy.includes('service_role'));
  assert.equal(snapshot.databasePolicy.includes('SAMPLE_NOTE_1'), false);
});

test('a changed test policy copy is diffed and restored only after digest verification', async () => {
  const original = await currentPolicyText();
  const backup = makeExerciseSnapshot(original);
  const changed = original.replace('device_registered', 'training_device_registered');
  assert.notEqual(changed, original);
  const comparison = compareExercisePolicy(changed, backup, backup.digest);
  assert.equal(comparison.ok, true);
  assert.ok(comparison.changedLines.length > 0);
  assert.deepEqual(restoreExercisePolicy(backup, backup.digest), { ok: true, policyText: original });
  assert.deepEqual(verifyExerciseSnapshot(backup, '0'.repeat(64)), { ok: false });
  assert.deepEqual(restoreExercisePolicy(backup, '0'.repeat(64)), { ok: false });
});
