import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fixtureRequests } from '../scripts/fixture-7.mjs';
import { decide } from '../src/decider.mjs';

test('fixture models additional verification without claiming real reauthentication', async () => {
  const { normal, suspicious } = fixtureRequests();
  assert.equal((await decide(normal)).decision, 'allow');
  const result = await decide(suspicious);
  assert.equal(result.decision, 'step_up');
  assert.equal(result.reasonCode, 'step_up_required');
  assert.equal((await decide({ ...suspicious, stepUp: { verified: true, authAgeSeconds: 60 } })).decision, 'allow');
  for (const age of [-1, 901, null, '60']) {
    assert.equal((await decide({ ...suspicious, stepUp: { verified: true, authAgeSeconds: age } })).decision, 'step_up');
  }
  assert.equal((await decide({ ...suspicious, deviceRegistered: false })).decision, 'deny');
  assert.equal((await decide({ ...normal, signals: { ...normal.signals, source: 'none', network: 'unknown' } })).decision, 'allow');
});
