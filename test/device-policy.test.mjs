import assert from 'node:assert/strict';
import { test } from 'node:test';
import { decide, RULE_IDS } from '../src/decider.mjs';
import { fixtureRequests } from '../scripts/fixture-7.mjs';

test('only an explicitly registered device is accepted', async () => {
  for (const value of [false, undefined, null, 'true', 1]) {
    const result = await decide({ requestId: 'fixture-id', deviceRegistered: value });
    assert.equal(result.decision, 'deny');
    assert.equal(result.reasonCode, 'device_not_registered');
    assert.deepEqual(result.ruleIds, ['device_registered']);
    assert.deepEqual(Object.keys(result).sort(), ['decision', 'reasonCode', 'requestId', 'ruleIds', 'schema']);
  }
  const result = await decide({ ...fixtureRequests().normal, requestId: 'fixture-id', deviceRegistered: true });
  assert.equal(result.decision, 'allow');
  assert.equal(result.reasonCode, 'approved');
  assert.equal(result.requestId, 'fixture-id');
  assert.ok(RULE_IDS.includes('device_registered'));
});
