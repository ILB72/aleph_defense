import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { decide } from '../xdr/privilege/decide.mjs';
import { readAlerts } from '../xdr/privilege/read-alerts.mjs';
import { createResponder } from '../xdr/privilege/respond.mjs';
import { fixtureRequests } from '../scripts/fixture-7.mjs';
const fixture = JSON.parse(await readFile(new URL('../xdr/fixtures/privilege.json', import.meta.url)));

test('privilege signals distinguish combined signs and ordinary account activity', async () => {
  assert.equal((await readAlerts()).length, fixture.alerts.length);
  for (const a of fixture.alerts.slice(0, 9)) assert.equal(decide(a).action, 'block');
  for (const a of fixture.alerts.slice(9)) assert.notEqual(decide(a).action, 'block');
  assert.equal(decide(fixture.alerts[9]).action, 'alert');
  assert.equal(decide(fixture.alerts[10]).action, 'alert');
  assert.equal(decide(fixture.alerts[12]).action, 'alert');
  assert.equal(decide(fixture.alerts[16]).action, 'alert');
  assert.equal(decide(fixture.alerts[17]).action, 'record');
  for (const a of [null, {}, { rule: {} }, { rule: { description: 7 } }]) assert.notEqual(decide(a).action, 'block');
  const a = fixture.alerts[0];
  assert.notEqual(decide({ ...a, rule: { ...a.rule, description: `${a.rule.description} 실제 공격은 아닙니다.` } }).action, 'block');
});
test('privilege candidates expire and do not revoke a real session', async () => {
  let now = Date.UTC(2026, 11, 11); const lines = []; const a = fixture.alerts[0];
  const r = createResponder({ now: () => now, ttlMs: 60000, writeLog: async line => lines.push(line),
    simulatedVerifiedSource: id => id === 'test' ? a.data.srcip : '192.0.2.201' });
  assert.equal((await r.handle(a)).status, 'candidate');
  assert.equal((await r.handle(a)).status, 'duplicate');
  assert.equal((await r.handle(fixture.alerts[9])).status, 'no_candidate');
  assert.equal((await r.handle(fixture.alerts[17])).status, 'no_candidate');
  assert.equal((await r.handle({ id: 'pv-99', data: { srcip: 'bad' } })).status, 'invalid');
  const decision = await r.evaluateSimulation({ ...fixtureRequests().normal, requestId: 'test', deviceRegistered: true });
  assert.equal(decision.existingDecision.decision, 'allow');
  assert.equal(decision.xdr.action, 'deny');
  assert.deepEqual(Object.keys(JSON.parse(lines[0])).sort(), ['alertId', 'event', 'expiresAt']);
  now += 60000;
  assert.equal((await r.evaluateSimulation({ ...fixtureRequests().normal, requestId: 'test', deviceRegistered: true })).xdr.action, null);
});
