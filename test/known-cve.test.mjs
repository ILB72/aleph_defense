import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { decide } from '../xdr/known-cve/decide.mjs';
import { readAlerts } from '../xdr/known-cve/read-alerts.mjs';
import { createResponder } from '../xdr/known-cve/respond.mjs';
import { fixtureRequests } from '../scripts/fixture-7.mjs';

const fixture = JSON.parse(await readFile(new URL('../xdr/fixtures/known-cve.json', import.meta.url)));
test('known CVE signals distinguish complete lookup from names and normal events', async () => {
  assert.equal((await readAlerts()).length, fixture.alerts.length);
  for (const a of fixture.alerts.slice(0, 8)) assert.equal(decide(a).action, 'block');
  for (const a of fixture.alerts.slice(8)) assert.notEqual(decide(a).action, 'block');
  assert.equal(decide(fixture.alerts[14]).action, 'alert');
  assert.equal(decide(fixture.alerts[12]).action, 'alert');
  assert.equal(decide(fixture.alerts[15]).action, 'alert');
  assert.equal(decide(fixture.alerts[9]).action, 'alert');
  assert.equal(decide(fixture.alerts[8]).action, 'alert');
  assert.equal(decide(fixture.alerts[10]).action, 'alert');
  assert.equal(decide(fixture.alerts[11]).action, 'alert');
  assert.equal(decide(fixture.alerts[13]).action, 'alert');
  assert.equal(decide(fixture.alerts[18]).action, 'record');
  for (const a of [null, {}, { data: { url: 5 } }, { ...fixture.alerts[0], rule: {} }]) assert.notEqual(decide(a).action, 'block');
  assert.doesNotMatch(JSON.stringify(decide(fixture.alerts[0])), /jndi|ldap|https?:/iu);
});
test('known CVE candidates are local, expire and preserve the existing verdict', async () => {
  let now = Date.UTC(2026, 11, 11); const lines = []; const a = fixture.alerts[0];
  const r = createResponder({ now: () => now, ttlMs: 60000, writeLog: async line => lines.push(line),
    simulatedVerifiedSource: id => id === 'test' ? a.data.srcip : '192.0.2.201' });
  assert.equal((await r.handle(a)).status, 'candidate');
  assert.equal((await r.handle(a)).status, 'duplicate');
  assert.equal((await r.handle(fixture.alerts[14])).status, 'no_candidate');
  assert.equal((await r.handle(fixture.alerts[16])).status, 'no_candidate');
  assert.equal((await r.handle({ id: 'kc-99', data: { srcip: 'bad' } })).status, 'invalid');
  const decision = await r.evaluateSimulation({ ...fixtureRequests().normal, requestId: 'test', deviceRegistered: true });
  assert.equal(decision.existingDecision.decision, 'allow');
  assert.equal(decision.xdr.action, 'deny');
  assert.deepEqual(Object.keys(JSON.parse(lines[0])).sort(), ['alertId', 'event', 'expiresAt']);
  assert.doesNotMatch(lines[0], /jndi|ldap|srcip|srcuser|description|token/iu);
  now += 60000;
  assert.equal((await r.evaluateSimulation({ ...fixtureRequests().normal, requestId: 'test', deviceRegistered: true })).xdr.action, null);
});
