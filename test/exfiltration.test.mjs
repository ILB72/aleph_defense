import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { decide } from '../xdr/exfiltration/decide.mjs';
import { readAlerts } from '../xdr/exfiltration/read-alerts.mjs';
import { createResponder } from '../xdr/exfiltration/respond.mjs';
import { fixtureRequests } from '../scripts/fixture-7.mjs';
const fixture = JSON.parse(await readFile(new URL('../xdr/fixtures/exfiltration.json', import.meta.url)));

test('exfiltration signals distinguish combined indications and ordinary transfer events', async () => {
  assert.equal((await readAlerts()).length, fixture.alerts.length);
  for (const a of fixture.alerts.slice(0, 10)) assert.equal(decide(a).action, 'block');
  for (const a of fixture.alerts.slice(10)) assert.notEqual(decide(a).action, 'block');
  assert.equal(decide(fixture.alerts[10]).action, 'alert');
  assert.equal(decide(fixture.alerts[12]).action, 'alert');
  assert.equal(decide(fixture.alerts[17]).action, 'alert');
  assert.equal(decide(fixture.alerts[20]).action, 'record');
  for (const a of [null, {}, { rule: {} }, { rule: { description: 7 } }]) assert.notEqual(decide(a).action, 'block');
  const a = fixture.alerts[0];
  assert.notEqual(decide({ ...a, rule: { ...a.rule, description: `${a.rule.description} 유출은 아닙니다.` } }).action, 'block');
});
test('local destination candidates expire without changing the existing decision', async () => {
  let now = Date.UTC(2026, 11, 11); const lines = []; const a = fixture.alerts[0];
  const r = createResponder({ now: () => now, ttlMs: 60000, writeLog: async line => lines.push(line),
    simulatedVerifiedDestination: id => id === 'test' ? a.data.dstip : '192.0.2.201' });
  const first = await r.handle(a);
  assert.equal(first.status, 'candidate');
  assert.equal(first.candidate.destinationIp, a.data.dstip);
  assert.equal((await r.handle(a)).status, 'duplicate');
  assert.equal((await r.handle(fixture.alerts[10])).status, 'no_candidate');
  assert.equal((await r.handle(fixture.alerts[20])).status, 'no_candidate');
  assert.equal((await r.handle({ id: 'ex-99', data: { dstip: 'bad' } })).status, 'invalid');
  const decision = await r.evaluateSimulation({ ...fixtureRequests().normal, requestId: 'test', deviceRegistered: true });
  assert.equal(decision.existingDecision.decision, 'allow');
  assert.equal(decision.xdr.action, 'deny');
  assert.deepEqual(Object.keys(JSON.parse(lines[0])).sort(), ['alertId', 'event', 'expiresAt']);
  now += 60000;
  assert.equal((await r.evaluateSimulation({ ...fixtureRequests().normal, requestId: 'test', deviceRegistered: true })).xdr.action, null);
});
