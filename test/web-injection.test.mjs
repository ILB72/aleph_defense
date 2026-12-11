import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { decide } from '../xdr/web-injection/decide.mjs';
import { readAlerts } from '../xdr/web-injection/read-alerts.mjs';
import { createResponder } from '../xdr/web-injection/respond.mjs';
import { fixtureRequests } from '../scripts/fixture-7.mjs';

const fixture = JSON.parse(await readFile(new URL('../xdr/fixtures/web-injection.json', import.meta.url)));
test('training alerts distinguish repeated injection, ambiguity and ordinary events', async () => {
  assert.equal((await readAlerts()).length, fixture.alerts.length);
  for (const alert of fixture.alerts.slice(0, 8)) assert.equal(decide(alert).action, 'block');
  for (const alert of fixture.alerts.slice(8)) assert.notEqual(decide(alert).action, 'block');
  assert.equal(decide(fixture.alerts[15]).action, 'alert');
  assert.equal(decide(fixture.alerts[17]).action, 'record');
  assert.equal(decide({ rule: { description: '주입처럼 보이는 표기가 관찰됐습니다.' }, data: {} }).action, 'alert');
  assert.equal(decide(fixture.alerts[9]).action, 'alert');
  assert.equal(decide(fixture.alerts[10]).action, 'alert');
  assert.equal(decide(fixture.alerts[12]).action, 'alert');
  assert.equal(decide(fixture.alerts[13]).action, 'alert');
  assert.equal(decide(fixture.alerts[14]).action, 'alert');
  for (const url of ['/search?q=union%20select', '/search?q=%3Cscript%3E', '/file/..%2F..%2Fexample']) {
    assert.equal(decide({ rule: {}, data: { url } }).action, 'alert');
  }
  assert.equal(decide({ rule: {}, data: { url: '/courses/select' } }).action, 'record');
  for (const alert of [null, {}, { rule: {} }, { ...fixture.alerts[0], data: {} }]) assert.notEqual(decide(alert).action, 'block');
  const a = fixture.alerts[0];
  assert.notEqual(decide({ ...a, rule: { ...a.rule, description: 'SQL 구문 삽입이 아닙니다. 12번 반복' } }).action, 'block');
  assert.notEqual(decide({ ...a, data: { ...a.data, count: 1 } }).action, 'block');
  assert.notEqual(decide({ ...a, data: { ...a.data, srcip: 'not-an-ip' } }).action, 'block');
});

test('local candidates expire and never change existing decisions or trust headers', async () => {
  let now = Date.UTC(2026, 11, 11);
  const logs = [];
  const a = fixture.alerts[0];
  const r = createResponder({ now: () => now, ttlMs: 60000, writeLog: async x => logs.push(x),
    simulatedVerifiedSource: id => id === 'attack' ? a.data.srcip : '192.0.2.201' });
  assert.equal((await r.handle(a)).status, 'candidate');
  assert.equal((await r.handle(a)).status, 'duplicate');
  assert.equal((await r.handle(fixture.alerts[15])).status, 'no_candidate');
  assert.equal((await r.handle(fixture.alerts[17])).status, 'no_candidate');
  assert.equal((await r.handle({ id: 'wi-99', data: { srcip: 'invalid' } })).status, 'invalid');
  assert.equal((await r.evaluateSimulation({ ...fixtureRequests().normal, requestId: 'attack', deviceRegistered: true })).xdr.action, 'deny');
  const normal = await r.evaluateSimulation({ ...fixtureRequests().normal, requestId: 'normal', deviceRegistered: true, headers: { 'x-forwarded-for': a.data.srcip } });
  assert.equal(normal.xdr.action, null);
  assert.equal(normal.existingDecision.decision, 'allow');
  assert.equal(logs.length, 1);
  assert.deepEqual(Object.keys(JSON.parse(logs[0])).sort(), ['alertId', 'event', 'expiresAt']);
  now += 60000;
  assert.equal((await r.evaluateSimulation({ ...fixtureRequests().normal, requestId: 'attack', deviceRegistered: true })).xdr.action, null);
});
