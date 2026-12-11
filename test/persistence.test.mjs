import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { decide } from '../xdr/persistence/decide.mjs';
import { readAlerts } from '../xdr/persistence/read-alerts.mjs';
import { createResponder } from '../xdr/persistence/respond.mjs';
import { fixtureRequests } from '../scripts/fixture-7.mjs';
const fixture = JSON.parse(await readFile(new URL('../xdr/fixtures/persistence.json', import.meta.url)));

test('persistence signals distinguish combined signs, uncertain changes and normal events', async () => {
  assert.equal((await readAlerts()).length, fixture.alerts.length);
  for (const a of fixture.alerts.slice(0, 8)) assert.equal(decide(a).action, 'block');
  for (const a of fixture.alerts.slice(8)) assert.notEqual(decide(a).action, 'block');
  assert.equal(decide(fixture.alerts[8]).action, 'alert');
  assert.equal(decide(fixture.alerts[10]).action, 'alert');
  assert.equal(decide(fixture.alerts[11]).action, 'alert');
  assert.equal(decide(fixture.alerts[15]).action, 'alert');
  assert.equal(decide(fixture.alerts[16]).action, 'record');
  const ambiguous = description => ({ rule: { description, level: 6, mitre: ['T1053'] } });
  assert.equal(decide(ambiguous('새 예약 작업을 등록했으며 서명은 미확인입니다.')).action, 'alert');
  assert.equal(decide(ambiguous('시작 프로그램이 추가됐으나 출처를 모릅니다.')).action, 'alert');
  assert.equal(decide(ambiguous('기존 예약 작업이 평소 시각에 그대로 실행됐습니다.')).action, 'record');
  assert.equal(decide(ambiguous('시작 프로그램 목록을 읽기만 했습니다.')).action, 'record');
  assert.equal(decide(ambiguous('시작 프로그램이 추가되지 않았습니다.')).action, 'record');
  for (const a of [null, {}, { rule: {} }, { rule: { description: 7 } }]) assert.notEqual(decide(a).action, 'block');
  const a = fixture.alerts[0];
  assert.notEqual(decide({ ...a, rule: { ...a.rule, description: `${a.rule.description} 공격이 아닙니다.` } }).action, 'block');
});
test('persistence candidate expires without changing the existing decision', async () => {
  let now = Date.UTC(2026, 11, 11); const lines = []; const a = fixture.alerts[0];
  const r = createResponder({ now: () => now, ttlMs: 60000, writeLog: async line => lines.push(line),
    simulatedVerifiedSource: id => id === 'test' ? a.data.srcip : '192.0.2.201' });
  assert.equal((await r.handle(a)).status, 'candidate');
  assert.equal((await r.handle(a)).status, 'duplicate');
  assert.equal((await r.handle(fixture.alerts[8])).status, 'no_candidate');
  assert.equal((await r.handle(fixture.alerts[16])).status, 'no_candidate');
  assert.equal((await r.handle({ id: 'ps-99', data: { srcip: 'bad' } })).status, 'invalid');
  const decision = await r.evaluateSimulation({ ...fixtureRequests().normal, requestId: 'test', deviceRegistered: true });
  assert.equal(decision.existingDecision.decision, 'allow');
  assert.equal(decision.xdr.action, 'deny');
  assert.deepEqual(Object.keys(JSON.parse(lines[0])).sort(), ['alertId', 'event', 'expiresAt']);
  now += 60000;
  assert.equal((await r.evaluateSimulation({ ...fixtureRequests().normal, requestId: 'test', deviceRegistered: true })).xdr.action, null);
});
