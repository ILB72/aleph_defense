import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { decide } from '../xdr/brute-force/decide.mjs';

test('classifies observed burst, ambiguous failures and normal events', async () => {
  const fixture = JSON.parse(await readFile(new URL('../xdr/fixtures/brute-force.json', import.meta.url)));
  assert.equal(decide(fixture.alerts[0]).action, 'block');
  assert.equal(decide(fixture.alerts[10]).action, 'alert');
  assert.equal(decide(fixture.alerts[19]).action, 'record');
  const spray = { rule: { level: 9, description: '같은 주소에서 여러 계정의 로그인 실패가 발생했습니다.' },
    data: { srcip: '192.0.2.1', count: '5' } };
  const decision = decide(spray);
  assert.equal(decision.action, 'alert');
  assert.match(decision.reason, /의심/u);
  assert.doesNotMatch(decision.reason, /같은 비밀번호/u);
  for (const item of fixture.alerts) {
    const result = decide(item);
    assert.ok(result.confidence >= 0 && result.confidence <= 1);
    assert.equal(result.action, result.confidence >= 0.85 ? 'block' : result.confidence >= 0.5 ? 'alert' : 'record');
    assert.ok(typeof result.reason === 'string' && !/[\r\n]/u.test(result.reason));
  }
});

test('missing or malformed input never produces block', () => {
  for (const item of [null, {}, { rule: { level: 12, description: '로그인 실패 50건' } },
    { rule: { level: '12', description: '2분 로그인 실패 50건' }, data: { srcip: '192.0.2.1', count: 50 } },
    { rule: { level: 12, description: '2분 로그인 실패 50건' }, data: { srcip: '999.1.1.1', count: 50 } },
    { rule: { level: 12, description: '2분 로그인 실패 50건' }, data: { srcip: '::::', count: 50 } },
    { rule: { level: 12, description: '2분 로그인 실패' }, data: { srcip: '192.0.2.1', count: 'invalid' } }]) {
    assert.notEqual(decide(item).action, 'block');
  }
});
