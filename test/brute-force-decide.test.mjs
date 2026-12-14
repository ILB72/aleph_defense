import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { decide } from '../xdr/brute-force/decide.mjs';

test('classifies observed burst, ambiguous failures and normal events', async () => {
  const fixture = JSON.parse(await readFile(new URL('../xdr/fixtures/brute-force.json', import.meta.url)));
  assert.equal(decide(fixture.alerts[0]).action, 'block');
  assert.equal(decide(fixture.alerts[2]).action, 'block');
  assert.equal(decide(fixture.alerts[12]).action, 'alert');
  assert.equal(decide(fixture.alerts[19]).action, 'record');
  const spray = { rule: { level: 9, description: '같은 주소에서 여러 계정의 로그인 실패가 발생했습니다.', mitre: ['T1110'] },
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

test('same-password evidence, account count alone and successful logins stay distinct', () => {
  const make = (description, data = {}, mitre = ['T1110']) => ({ rule: { level: 11, description, mitre }, data: { srcip: '192.0.2.1', srcuser: 'user01', ...data } });
  const explicit = decide(make('같은 비밀번호를 여러 계정에 시도했습니다.', { accounts: 20 }));
  assert.equal(explicit.action, 'block');
  assert.ok(explicit.confidence >= 0.85);
  const accountsOnly = decide(make('같은 주소에서 여러 계정에 로그인 실패가 있었습니다.', { accounts: 20, count: 20 }));
  assert.equal(accountsOnly.action, 'alert');
  assert.ok(accountsOnly.confidence >= 0.5 && accountsOnly.confidence < 0.85);
  assert.equal(decide(make('2분 동안 같은 주소에서 계정 20개에 로그인 실패가 있었습니다.', { accounts: 20, count: 20 })).action, 'alert');
  assert.equal(decide(make('같은 계정 로그인 실패 4건 뒤에 성공했습니다.', { count: 4 }, [])).action, 'record');
  assert.equal(decide(make('같은 계정 로그인 실패 4건 뒤에 성공했습니다.', { count: 4 })).action, 'alert');
  assert.equal(decide(make('로그인에 성공했습니다.', { count: 40 })).action, 'record');
  assert.equal(decide(make('5분 동안 로그인 실패 6건이 있고 그 뒤 성공했습니다.', { count: 6, srcuser: 'user01' })).action, 'alert');
  assert.equal(decide(make('5분 동안 로그인 실패 6건이 있고 그 뒤 성공했습니다.', { count: 5, srcuser: 'user01' })).action, 'record');
  assert.equal(decide(make('5분 동안 로그인 실패 6건이 있고 그 뒤 성공했습니다.', { count: 6, srcuser: 'user01' }, [])).action, 'record');
  assert.notEqual(decide(make('여러 계정에 같은 비밀번호를 사용하지 않았습니다.', { accounts: 20 })).action, 'block');
});

test('distinct account evidence is exact, conservative and detects inconsistent aggregates', () => {
  const make = data => ({ rule: { level: 11, description: '같은 비밀번호를 시도했습니다.', mitre: ['T1110'] },
    data: { srcip: '192.0.2.1', ...data } });
  assert.notEqual(decide(make({ accounts: ['user01', 'user01'] })).action, 'block');
  assert.notEqual(decide(make({ accounts: 'user01,user01' })).action, 'block');
  assert.equal(decide(make({ accounts: ['user01', 'user02'] })).action, 'block');
  assert.equal(decide(make({ accounts: ['User01', 'user01'] })).action, 'block');
  for (const accounts of [[], ['', 'user01'], ['user01', null], ['user01', ' user01'],
    ['user01', 'user01\n'], ['user01', 'e\u0301'], 'user01,,user02']) {
    assert.notEqual(decide(make({ accounts })).action, 'block');
  }
  assert.notEqual(decide(make({ accounts: ['user01', 'user01'], account_count: 2 })).action, 'block');
  assert.notEqual(decide(make({ accounts: ['user01', 'user02'], account_count: 3 })).action, 'block');
  assert.notEqual(decide(make({ accounts: ['user01', 'user02'], account_count: 'bad' })).action, 'block');
  assert.equal(decide(make({ accounts: ['user01', 'user02'], account_count: 2 })).action, 'block');
  assert.equal(decide(make({ account_count: 2 })).action, 'block');
});

test('distinguishes login guessing from password-change failures and unbounded counts', () => {
  const make = (description, count, level = 12, extra = {}) => ({ rule: { level, description, mitre: ['T1110'] },
    data: { srcip: '192.0.2.1', count, ...extra } });
  const passwordCheck = decide(make('비밀번호 변경 화면에서 현재 비밀번호 실패가 3건입니다.', 3, 12, { srcuser: 'user01' }));
  assert.equal(passwordCheck.action, 'alert');
  assert.ok(passwordCheck.confidence >= 0.5 && passwordCheck.confidence < 0.85);
  assert.match(passwordCheck.reason, /로그인 아님/u);
  const passwordChangeDescription = '비밀번호 변경 화면에서 현재 비밀번호 실패가 3건입니다.';
  assert.equal(decide({ rule: { level: 12, description: passwordChangeDescription, mitre: [] },
    data: { srcip: '192.0.2.1', srcuser: 'user01', count: 3 } }).action, 'record');
  assert.equal(decide({ rule: { level: 12, description: passwordChangeDescription, mitre: ['T1110'] },
    data: { srcip: '192.0.2.1', srcuser: 'user01', count: 4 } }).action, 'record');
  assert.equal(decide(make('비밀번호 변경 화면에서 현재 비밀번호 실패가 1건입니다.', 1, 12, { srcuser: 'user01' })).action, 'record');
  assert.equal(decide(make('비밀번호를 한 글자씩 바꿔 넣는 실패가 40건입니다.', 40)).action, 'block');
  assert.equal(decide(make('로그인 실패 90건이 있고 성공은 없습니다.', 90)).action, 'record');
  assert.equal(decide(make('같은 주소가 여러 계정에 일정한 간격으로 로그인 실패를 넣었습니다.', 20, 11)).action, 'block');
  assert.equal(decide(make('같은 주소와 같은 계정에서 로그인 실패 70건이 이어졌습니다.', 70)).action, 'block');
  assert.equal(decide(make('같은 주소가 여러 계정에 일정한 간격으로 로그인 실패를 넣었습니다.', 19, 11)).action, 'block');
  assert.equal(decide(make('같은 주소가 여러 계정에 불규칙한 간격으로 로그인 실패를 넣었습니다.', 20, 11)).action, 'alert');
  assert.equal(decide(make('같은 주소와 같은 계정에서 로그인 실패 70건이 있었습니다.', 70)).action, 'alert');
  assert.equal(decide(make('2분 안에 로그인 실패 4건입니다.', 4)).action, 'record');
  assert.equal(decide(make('10분 동안 한 계정의 로그인 실패가 5건입니다.', 5, 6)).action, 'alert');
  assert.equal(decide(make('2분 안에 로그인 실패 1건입니다.', 1)).action, 'record');
  assert.equal(decide(make('2분 안에 로그인 실패 4건입니다.', 5)).action, 'record');
  assert.equal(decide({ ...make('로그인 실패 90건이 있고 성공은 없습니다.', 90, 12),
    data: { srcip: '192.0.2.1', srcuser: 'user01', count: 90 } }).action, 'block');
  assert.equal(decide({ rule: { level: 12, description: '로그인 실패 90건이 있고 성공은 없습니다.', mitre: [] },
    data: { srcip: '192.0.2.1', srcuser: 'user01', count: 90 } }).action, 'record');
  assert.equal(decide({ rule: { level: 12, description: '로그인 실패 90건이 있고 성공은 없습니다.', mitre: ['T1110'] },
    data: { srcip: '192.0.2.1', srcuser: 'user01', count: 89 } }).action, 'record');
  assert.equal(decide(make('2분 동안 비밀번호 변경 화면에서 현재 비밀번호 실패가 50건입니다.', 50, 12, { srcuser: 'user01' })).action, 'alert');
});

test('positive and negated evidence remain separate and independent evidence still applies', () => {
  const make = (description, data = {}) => ({ rule: { level: 12, description, mitre: ['T1110'] },
    data: { srcip: '192.0.2.1', count: 30, ...data } });
  const pairs = [
    ['같은 주소가 여러 계정에 같은 간격으로 반복 로그인 실패를 넣었습니다.', '같은 주소가 여러 계정에 같은 간격이 아닌 로그인 실패를 넣었습니다.'],
    ['같은 주소가 여러 계정에 일정한 간격으로 로그인 실패를 넣었습니다.', '같은 주소가 여러 계정에 일정하지 않은 간격으로 로그인 실패를 넣었습니다.'],
    ['여러 계정에 같은 비밀번호를 사용했습니다.', '여러 계정에 같은 비밀번호를 사용하지 않음'],
    ['같은 주소와 같은 계정에서 로그인 연속 실패가 발생했습니다.', '같은 주소와 같은 계정에서 로그인 연속 실패가 아님'],
  ];
  for (const [positive, negative] of pairs) {
    assert.equal(decide(make(positive)).action, 'block', positive);
    assert.notEqual(decide(make(negative)).action, 'block', negative);
  }
  for (const description of [
    '같은 주소가 아닌 여러 계정에 같은 간격으로 로그인 실패를 넣었습니다.',
    '같은 주소와 같은 계정이 아닌 로그인 연속 실패가 발생했습니다.',
    '5분이 아닌 기간 동안 로그인 실패 30건이 발생했습니다.',
    '5분 이상 로그인 실패 30건이 발생했습니다.',
    '5분 이내가 아닌 기간 동안 로그인 실패 30건이 발생했습니다.',
    '5분 동안 로그인 실패가 아님',
    '같은 주소가 여러 계정에 같은 간격으로 반복되지 않은 로그인 실패를 넣었습니다.',
    '같은 주소가 여러 계정에 같은 간격으로 반복하지 않은 로그인 실패를 넣었습니다.',
    '같은 주소가 여러 계정에 같은 간격인지 확인되지 않은 로그인 실패를 넣었습니다.',
  ]) assert.notEqual(decide(make(description)).action, 'block', description);
  assert.equal(decide(make('같은 주소가 여러 계정에 같은 간격이 아닌 시도 중 2분 동안 로그인 실패 30건이 발생했습니다.')).action, 'block');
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

test('alerts require authentication context while ambiguous login attempts remain visible', async () => {
  const fixture = JSON.parse(await readFile(new URL('../xdr/fixtures/brute-force.json', import.meta.url)));
  const make = (description, data = {}, mitre = ['T1110']) => ({
    rule: { level: 5, description, mitre },
    data: { srcip: '192.0.2.1', srcuser: 'user01', count: 4, ...data },
  });
  assert.equal(decide(make('두 계정에서 활동이 관찰되었습니다.', { accounts: ['user01', 'user02'] })).action, 'record');
  assert.equal(decide(make('두 계정의 파일 처리 실패가 4건입니다.', { accounts: ['user01', 'user02'] })).action, 'record');
  assert.equal(decide(make('같은 주소에서 여러 계정의 로그인 실패가 발생했습니다.', { accounts: ['user01', 'user02'], count: 1 })).action, 'record');
  assert.equal(decide(make('두 계정에 실패가 2건씩 있고 주소는 같습니다.')).action, 'alert');
  assert.equal(decide(make('두 계정에 실패가 2건씩 있고 주소는 같습니다.', { accounts: ['user01', 'user02'] })).action, 'alert');
  assert.equal(decide(make('평소와 다른 주소에서 로그인 실패가 3건입니다.')).action, 'alert');
  assert.equal(decide(fixture.alerts[10]).action, 'alert');
  assert.equal(decide(fixture.alerts[11]).action, 'alert');
  assert.equal(decide(fixture.alerts[16]).action, 'alert');
  assert.equal(decide(make('로그인 실패 4건 뒤에 성공했습니다.', { count: 4, srcuser: 'user01' }, [])).action, 'record');
  assert.equal(decide(make('로그인 실패 4건 뒤에 성공했습니다.', { count: 4, srcuser: 'user01' })).action, 'alert');
  assert.equal(decide(make('평소와 다른 주소가 아니고 로그인 실패가 3건입니다.')).action, 'record');
  assert.equal(decide(make('한 주소에서 실패 8건이 있고 간격은 고르지 않습니다.')).action, 'alert');
  assert.equal(decide(make('같은 주소에서 로그인 실패가 3건이고 간격이 불규칙합니다.')).action, 'alert');
  assert.equal(decide(make('같은 주소에서 로그인 실패가 1건이고 간격이 불규칙합니다.', { count: 1 })).action, 'record');
  assert.equal(decide(make('한 주소에서 파일 처리 실패 8건이 있습니다.', {}, [])).action, 'record');
  assert.equal(decide(make('5분 동안 로그인 실패 6건이 있고 그 뒤 성공했습니다.')).action, 'record');
  assert.equal(decide(make('같은 계정 로그인 실패 4건 뒤에 성공했습니다.', {}, [])).action, 'record');
  assert.equal(decide(make('같은 계정 로그인 실패 4건 뒤에 성공했습니다.', { count: 3 })).action, 'record');
  assert.equal(decide(fixture.alerts[21]).action, 'record');
  assert.equal(decide(make('비밀번호 변경 화면에서 현재 비밀번호 실패가 3건입니다.', { count: 3 })).action, 'alert');
});

test('ambiguous reasons describe only signals actually present in the alert', async () => {
  const fixture = JSON.parse(await readFile(new URL('../xdr/fixtures/brute-force.json', import.meta.url)));
  const cases = [
    { index: 12, includes: '평소와 다른 주소', excludes: '짧은 시간' },
    { index: 14, includes: '비밀번호 동일성 미확인', excludes: '패스워드 스프레이' },
    { index: 17, includes: '시간창 미기재', excludes: '짧은 시간' },
    { index: 18, includes: '잠금 이후', excludes: '짧은 시간' },
  ];
  for (const { index, includes, excludes } of cases) {
    const decision = decide(fixture.alerts[index]);
    assert.equal(decision.action, 'alert');
    assert.match(decision.reason, new RegExp(includes, 'u'));
    assert.doesNotMatch(decision.reason, new RegExp(excludes, 'u'));
  }
});
