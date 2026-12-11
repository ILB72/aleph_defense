import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFile, mkdtemp, appendFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createResponder } from '../xdr/brute-force/respond.mjs';
import { decide as existingDecider } from '../src/decider.mjs';

test('local XDR candidates expire, deduplicate and leave existing decision unchanged', async () => {
  const fixture = JSON.parse(await readFile(new URL('../xdr/fixtures/brute-force.json', import.meta.url)));
  const dir = await mkdtemp(join(tmpdir(), 'xdr-test-'));
  const log = join(dir, 'alerts.log');
  let current = Date.UTC(2026, 11, 8);
  const responder = createResponder({ now: () => current, ttlMs: 60000, writeLog: line => appendFile(log, line) });
  try {
    const [first, duplicate] = await Promise.all([responder.handle(fixture.alerts[0]), responder.handle(fixture.alerts[0])]);
    assert.equal(first.status, 'candidate');
    assert.equal(first.candidate.action, 'deny');
    assert.equal(first.candidate.alertId, fixture.alerts[0].id);
    assert.equal(first.candidate.expiresAt, new Date(current + 60000).toISOString());
    assert.equal(duplicate.status, 'duplicate');
    assert.equal((await responder.handle(fixture.alerts[12])).status, 'no_candidate');
    assert.equal((await responder.handle(fixture.alerts[19])).status, 'no_candidate');
    assert.equal((await responder.handle({ id: 'bf-99', data: { srcip: 'invalid' } })).status, 'invalid');
    assert.equal((await responder.handle({ ...fixture.alerts[0], id: 'token-secret' })).status, 'invalid');
    assert.equal(responder.activeCandidates().length, 1);
    const baseline = await responder.evaluateExisting({ requestId: 'test-request' });
    assert.equal(baseline.xdrStatus, 'unmapped_request_source');
    assert.equal(baseline.existingDecision.decision, 'deny');
    assert.deepEqual(baseline.existingDecision, await existingDecider({ requestId: 'test-request' }));
    const lines = (await readFile(log, 'utf8')).trim().split('\n');
    assert.equal(lines.length, 1);
    assert.deepEqual(Object.keys(JSON.parse(lines[0])).sort(), ['alertId', 'event', 'expiresAt']);
    assert.doesNotMatch(lines[0], /password|token|secret|srcip|srcuser|description/iu);
    current += 60000;
    assert.deepEqual(responder.activeCandidates(), []);
    assert.equal((await responder.handle(fixture.alerts[0])).status, 'duplicate');
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('trusted local fixture source matches a candidate, ignores forged headers and expires', async () => {
  const fixture = JSON.parse(await readFile(new URL('../xdr/fixtures/brute-force.json', import.meta.url)));
  let current = Date.UTC(2026, 11, 8);
  const attackIp = fixture.alerts[0].data.srcip;
  const sources = new Map([['attack', attackIp], ['normal', '192.0.2.200']]);
  const responder = createResponder({ now: () => current, ttlMs: 60000,
    writeLog: async () => {}, simulatedVerifiedSource: id => sources.get(id) });
  await responder.handle(fixture.alerts[0]);
  const attack = await responder.evaluateSimulation({ requestId: 'attack' });
  assert.equal(attack.xdr.action, 'deny');
  assert.equal(attack.xdr.alertId, fixture.alerts[0].id);
  assert.equal(attack.existingDecision.decision, 'deny');
  assert.deepEqual(attack.existingDecision, await existingDecider({ requestId: 'attack' }));
  const normal = await responder.evaluateSimulation({ requestId: 'normal' }, { 'x-forwarded-for': attackIp });
  assert.equal(normal.xdr.status, 'no_match_simulation');
  assert.equal(normal.xdr.action, null);
  assert.equal(normal.existingDecision.decision, 'deny');
  const unverified = await responder.evaluateSimulation({ requestId: 'unknown' }, { 'x-forwarded-for': attackIp });
  assert.equal(unverified.xdr.status, 'unverified_source');
  assert.equal(unverified.xdr.action, null);
  current += 60000;
  assert.equal((await responder.evaluateSimulation({ requestId: 'attack' })).xdr.action, null);
  await assert.rejects(() => createResponder().evaluateSimulation({ requestId: 'attack' }));
});
