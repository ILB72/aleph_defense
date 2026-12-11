import { test } from 'node:test';
import assert from 'node:assert/strict';
import { detect } from '../src/detect.mjs';

const start = Date.UTC(2026, 9, 1);
const make = (n, subject, interval = 0) => Array.from({ length: n }, (_, i) => ({
  at: new Date(start + i * interval).toISOString(), method: 'GET', identity: { sub: subject },
}));
test('detection counts each subject within a sorted ten-minute window', () => {
  assert.deepEqual(detect(make(120, 'a')), { action: 'observe' });
  assert.deepEqual(detect(make(121, 'a').reverse()), { action: 'propose_revocation', reasonCode: 'burst_read', subject: 'a' });
  assert.deepEqual(detect([...make(100, 'a'), ...make(100, 'b')]), { action: 'observe' });
  assert.deepEqual(detect(make(121, 'a', 5001)), { action: 'observe' });
  assert.equal(detect(make(121, 'a', 5000)).action, 'propose_revocation');
});
test('detection excludes invalid events and methods, and does not alter input', () => {
  const events = [...make(120, 'a'), null, { at: 'invalid', method: 'GET', identity: { sub: 'a' } },
    { at: new Date(start).toISOString(), method: 'POST', identity: { sub: 'a' } },
    { at: new Date(start).toISOString(), method: 'GET', identity: { sub: '' } }];
  const before = JSON.stringify(events);
  assert.deepEqual(detect(events), { action: 'observe' });
  assert.equal(JSON.stringify(events), before);
  assert.throws(() => detect(null), TypeError);
});
