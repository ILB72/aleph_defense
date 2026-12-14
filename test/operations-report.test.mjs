import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildOperationsReport } from '../src/operations-report.mjs';
import { canonicalDeviceTarget } from '../src/device-auth.mjs';
import operationsHandler from '../api/operations.js';

function response() {
  return { headers: {}, setHeader(key, value) { this.headers[key] = value; },
    status(code) { this.code = code; return this; }, json(body) { this.body = body; return this; } };
}

test('operations summary counts owner rows and excludes backup contents and identifiers', () => {
  const report = buildOperationsReport({
    rules: ['device_registered', 'step_up_required', 'note_route'],
    devices: [{ status: 'approved' }, { status: 'pending' }, { status: 'revoked' }, { status: 'unexpected' }],
    backups: [
      { note_id: 'private-note-id', owner_id: 'private-owner-id', title: 'private title', content: 'private body',
        content_sha256: 'a'.repeat(64), created_at: '2026-12-14T01:00:00.000Z' },
      { content_sha256: 'bad', created_at: '2026-12-13T01:00:00.000Z' },
    ],
    generatedAt: '2026-12-14T02:00:00.000Z',
  });
  assert.deepEqual(report.revocation.counts, { approved: 1, pending: 1, revoked: 1 });
  assert.equal(report.restoreVersions.count, 2);
  assert.equal(report.restoreVersions.items[0].savedAt, '2026-12-14T01:00:00.000Z');
  assert.equal(report.detection.actualEvents, null);
  assert.equal(report.detection.status, 'not_connected_to_runtime');
  const serialized = JSON.stringify(report);
  for (const forbidden of ['private-note-id', 'private-owner-id', 'private title', 'private body']) {
    assert.equal(serialized.includes(forbidden), false);
  }
});

test('operations endpoint is a signed, query-free protected device target', () => {
  assert.equal(canonicalDeviceTarget('GET', '/api/operations'), '/api/operations');
  assert.equal(canonicalDeviceTarget('GET', '/api/operations?owner_id=other'), null);
  assert.equal(canonicalDeviceTarget('POST', '/api/operations'), null);
});

test('operations endpoint rejects wrong methods and anonymous reads without contacting Supabase', async () => {
  let res = response();
  await operationsHandler({ method: 'POST', headers: {} }, res);
  assert.equal(res.code, 405);
  assert.equal(res.headers.Allow, 'GET');

  res = response();
  await operationsHandler({ method: 'GET', headers: {} }, res);
  assert.equal(res.code, 401);
  assert.deepEqual(res.body, { error: 'UNAUTHORIZED' });
  assert.equal(res.headers['Cache-Control'], 'no-store');
});
