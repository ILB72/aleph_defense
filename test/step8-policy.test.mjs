import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fixtureRequests } from '../scripts/fixture-7.mjs';
import { decide } from '../src/decider.mjs';

test('known note routes are restricted without trusting URL features or queries', async () => {
  const { normal } = fixtureRequests();
  const request = (method, path, route, extra = {}) => ({ ...normal, method, path, route, ...extra });
  for (const method of ['GET', 'PUT', 'DELETE']) {
    assert.equal((await decide(request(method, '/api/notes/example', `${method} /api/notes/:id`))).decision, 'allow');
  }
  assert.equal((await decide(request('POST', '/api/notes', 'POST /api/notes'))).decision, 'allow');
  for (const path of ['/api/notes/backup', '/api/notes/restore', '/api/notes/restore/preview']) {
    assert.equal((await decide(request('POST', path, 'POST ' + path))).decision, 'allow');
  }
  for (const event of [
    request('GET', '/api/notes', 'GET /api/notes'),
    request('GET', '/api/notes/export', 'GET /api/notes/:id'),
    request('POST', '/api/notes/unknown', 'POST /api/notes/unknown'),
    request('GET', '/api/notes/example', 'GET /api/notes/:id', { queryLength: 1 }),
    request('GET', '/api/other/example', 'GET /api/other/:id'),
    request('PUT', '/api/notices/example', 'PUT /api/notices/:id', { service: 'notices' }),
  ]) {
    const response = await decide(event);
    assert.equal(response.decision, 'deny');
    assert.equal(response.reasonCode, 'starter_not_ready');
  }
  assert.equal((await decide(request('GET', '/api/notes/example', 'GET /api/notes/:id', { deviceRegistered: false }))).reasonCode, 'device_not_registered');
});
