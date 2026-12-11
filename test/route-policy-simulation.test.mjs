import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classifyNoteRoute } from '../scripts/route-policy-simulation.mjs';

const request = (method, path, route, extra = {}) => ({
  service: 'notes', method, path, route, queryLength: 0, ...extra,
});
test('local simulation distinguishes documented note item and collection shapes', () => {
  assert.equal(classifyNoteRoute(request('GET', '/notes/demo', 'GET /notes/:id')), 'note_single');
  assert.equal(classifyNoteRoute(request('GET', '/api/notes/demo', 'GET /api/notes/:id')), 'note_single');
  assert.equal(classifyNoteRoute(request('PUT', '/api/notes/fixture-id', 'PUT /api/notes/:id')), 'note_single');
  assert.equal(classifyNoteRoute(request('GET', '/api/notes', 'GET /api/notes')), 'note_collection');
  assert.equal(classifyNoteRoute(request('POST', '/api/notes', 'POST /api/notes')), 'note_collection');
});
test('local simulation does not treat features, queries or unknown paths as note IDs', () => {
  for (const value of [
    request('GET', '/notes/export', 'GET /notes/:id'),
    request('GET', '/notes/a/b', 'GET /notes/:id'),
    request('GET', '/notes/%2e%2e', 'GET /notes/:id'),
    request('GET', '/notes/demo', 'GET /notes/:id', { queryLength: 1 }),
    request('GET', '/notes/demo', 'GET /other/:id'),
    request('POST', '/api/notes/demo', 'POST /api/notes/:id'),
    request('GET', '/api/notices/demo', 'GET /api/notices/:id', { service: 'notices' }),
    null,
  ]) assert.equal(classifyNoteRoute(value), 'unresolved');
});
