import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  canonicalDeviceTarget, createDeviceRepository, createRequestAuthenticationOptions, deviceTargetFromRequest,
  sha256Hex, verifyDeviceRegistration, verifyDeviceRequest,
} from '../src/device-auth.mjs';
import { canonicalJson } from '../src/canonical-json.mjs';

const ownerId = '12345678-1234-4234-8234-123456789abc';
const sessionHash = 'a'.repeat(64);
const noteId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const credential = { credential_id: 'Y3JlZGVudGlhbC1pZA', public_key: Buffer.from('test-public-key').toString('base64url'),
  counter: 6, transports: ['internal'], status: 'approved' };

function request({ method = 'PUT', id = noteId, body = { title: 'Changed', body: 'new body' }, headers = {} } = {}) {
  return { method, url: `/api/notes/${id}`, query: { noteId: id }, body, headers };
}

function repo({ challenge, devices = [credential], consume = true, update = true } = {}) {
  const calls = [];
  return { calls,
    async getChallenge(...args) { calls.push(['getChallenge', ...args]); return challenge; },
    async listDevices(...args) { calls.push(['listDevices', ...args]); return devices; },
    async consumeChallenge(...args) { calls.push(['consumeChallenge', ...args]); return consume; },
    async updateCounter(...args) { calls.push(['updateCounter', ...args]); return update; },
    async insertDevice(row) { calls.push(['insertDevice', row]); },
    async insertChallenge(row) { calls.push(['insertChallenge', row]); return 'challenge-row-id'; },
  };
}

test('canonical device targets accept only protected note routes and preserve route IDs', () => {
  assert.equal(canonicalDeviceTarget('GET', `/api/notes/${noteId}`), `/api/notes/${noteId}`);
  assert.equal(canonicalDeviceTarget('GET', `/api/notes?noteId=${noteId}`), `/api/notes/${noteId}`);
  assert.equal(canonicalDeviceTarget('POST', '/api/notes/restore'), '/api/notes/restore');
  assert.equal(canonicalDeviceTarget('GET', 'https://attacker.example/api/notes'), null);
  assert.equal(canonicalDeviceTarget('get', `/api/notes/${noteId}`), `/api/notes/${noteId}`);
  assert.equal(canonicalDeviceTarget('GET', '/api/session'), null);
  assert.equal(canonicalDeviceTarget('GET', `/api/notes/${noteId}?select=*`), null);
  assert.equal(deviceTargetFromRequest(request()), `/api/notes/${noteId}`);
  assert.equal(canonicalJson({ z: 1, a: { d: true, c: null } }), '{"a":{"c":null,"d":true},"z":1}');
});

test('only approved passkeys receive one-use challenges bound to route and canonical body', async () => {
  const pendingRepo = repo({ devices: [{ ...credential, status: 'pending' }] });
  assert.deepEqual(await createRequestAuthenticationOptions(pendingRepo, ownerId, sessionHash,
    { method: 'PUT', target: `/api/notes/${noteId}`, bodySha256: sha256Hex(canonicalJson({ title: 'x', body: 'y' })) }),
  { status: 403, body: { error: 'DEVICE_NOT_APPROVED' } });

  const accepted = repo();
  const result = await createRequestAuthenticationOptions(accepted, ownerId, sessionHash,
    { method: 'PUT', target: `/api/notes/${noteId}`, bodySha256: sha256Hex(canonicalJson({ title: 'x', body: 'y' })) });
  assert.equal(result.status, 200);
  assert.ok(result.body.challengeId);
  assert.ok(result.body.options.challenge);
  assert.deepEqual(accepted.calls.find(([name]) => name === 'insertChallenge')[1], {
    owner_id: ownerId, session_hash: sessionHash, action: 'request', challenge: result.body.options.challenge,
    target_method: 'PUT', target_path: `/api/notes/${noteId}`,
    body_sha256: sha256Hex(canonicalJson({ title: 'x', body: 'y' })),
    expires_at: accepted.calls.find(([name]) => name === 'insertChallenge')[1].expires_at,
  });
});

test('verified assertion permits the exact request and consumes its challenge once', async () => {
  const challenge = { id: 'challenge-row-id', owner_id: ownerId, session_hash: sessionHash,
    action: 'request', challenge: 'server-random-challenge', target_method: 'PUT', target_path: `/api/notes/${noteId}`,
    body_sha256: sha256Hex(canonicalJson({ body: 'new body', title: 'Changed' })), expires_at: new Date(Date.now() + 60_000).toISOString() };
  const r = repo({ challenge });
  const errors = await verifyDeviceRequest({ repository: r, request: request({ headers: {
    'x-byteback-device-challenge': 'challenge-row-id',
    'x-byteback-device-assertion': JSON.stringify({ id: credential.credential_id, response: { signature: 'test-only' } }),
  } }), ownerId, sessionHash,
  verifier: async input => {
    assert.equal(input.expectedChallenge, challenge.challenge);
    assert.equal(input.expectedOrigin, 'https://alephdefense.vercel.app');
    assert.equal(input.expectedRPID, 'alephdefense.vercel.app');
    assert.equal(input.requireUserVerification, true);
    return { verified: true, authenticationInfo: { newCounter: 7 } };
  } });
  assert.equal(errors, null);
  assert.deepEqual(r.calls.find(([name]) => name === 'updateCounter'), ['updateCounter', credential.credential_id, 6, 7]);
});

test('unsigned, path-mutated, body-mutated, replayed and revoked assertions are denied', async () => {
  const base = { id: 'challenge-row-id', owner_id: ownerId, session_hash: sessionHash, action: 'request',
    challenge: 'server-random-challenge', target_method: 'PUT', target_path: `/api/notes/${noteId}`,
    body_sha256: sha256Hex(canonicalJson({ title: 'Changed', body: 'new body' })), expires_at: new Date(Date.now() + 60_000).toISOString() };
  const unsigned = await verifyDeviceRequest({ repository: repo({ challenge: base }), request: request(), ownerId, sessionHash });
  assert.equal(unsigned.status, 401);
  assert.equal(unsigned.body.error, 'DEVICE_SIGNATURE_REQUIRED');

  for (const changedRequest of [request({ id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb' }), request({ body: { title: 'Changed', body: 'edited after signing' } })]) {
    const r = repo({ challenge: base });
    let verified = false;
    const signedMutation = { ...changedRequest, headers: { 'x-byteback-device-challenge': 'challenge-row-id',
      'x-byteback-device-assertion': JSON.stringify({ id: credential.credential_id, response: {} }) } };
    const result = await verifyDeviceRequest({ repository: r, request: signedMutation, ownerId, sessionHash,
      verifier: async () => { verified = true; return { verified: true }; } });
    assert.equal(result.status, 403);
    assert.equal(verified, false);
    assert.ok(r.calls.some(([name]) => name === 'consumeChallenge'));
  }

  const replayed = await verifyDeviceRequest({ repository: repo({ challenge: null }), request: request({ headers: {
    'x-byteback-device-challenge': 'challenge-row-id', 'x-byteback-device-assertion': JSON.stringify({ id: credential.credential_id, response: {} }),
  } }), ownerId, sessionHash });
  assert.equal(replayed.status, 401);
  assert.equal(replayed.body.error, 'DEVICE_CHALLENGE_INVALID');

  const revoked = await verifyDeviceRequest({ repository: repo({ challenge: base, update: false }), request: request({ headers: {
    'x-byteback-device-challenge': 'challenge-row-id', 'x-byteback-device-assertion': JSON.stringify({ id: credential.credential_id, response: {} }),
  } }), ownerId, sessionHash, verifier: async () => ({ verified: true, authenticationInfo: { newCounter: 7 } }) });
  assert.equal(revoked.status, 401);
  assert.equal(revoked.body.error, 'DEVICE_REVOKED');
});

test('registration creates only a pending credential after verified server challenge', async () => {
  const challenge = { id: 'challenge-row-id', owner_id: ownerId, session_hash: sessionHash,
    action: 'registration', challenge: 'server-random-challenge', expires_at: new Date(Date.now() + 60_000).toISOString() };
  const r = repo({ challenge });
  const result = await verifyDeviceRegistration({ repository: r, ownerId, sessionHash, challengeId: challenge.id,
    response: { id: credential.credential_id }, verifier: async input => {
      assert.equal(input.expectedChallenge, challenge.challenge);
      assert.equal(input.expectedOrigin, 'https://alephdefense.vercel.app');
      assert.equal(input.expectedRPID, 'alephdefense.vercel.app');
      assert.equal(input.requireUserVerification, true);
      return { verified: true, registrationInfo: { credential: { id: credential.credential_id,
        publicKey: Buffer.from('registered-public-key'), counter: 0, transports: ['internal'] } } };
    } });
  assert.equal(result.status, 201);
  assert.deepEqual(result.body, { status: 'pending' });
  const created = r.calls.find(([name]) => name === 'insertDevice')[1];
  assert.equal(created.status, 'pending');
  assert.equal(created.owner_id, ownerId);
  assert.equal(created.public_key, Buffer.from('registered-public-key').toString('base64url'));
});

test('registration challenge cannot be replayed after another request consumes it', async () => {
  const challenge = { id: 'challenge-row-id', owner_id: ownerId, session_hash: sessionHash,
    action: 'registration', challenge: 'server-random-challenge', expires_at: new Date(Date.now() + 60_000).toISOString() };
  const r = repo({ challenge, consume: false });
  const result = await verifyDeviceRegistration({ repository: r, ownerId, sessionHash, challengeId: challenge.id,
    response: { id: credential.credential_id }, verifier: async () => ({ verified: true, registrationInfo: { credential: {
      id: credential.credential_id, publicKey: Buffer.from('registered-public-key'), counter: 0, transports: ['internal'],
    } } }) });
  assert.equal(result.status, 401);
  assert.equal(result.body.error, 'DEVICE_CHALLENGE_REPLAYED');
  assert.equal(r.calls.some(([name]) => name === 'insertDevice'), false);
});

test('challenge maintenance deletes only rows whose expiry is earlier than the supplied time', async () => {
  const rows = [
    { id: 'expired', expires_at: '2030-01-01T00:00:00.000Z' },
    { id: 'active', expires_at: '2030-01-01T00:00:02.000Z' },
  ];
  let tableName, filter;
  const db = { from(name) { tableName = name; return { delete() { return this; }, lt(column, time) {
    filter = [column, time];
    return { then(resolve) { for (let i = rows.length - 1; i >= 0; i--) if (rows[i][column] < time) rows.splice(i, 1); resolve({ error: null }); } };
  } }; } };
  await createDeviceRepository(db).deleteExpiredChallenges('2030-01-01T00:00:01.000Z');
  assert.equal(tableName, 'byteback_device_challenges');
  assert.deepEqual(filter, ['expires_at', '2030-01-01T00:00:01.000Z']);
  assert.deepEqual(rows.map(row => row.id), ['active']);
});
