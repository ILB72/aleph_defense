import { createHash } from 'node:crypto';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import config from '../aleph.config.json' with { type: 'json' };
import { ORIGIN } from './sessions.mjs';
import { canonicalJson } from './canonical-json.mjs';

const rpId = new URL(config.publicAppUrl).hostname;
const challengeLifetimeMs = 5 * 60 * 1000;
const digestPattern = /^[a-f0-9]{64}$/u;
const methodSet = new Set(['GET', 'POST', 'PUT', 'DELETE']);

export function sha256Hex(value) {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export function canonicalDeviceTarget(method, target) {
  if (typeof method !== 'string' || !methodSet.has(method.toUpperCase())
      || typeof target !== 'string' || target.length > 2048 || target !== target.trim()) return null;
  method = method.toUpperCase();
  let url;
  try { url = new URL(target, ORIGIN); } catch { return null; }
  if (url.origin !== ORIGIN || url.username || url.password || url.hash) return null;
  const path = url.pathname;
  const allowed = (method === 'POST' && ['/api/notes', '/api/notes/backup', '/api/notes/restore', '/api/notes/restore/preview'].includes(path))
    || (['GET', 'PUT', 'DELETE'].includes(method) && /^\/api\/notes\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu.test(path))
    || (method === 'GET' && ['/api/notes', '/api/operations'].includes(path));
  if (!allowed || [...url.searchParams.keys()].some(key => key !== 'noteId')) return null;
  if (url.searchParams.has('noteId') && path !== '/api/notes') return null;
  const queryId = url.searchParams.get('noteId');
  const canonicalPath = queryId ? `/api/notes/${queryId}` : path;
  if (queryId && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu.test(queryId)) return null;
  return canonicalPath;
}

export function deviceTargetFromRequest(request) {
  const method = String(request.method ?? '').toUpperCase();
  if (request.query?.noteId !== undefined) {
    const id = request.query.noteId;
    if (typeof id !== 'string') return null;
    return canonicalDeviceTarget(method, `/api/notes/${id}`);
  }
  const raw = request.url;
  if (typeof raw !== 'string') return null;
  let url;
  try { url = new URL(raw, ORIGIN); } catch { return null; }
  // Vercel may express a rewritten note ID as the `noteId` query parameter.
  return canonicalDeviceTarget(method, url.pathname + url.search);
}

export function createDeviceRepository(db) {
  return {
    async listDevices(ownerId) {
      const { data, error } = await db.from('byteback_devices')
        .select('id,credential_id,public_key,counter,transports,status,created_at,approved_at')
        .eq('owner_id', ownerId).order('created_at', { ascending: true });
      if (error) throw error;
      return Array.isArray(data) ? data : [];
    },
    async insertChallenge(row) {
      const { data, error } = await db.from('byteback_device_challenges').insert(row).select('id').single();
      if (error || !data?.id) throw error ?? new Error('device_challenge_unavailable');
      return data.id;
    },
    async deleteExpiredChallenges(now = new Date().toISOString()) {
      const { error } = await db.from('byteback_device_challenges').delete().lt('expires_at', now);
      if (error) throw error;
    },
    async getChallenge(id, ownerId, sessionHash) {
      const { data, error } = await db.from('byteback_device_challenges')
        .select('id,owner_id,session_hash,action,challenge,target_method,target_path,body_sha256,expires_at')
        .eq('id', id).eq('owner_id', ownerId).eq('session_hash', sessionHash)
        .gt('expires_at', new Date().toISOString()).maybeSingle();
      if (error) throw error;
      return data;
    },
    async consumeChallenge(id, ownerId, sessionHash) {
      const { data, error } = await db.from('byteback_device_challenges').delete()
        .eq('id', id).eq('owner_id', ownerId).eq('session_hash', sessionHash)
        .gt('expires_at', new Date().toISOString()).select('id').maybeSingle();
      if (error) throw error;
      return Boolean(data?.id);
    },
    async insertDevice(row) {
      const { error } = await db.from('byteback_devices').insert(row);
      if (error) throw error;
    },
    async updateCounter(credentialId, oldCounter, counter) {
      const { data, error } = await db.from('byteback_devices').update({ counter })
        .eq('credential_id', credentialId).eq('counter', oldCounter).eq('status', 'approved')
        .select('id').maybeSingle();
      if (error) throw error;
      return Boolean(data?.id);
    },
  };
}

export async function createRegistrationOptions(repository, ownerId, sessionHash) {
  if (repository.deleteExpiredChallenges) await repository.deleteExpiredChallenges();
  const devices = await repository.listDevices(ownerId);
  const options = await generateRegistrationOptions({
    rpName: 'ALEPH 보호 자료실',
    rpID: rpId,
    userID: createHash('sha256').update(ownerId, 'utf8').digest(),
    userName: 'ALEPH 사용자',
    userDisplayName: 'ALEPH 사용자',
    attestationType: 'none',
    excludeCredentials: devices.map(device => ({ id: device.credential_id, transports: device.transports ?? [] })),
    authenticatorSelection: { residentKey: 'discouraged', userVerification: 'required', authenticatorAttachment: 'platform' },
    supportedAlgorithmIDs: [-7, -257],
  });
  const challengeId = await repository.insertChallenge({
    owner_id: ownerId, session_hash: sessionHash, action: 'registration', challenge: options.challenge,
    target_method: null, target_path: null, body_sha256: null,
    expires_at: new Date(Date.now() + challengeLifetimeMs).toISOString(),
  });
  return { challengeId, options };
}

export async function verifyDeviceRegistration({ repository, ownerId, sessionHash, challengeId, response, verifier = verifyRegistrationResponse }) {
  if (typeof challengeId !== 'string' || challengeId.length > 80 || !response || typeof response !== 'object') {
    return { status: 400, body: { error: 'INVALID_REQUEST' } };
  }
  let challenge;
  try { challenge = await repository.getChallenge(challengeId, ownerId, sessionHash); }
  catch { return { status: 503, body: { error: 'DEVICE_UNAVAILABLE' } }; }
  if (!challenge || challenge.action !== 'registration') return { status: 401, body: { error: 'DEVICE_CHALLENGE_INVALID' } };
  let result;
  try {
    result = await verifier({ response, expectedChallenge: challenge.challenge, expectedOrigin: ORIGIN,
      expectedRPID: rpId, requireUserVerification: true });
  } catch { result = { verified: false }; }
  let consumed;
  try { consumed = await repository.consumeChallenge(challengeId, ownerId, sessionHash); }
  catch { return { status: 503, body: { error: 'DEVICE_UNAVAILABLE' } }; }
  if (!consumed) return { status: 401, body: { error: 'DEVICE_CHALLENGE_REPLAYED' } };
  const info = result?.registrationInfo;
  if (!result?.verified || !info?.credential?.id || !(info.credential.publicKey instanceof Uint8Array)
      || !Number.isSafeInteger(info.credential.counter)
      || (info.credential.transports !== undefined && !Array.isArray(info.credential.transports))) {
    return { status: 401, body: { error: 'DEVICE_REGISTRATION_INVALID' } };
  }
  try {
    await repository.insertDevice({ owner_id: ownerId, credential_id: info.credential.id,
      public_key: Buffer.from(info.credential.publicKey).toString('base64url'), counter: info.credential.counter,
      transports: info.credential.transports ?? [], status: 'pending' });
  } catch { return { status: 409, body: { error: 'DEVICE_REGISTRATION_CONFLICT' } }; }
  return { status: 201, body: { status: 'pending' } };
}

export async function createRequestAuthenticationOptions(repository, ownerId, sessionHash, { method, target, bodySha256 }) {
  if (typeof bodySha256 !== 'string' || !digestPattern.test(bodySha256)) return { status: 400, body: { error: 'INVALID_REQUEST' } };
  const targetPath = canonicalDeviceTarget(method, target);
  if (!targetPath) return { status: 400, body: { error: 'INVALID_REQUEST' } };
  try { if (repository.deleteExpiredChallenges) await repository.deleteExpiredChallenges(); }
  catch { return { status: 503, body: { error: 'DEVICE_UNAVAILABLE' } }; }
  let devices;
  try { devices = await repository.listDevices(ownerId); }
  catch { return { status: 503, body: { error: 'DEVICE_UNAVAILABLE' } }; }
  const approved = devices.filter(device => device.status === 'approved');
  if (!approved.length) return { status: 403, body: { error: 'DEVICE_NOT_APPROVED' } };
  const options = await generateAuthenticationOptions({ rpID: rpId, userVerification: 'required',
    allowCredentials: approved.map(device => ({ id: device.credential_id, transports: device.transports ?? [] })) });
  try {
    const challengeId = await repository.insertChallenge({ owner_id: ownerId, session_hash: sessionHash,
      action: 'request', challenge: options.challenge, target_method: method.toUpperCase(), target_path: targetPath,
      body_sha256: bodySha256, expires_at: new Date(Date.now() + challengeLifetimeMs).toISOString() });
    return { status: 200, body: { challengeId, options } };
  } catch { return { status: 503, body: { error: 'DEVICE_UNAVAILABLE' } }; }
}

export async function verifyDeviceRequest({ repository, request, ownerId, sessionHash, verifier = verifyAuthenticationResponse }) {
  const challengeId = request.headers?.['x-byteback-device-challenge'];
  const assertionRaw = request.headers?.['x-byteback-device-assertion'];
  if (typeof challengeId !== 'string' || challengeId.length > 80
      || typeof assertionRaw !== 'string' || assertionRaw.length > 12000) {
    return { status: 401, body: { error: 'DEVICE_SIGNATURE_REQUIRED' } };
  }
  let assertion;
  try { assertion = JSON.parse(assertionRaw); } catch { return { status: 401, body: { error: 'DEVICE_SIGNATURE_INVALID' } }; }
  const method = String(request.method ?? '').toUpperCase();
  const actualPath = deviceTargetFromRequest(request);
  let bodySha256;
  try { bodySha256 = request.body === undefined ? sha256Hex('') : sha256Hex(canonicalJson(request.body)); }
  catch { return { status: 400, body: { error: 'INVALID_REQUEST' } }; }
  let challenge;
  let devices;
  try {
    challenge = await repository.getChallenge(challengeId, ownerId, sessionHash);
    if (!challenge) return { status: 401, body: { error: 'DEVICE_CHALLENGE_INVALID' } };
    devices = await repository.listDevices(ownerId);
  } catch { return { status: 503, body: { error: 'DEVICE_UNAVAILABLE' } }; }
  const device = devices.find(item => item.credential_id === assertion.id && item.status === 'approved');
  const matches = challenge.action === 'request' && challenge.target_method === method && challenge.target_path === actualPath
    && challenge.body_sha256 === bodySha256;
  if (!matches || !device || !assertion.response) {
    try { await repository.consumeChallenge(challengeId, ownerId, sessionHash); } catch { /* fail closed */ }
    return { status: 403, body: { error: 'DEVICE_SIGNATURE_INVALID' } };
  }
  let verified = false;
  let newCounter = device.counter;
  try {
    const result = await verifier({ response: assertion, expectedChallenge: challenge.challenge,
      expectedOrigin: ORIGIN, expectedRPID: rpId, requireUserVerification: true,
      credential: { id: device.credential_id, publicKey: Buffer.from(device.public_key, 'base64url'),
        counter: Number(device.counter), transports: device.transports ?? [] } });
    verified = result?.verified === true;
    newCounter = result?.authenticationInfo?.newCounter ?? device.counter;
  } catch { verified = false; }
  if (!verified) {
    try { await repository.consumeChallenge(challengeId, ownerId, sessionHash); } catch { /* fail closed */ }
    return { status: 401, body: { error: 'DEVICE_SIGNATURE_INVALID' } };
  }
  let consumed;
  try { consumed = await repository.consumeChallenge(challengeId, ownerId, sessionHash); }
  catch { return { status: 503, body: { error: 'DEVICE_UNAVAILABLE' } }; }
  if (!consumed) return { status: 401, body: { error: 'DEVICE_CHALLENGE_REPLAYED' } };
  try {
    if (!await repository.updateCounter(device.credential_id, device.counter, newCounter)) {
      return { status: 401, body: { error: 'DEVICE_REVOKED' } };
    }
  } catch { return { status: 503, body: { error: 'DEVICE_UNAVAILABLE' } }; }
  return null;
}

export { challengeLifetimeMs };
