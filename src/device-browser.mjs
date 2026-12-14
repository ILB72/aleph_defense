import { startAuthentication, startRegistration } from '@simplewebauthn/browser';
import { canonicalJson } from './canonical-json.mjs';

function base64url(bytes) {
  return [...new Uint8Array(bytes)].map(value => value.toString(16).padStart(2, '0')).join('');
}

export async function bodySha256(body, subtle = globalThis.crypto.subtle) {
  const value = body === undefined ? '' : canonicalJson(JSON.parse(body));
  const bytes = new TextEncoder().encode(value);
  return base64url(await subtle.digest('SHA-256', bytes));
}

export function createDeviceBrowser({ fetchImpl = fetch, auth = { startAuthentication, startRegistration }, subtle = globalThis.crypto.subtle,
  origin = globalThis.location?.origin } = {}) {
  async function request(url, options = {}) {
    const method = String(options.method ?? 'GET').toUpperCase();
    const absolute = new URL(url, origin);
    if (absolute.origin !== origin) throw new Error('device_same_origin_required');
    const target = absolute.pathname + absolute.search;
    const bodySha256Value = await bodySha256(options.body, subtle);
    const challengeResponse = await fetchImpl('/api/device/challenge', { method: 'POST', cache: 'no-store',
      headers: { 'Content-Type': 'application/json', 'X-Byteback-Request': '1' },
      body: JSON.stringify({ method, target, bodySha256: bodySha256Value }) });
    if (!challengeResponse.ok) throw new Error('device_not_approved');
    const challenge = await challengeResponse.json();
    if (typeof challenge.challengeId !== 'string' || !challenge.options) throw new Error('device_challenge_invalid');
    const assertion = await auth.startAuthentication({ optionsJSON: challenge.options });
    return fetchImpl(absolute.pathname + absolute.search, { ...options,
      headers: { ...(options.headers ?? {}), 'X-Byteback-Request': '1',
        'X-Byteback-Device-Challenge': challenge.challengeId,
        'X-Byteback-Device-Assertion': JSON.stringify(assertion) }, cache: options.cache ?? 'no-store' });
  }

  async function register() {
    const optionsResponse = await fetchImpl('/api/device/register/options', { method: 'POST', cache: 'no-store',
      headers: { 'Content-Type': 'application/json', 'X-Byteback-Request': '1' }, body: '{}' });
    if (!optionsResponse.ok) throw new Error('device_registration_unavailable');
    const options = await optionsResponse.json();
    if (typeof options.challengeId !== 'string' || !options.options) throw new Error('device_registration_invalid');
    const credential = await auth.startRegistration({ optionsJSON: options.options });
    const response = await fetchImpl('/api/device/register/verify', { method: 'POST', cache: 'no-store',
      headers: { 'Content-Type': 'application/json', 'X-Byteback-Request': '1' },
      body: JSON.stringify({ challengeId: options.challengeId, response: credential }) });
    if (!response.ok) throw new Error('device_registration_rejected');
    return response.json();
  }
  return { request, register };
}

export const defaultDeviceBrowser = createDeviceBrowser();
