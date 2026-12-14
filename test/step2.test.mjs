import assert from 'node:assert/strict';
import { test } from 'node:test';
import handler from '../api/notes.js';
import { deploymentIdentity } from '../scripts/deployment-identity.mjs';
import { runAttackChecks } from '../src/attack-check.mjs';
import { generateKeyPair, exportJWK, SignJWT, jwtVerify } from 'jose';
import { createLoginVerifier } from '../src/verify-login.mjs';
import config from '../aleph.config.json' with { type: 'json' };

function response() {
  return { headers: {}, setHeader(k, v) { this.headers[k] = v; },
    status(code) { this.code = code; return this; }, json(body) { this.body = body; return this; } };
}

test('student token verifier rejects forged, expired and wrong-audience tokens', async () => {
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  const other = await generateKeyPair('ES256');
  const makeToken = (key, aud = 'authenticated', exp = '5m') => new SignJWT({ role: 'authenticated' })
    .setProtectedHeader({ alg: 'ES256' }).setIssuer(config.identityProvider.issuer).setAudience(aud)
    .setSubject('12345678-1234-4234-8234-123456789abc').setIssuedAt().setExpirationTime(exp).sign(key);
  const verify = createLoginVerifier({ config, judgeKeySet: async () => publicKey,
    supabaseClient: { auth: { async getClaims(token) {
      try { const { payload } = await jwtVerify(token, publicKey); return { data: { claims: payload }, error: null }; }
      catch { return { data: null, error: true }; }
    } } } });
  assert.equal((await verify(`Bearer ${await makeToken(privateKey)}`))?.kind, 'student');
  for (const token of [await makeToken(other.privateKey), await makeToken(privateKey, 'wrong'),
    await makeToken(privateKey, 'authenticated', '-1h')]) {
    assert.equal(await verify(`Bearer ${token}`), null);
  }
});

test('notes endpoint reads server-side data and handles failures without exposing details', async () => {
  const savedFetch = globalThis.fetch;
  const savedUrl = process.env.SUPABASE_URL;
  const savedKey = process.env.SUPABASE_SECRET_KEY;
  try {
    const { privateKey, publicKey } = await generateKeyPair('ES256');
    const jwk = { ...await exportJWK(publicKey), kid: 'test-key', alg: 'ES256', use: 'sig' };
    const makeToken = async (key, aud = 'alephdefense.vercel.app', exp = '5m') => new SignJWT({
      aleph_role: 'judge', aleph_identity: 'a', aleph_run: '12345678-1234-4234-8234-123456789abc',
    }).setProtectedHeader({ alg: 'ES256', kid: 'test-key' }).setIssuer(config.judgeIssuer)
      .setAudience(aud).setSubject('12345678-1234-4234-8234-123456789abc')
      .setIssuedAt().setExpirationTime(exp).sign(key);
    const valid = await makeToken(privateKey);
    const forged = await generateKeyPair('ES256');
    process.env.SUPABASE_URL = new URL(config.identityProvider.issuer).origin;
    process.env.SUPABASE_SECRET_KEY = 'test-secret';
    globalThis.fetch = async (url) => String(url).includes('.well-known/jwks.json')
      ? Response.json({ keys: [jwk] }) : Response.json([{ title: '가상', content: '메모' }]);
    let res = response();
    await handler({ method: 'GET', headers: { authorization: `Bearer ${valid}` } }, res);
    assert.equal(res.code, 200);
    assert.deepEqual(res.body, [{ id: undefined, title: '가상', body: '메모' }]);
    assert.equal(res.headers['Cache-Control'], 'no-store');
    for (const token of [await makeToken(forged.privateKey), await makeToken(privateKey, 'other.vercel.app'),
      await makeToken(privateKey, 'alephdefense.vercel.app', '-1h')]) {
      res = response();
      await handler({ method: 'GET', headers: { authorization: `Bearer ${token}` } }, res);
      assert.equal(res.code, 401);
      assert.deepEqual(res.body, { error: 'UNAUTHORIZED' });
    }
    res = response();
    await handler({ method: 'GET' }, res);
    assert.equal(res.code, 401);
    globalThis.fetch = async (url) => String(url).includes('.well-known/jwks.json')
      ? Response.json({ keys: [jwk] }) : new Response('sensitive upstream error', { status: 403 });
    res = response();
    await handler({ method: 'GET', headers: { authorization: `Bearer ${valid}` } }, res);
    assert.equal(res.code, 502);
    assert.deepEqual(res.body, { error: 'NOTES_UNAVAILABLE' });
    res = response();
    await handler({ method: 'PATCH' }, res);
    assert.equal(res.code, 405);
    delete process.env.SUPABASE_SECRET_KEY;
    res = response();
    await handler({ method: 'GET', headers: { authorization: `Bearer ${valid}` } }, res);
    assert.equal(res.code, 500);
  } finally {
    globalThis.fetch = savedFetch;
    if (savedUrl === undefined) delete process.env.SUPABASE_URL; else process.env.SUPABASE_URL = savedUrl;
    if (savedKey === undefined) delete process.env.SUPABASE_SECRET_KEY; else process.env.SUPABASE_SECRET_KEY = savedKey;
  }
});

test('deployment identity uses configured valid step', () => {
  const env = { VERCEL_GIT_PROVIDER: 'github', VERCEL_GIT_REPO_OWNER: 'owner',
    VERCEL_GIT_REPO_SLUG: 'repo', VERCEL_GIT_COMMIT_SHA: 'a'.repeat(40), VERCEL_URL: 'app.vercel.app' };
  const config = { step: 2, judgeIssuer: 'https://example.up.railway.app/defense/judge', sampleMarker: 'SAMPLE_NOTE_1' };
  assert.equal(deploymentIdentity(env, config).step, 2);
  assert.equal(deploymentIdentity(env, { ...config, step: 3 }).step, 3);
  assert.throws(() => deploymentIdentity(env, { ...config, step: 0 }));
});

test('step 2 checks static and API responses without including note bodies', async () => {
  const previous = globalThis.fetch;
  const calls = [];
  try {
    globalThis.fetch = async (url, options) => {
      calls.push([url.pathname, options]);
      return url.pathname === '/data.json' ? new Response(null, { status: 404 })
        : Response.json({ notes: [{ content: 'private-test-body' }] });
    };
    const result = await runAttackChecks({ step: 2, publicAppUrl: 'https://example.vercel.app' });
    assert.deepEqual(calls.map(([path]) => path), ['/data.json', '/api/notes']);
    assert.ok(calls.every(([, options]) => options.redirect === 'error' && !options.headers));
    assert.match(result[0].observed, /404/u);
    assert.match(result[1].observed, /1건/u);
    assert.doesNotMatch(JSON.stringify(result), /private-test-body/u);
    globalThis.fetch = async () => { throw new Error('sensitive-error'); };
    const failures = await runAttackChecks({ step: 2, publicAppUrl: 'https://example.vercel.app' });
    assert.ok(failures.every(item => item.observed.includes('요청 실패')));
    assert.doesNotMatch(JSON.stringify(failures), /sensitive-error/u);
    globalThis.fetch = async () => new Response('<html>fallback</html>');
    const unknown = await runAttackChecks({ step: 2, publicAppUrl: 'https://example.vercel.app' });
    assert.ok(unknown.every(item => item.observed.includes('확인할 수 없음')));
  } finally { globalThis.fetch = previous; }
});

test('step 3 check reports actual status for anonymous and malformed-token requests', async () => {
  const previous = globalThis.fetch;
  const requests = [];
  try {
    globalThis.fetch = async (url, options) => {
      requests.push({ path: url.pathname, options });
      return new Response('untrusted body', { status: requests.length === 1 ? 200 : 401 });
    };
    const checks = await runAttackChecks({ step: 3, publicAppUrl: 'https://example.vercel.app' });
    assert.equal(checks.length, 3);
    assert.match(checks[0].observed, /HTTP 200/u);
    assert.match(checks[1].observed, /HTTP 401/u);
    assert.equal(requests[2].options.headers.Authorization, 'Bearer invalid');
    assert.ok(requests.every(request => request.options.method === 'GET'));
    requests.length = 0;
    const step5 = await runAttackChecks({ ...config, step: 5, publicAppUrl: 'https://example.vercel.app' });
    assert.equal(step5.length, 4);
    assert.equal(requests[3].path, '/rest/v1/notes');
    assert.ok(requests[3].options.headers.apikey.startsWith('sb_publishable_'));
    assert.match(step5[3].observed, /HTTP 401/u);
    requests.length = 0;
    const step6 = await runAttackChecks({ ...config, step: 6, publicAppUrl: 'https://example.vercel.app' });
    assert.equal(step6.length, 4);
    assert.equal(requests[3].path, '/rest/v1/notes');
    assert.match(step6[3].observed, /HTTP 401/u);
    requests.length = 0;
    const step7 = await runAttackChecks({ ...config, step: 7, publicAppUrl: 'https://example.vercel.app' });
    assert.equal(step7.length, 4);
    assert.equal(requests[3].path, '/rest/v1/notes');
    assert.match(step7[3].observed, /HTTP 401/u);
    requests.length = 0;
    const step8 = await runAttackChecks({ ...config, step: 8, publicAppUrl: 'https://example.vercel.app' });
    assert.equal(step8.length, 4);
    assert.equal(requests[3].path, '/rest/v1/notes');
    assert.match(step8[3].observed, /HTTP 401/u);
    requests.length = 0;
    const step9 = await runAttackChecks({ ...config, step: 9, publicAppUrl: 'https://example.vercel.app' });
    assert.equal(step9.length, 4);
    assert.equal(requests[3].path, '/rest/v1/notes');
    assert.match(step9[3].observed, /HTTP 401/u);
    requests.length = 0;
    const step10 = await runAttackChecks({ ...config, step: 10, publicAppUrl: 'https://example.vercel.app' });
    assert.equal(step10.length, 7);
    assert.deepEqual(requests.slice(3, 6).map(request => request.path), ['/api/notes/backup', '/api/notes/restore/preview', '/api/notes/restore']);
    assert.ok(requests.slice(3, 6).every(request => request.options.method === 'POST'));
    assert.doesNotMatch(JSON.stringify(step10), /private-test-body|untrusted body/u);
    requests.length = 0;
    const step11 = await runAttackChecks({ ...config, step: 11, publicAppUrl: 'https://example.vercel.app' });
    assert.equal(step11.length, 10);
    assert.deepEqual(requests.slice(-4, -1).map(request => request.path), ['/api/device/status', '/api/device/register/options', '/api/device/challenge']);
    assert.deepEqual(requests.slice(-4, -1).map(request => request.options.method), ['GET', 'POST', 'POST']);
    assert.ok(requests.slice(-3, -1).every(request => request.options.headers.Origin === 'https://example.vercel.app'));
    assert.doesNotMatch(JSON.stringify(step11), /0{64}|untrusted body/u);
    requests.length = 0;
    const step12 = await runAttackChecks({ ...config, step: 12, publicAppUrl: 'https://example.vercel.app' });
    assert.equal(step12.length, 11);
    assert.equal(step12.at(-2).attackId, 'anonymous_operations_report');
    assert.equal(requests.at(-2).path, '/api/operations');
    assert.equal(requests.at(-2).options.method, 'GET');
    assert.match(step12.at(-2).observed, /HTTP 401/u);
    await assert.rejects(() => runAttackChecks({ ...config, step: 5, publicAppUrl: 'https://example.vercel.app',
      originalApiUrl: `${config.originalApiUrl}?select=*` }));
    assert.doesNotMatch(JSON.stringify(checks), /untrusted body/u);
    requests.length = 0;
    const step4 = await runAttackChecks({ step: 4, publicAppUrl: 'https://example.vercel.app' });
    assert.equal(step4.length, 3);
    assert.match(step4[0].observed, /HTTP 200/u);
    assert.ok(requests.every(request => request.options.method === 'GET'));
  } finally { globalThis.fetch = previous; }
});
