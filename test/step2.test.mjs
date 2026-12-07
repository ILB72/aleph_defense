import assert from 'node:assert/strict';
import { test } from 'node:test';
import handler from '../api/notes.js';
import { deploymentIdentity } from '../scripts/deployment-identity.mjs';
import { runAttackChecks } from '../src/attack-check.mjs';

function response() {
  return { headers: {}, setHeader(k, v) { this.headers[k] = v; },
    status(code) { this.code = code; return this; }, json(body) { this.body = body; return this; } };
}

test('notes endpoint reads server-side data and handles failures without exposing details', async () => {
  const savedFetch = globalThis.fetch;
  const savedUrl = process.env.SUPABASE_URL;
  const savedKey = process.env.SUPABASE_SECRET_KEY;
  try {
    process.env.SUPABASE_URL = 'https://example.supabase.co';
    process.env.SUPABASE_SECRET_KEY = 'test-secret';
    globalThis.fetch = async () => new Response(JSON.stringify([{ title: '가상', content: '메모' }]),
      { status: 200, headers: { 'content-type': 'application/json' } });
    let res = response();
    await handler({ method: 'GET' }, res);
    assert.equal(res.code, 200);
    assert.deepEqual(res.body, { notes: [{ title: '가상', content: '메모' }] });
    assert.equal(res.headers['Cache-Control'], 'no-store');
    globalThis.fetch = async () => new Response('sensitive upstream error', { status: 403 });
    res = response();
    await handler({ method: 'GET' }, res);
    assert.equal(res.code, 502);
    assert.deepEqual(res.body, { error: 'NOTES_UNAVAILABLE' });
    res = response();
    await handler({ method: 'POST' }, res);
    assert.equal(res.code, 405);
    delete process.env.SUPABASE_SECRET_KEY;
    res = response();
    await handler({ method: 'GET' }, res);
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
