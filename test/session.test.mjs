import assert from 'node:assert/strict';
import { test } from 'node:test';
import { build } from 'esbuild';
import vm from 'node:vm';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { TextDecoder, TextEncoder } from 'node:util';

test('shared sessions expire, reject CSRF and old cookies after logout; in-flight request can complete', async () => {
  const sessions = new Map(), notes = new Map();
  const owner = '12345678-1234-4234-8234-123456789abc';
  let release, entered;
  const blocked = new Promise(r => { release = r; });
  const started = new Promise(r => { entered = r; });
  let blockNotes = false;
  const db = { auth: { signInWithPassword: async () => ({ data: { session: { access_token: 'mock-token', expires_at: Math.floor(Date.now()/1000) + 600 } }, error: null }) },
    from(table) {
      const filters = {}; let operation = 'select', row;
      const q = { select() { return q; }, eq(k,v) { filters[k]=v; return q; }, gt() { return q; }, lt(k,v) { filters[`lt_${k}`]=v; return q; },
        insert(value) { operation='insert'; row=value; return q; }, update(value) { operation='update'; row=value; return q; }, delete() { operation='delete'; return q; },
        async maybeSingle() {
          if (table === 'byteback_sessions') { const value = sessions.get(filters.session_hash); return { data: value && Date.parse(value.expires_at) > Date.now() ? value : null, error: null }; }
          const value = notes.get(filters.id);
          if (!value || value.owner_id !== filters.owner_id) return { data: null, error: null };
          if (operation === 'update') Object.assign(value, row);
          if (operation === 'delete') notes.delete(filters.id);
          return { data: value, error: null };
        },
        async then(resolve) {
          if (table === 'byteback_sessions') {
            if (operation === 'insert') sessions.set(row.session_hash, row);
            if (operation === 'delete' && filters.lt_expires_at) {
              for (const [key, value] of sessions) if (Date.parse(value.expires_at) < Date.parse(filters.lt_expires_at)) sessions.delete(key);
            } else if (operation === 'delete') sessions.delete(filters.session_hash);
            return resolve({ error: null });
          }
          if (operation === 'insert') { notes.set(row.id, row); return resolve({ error: null }); }
          if (blockNotes) { entered(); await blocked; }
          return resolve({ data: [...notes.values()], error: null });
        } };
      return q;
    } };
  const result = await build({ stdin: { contents: "export {default as session} from './api/session.js'; export {default as notes} from './api/notes.js';", resolveDir: process.cwd(), loader: 'js' },
    bundle: true, platform: 'node', format: 'cjs', write: false, plugins: [{ name: 'mock', setup(b) {
      b.onResolve({ filter: /^@supabase\/supabase-js$/ }, () => ({ path: 'db', namespace: 'mock' }));
      b.onResolve({ filter: /^@simplewebauthn\/server$/ }, () => ({ path: 'webauthn', namespace: 'mock' }));
      b.onResolve({ filter: /verify-login\.mjs$/ }, () => ({ path: 'verify', namespace: 'mock' }));
      b.onLoad({ filter: /.*/, namespace: 'mock' }, args => ({ contents: args.path === 'db'
        ? 'export const createClient=()=>globalThis.mockDb'
        : args.path === 'webauthn' ? 'export const generateAuthenticationOptions=async()=>({}); export const generateRegistrationOptions=async()=>({}); export const verifyAuthenticationResponse=async()=>({}); export const verifyRegistrationResponse=async()=>({});'
        : 'export const createLoginVerifier=()=>async a=>a ? {userId:globalThis.mockOwner} : null', loader: 'js' }));
    } }] });
  const context = { module: { exports: {} }, require: createRequire(import.meta.url), process: { env: { SUPABASE_URL: 'https://tqjhovemydjqdgnrtolo.supabase.co', SUPABASE_SECRET_KEY: 'test-only' } },
    mockDb: db, mockOwner: owner, Buffer, Date, URL, TextEncoder, TextDecoder, console };
  vm.runInNewContext(result.outputFiles[0].text, context);
  const { session, notes: handleNotes } = context.module.exports;
  const otherContext = { ...context, module: { exports: {} } };
  vm.runInNewContext(result.outputFiles[0].text, otherContext);
  const otherSession = otherContext.module.exports.session;
  const origin = 'https://alephdefense.vercel.app';
  function response() { return { headers: {}, setHeader(k,v) { this.headers[k]=v; }, status(code) { this.code=code; return this; }, json(body) { this.body=body; return this; } }; }
  async function call(fn, method, headers={}, body, id) { const res=response(); await fn({ method, headers, body, query: id ? { noteId: id } : {} }, res); return res; }
  const csrf = { origin, 'x-byteback-request': '1', 'content-type': 'application/json' };
  sessions.set('expired', { expires_at: new Date(Date.now() - 60000).toISOString() });
  sessions.set('valid', { expires_at: new Date(Date.now() + 60000).toISOString() });
  assert.equal((await call(session, 'POST', { ...csrf, origin: 'https://evil.example' }, { email: 'x', password: 'x' })).code, 403);
  const login = await call(session, 'POST', csrf, { email: 'x', password: 'x' });
  assert.equal(login.code, 200);
  assert.equal(sessions.has('expired'), false);
  assert.equal(sessions.has('valid'), true);
  sessions.delete('valid');
  assert.match(login.headers['Set-Cookie'], /HttpOnly; Secure; SameSite=Strict/u);
  const cookie = login.headers['Set-Cookie'].split(';')[0];
  const raw = cookie.split('=')[1];
  assert.ok(sessions.has(createHash('sha256').update(raw).digest('hex')));
  assert.ok(!JSON.stringify([...sessions]).includes(raw));
  assert.equal((await call(otherSession, 'GET', { cookie })).code, 200);
  assert.equal((await call(handleNotes, 'POST', { cookie, origin: 'https://evil.example', 'x-byteback-request': '1' }, {})).code, 403);
  const created = await call(handleNotes, 'POST', { ...csrf, cookie }, { title: 'A', body: 'B' });
  assert.equal(created.code, 201);
  const id = created.body.id;
  assert.equal((await call(handleNotes, 'GET', { cookie }, undefined, id)).code, 200);
  assert.equal((await call(handleNotes, 'PUT', { ...csrf, cookie }, { title: 'C', body: 'D' }, id)).code, 200);
  assert.equal((await call(handleNotes, 'DELETE', { ...csrf, cookie }, undefined, id)).code, 200);
  blockNotes = true;
  const inflight = call(handleNotes, 'GET', { cookie });
  await started;
  assert.equal((await call(otherSession, 'DELETE', { ...csrf, cookie })).code, 200);
  assert.equal((await call(handleNotes, 'GET', { cookie })).code, 401);
  release();
  assert.equal((await inflight).code, 200);
  const second = await call(session, 'POST', csrf, { email: 'x', password: 'x' });
  const secondCookie = second.headers['Set-Cookie'].split(';')[0];
  const saved = [...sessions.values()][0]; saved.expires_at = new Date(Date.now()-1000).toISOString();
  assert.equal((await call(session, 'GET', { cookie: secondCookie })).code, 401);
});
