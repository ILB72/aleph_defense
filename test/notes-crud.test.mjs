import assert from 'node:assert/strict';
import { test } from 'node:test';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import handler from '../api/notes.js';
import config from '../aleph.config.json' with { type: 'json' };

test('authenticated CRUD uses verified owner, returns 404 after deletion and rejects anonymous requests', async () => {
  const savedFetch = globalThis.fetch, savedUrl = process.env.SUPABASE_URL, savedKey = process.env.SUPABASE_SECRET_KEY;
  const user = '12345678-1234-4234-8234-123456789abc';
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  const jwk = { ...await exportJWK(publicKey), kid: 'crud', alg: 'ES256', use: 'sig' };
  const token = await new SignJWT({ aleph_role: 'judge', aleph_identity: 'a', aleph_run: user })
    .setProtectedHeader({ alg: 'ES256', kid: 'crud' }).setIssuer(config.judgeIssuer)
    .setAudience('alephdefense.vercel.app').setSubject(user).setIssuedAt().setExpirationTime('5m').sign(privateKey);
  const rows = new Map();
  try {
    process.env.SUPABASE_URL = new URL(config.identityProvider.issuer).origin;
    process.env.SUPABASE_SECRET_KEY = 'test-secret';
    globalThis.fetch = async (input, options = {}) => {
      const url = new URL(input);
      if (url.pathname.endsWith('/.well-known/jwks.json')) return Response.json({ keys: [jwk] });
      const method = options.method ?? 'GET';
      const id = url.searchParams.get('id')?.replace(/^eq\./u, '');
      const owner = url.searchParams.get('owner_id')?.replace(/^eq\./u, '');
      if (method === 'POST') { const row = JSON.parse(options.body); rows.set(row.id, row); return new Response(null, { status: 201 }); }
      if (method === 'PATCH' && rows.has(id)) Object.assign(rows.get(id), JSON.parse(options.body));
      let found = id ? (rows.has(id) ? [rows.get(id)] : []) : [...rows.values()].filter(row => row.owner_id === owner);
      if (method === 'DELETE' && id) rows.delete(id);
      return Response.json(found);
    };
    async function call(method, id, body, authenticated = true) {
      const res = { setHeader() {}, status(value) { this.code = value; return this; }, json(value) { this.body = value; return this; } };
      await handler({ method, query: id ? { noteId: id } : {}, body,
        headers: authenticated ? { authorization: `Bearer ${token}` } : {} }, res);
      return res;
    }
    for (const method of ['GET', 'POST', 'PUT', 'DELETE']) {
      const res = await call(method, null, {}, false);
      assert.equal(res.code, 401);
    }
    const created = await call('POST', null, { title: 'A', body: 'B', owner_id: 'untrusted' });
    assert.equal(created.code, 201);
    const id = created.body.id;
    assert.equal(rows.get(id).owner_id, user);
    assert.deepEqual((await call('GET')).body, [{ id, title: 'A', body: 'B' }]);
    assert.deepEqual((await call('GET', id)).body, { id, title: 'A', body: 'B' });
    assert.deepEqual((await call('PUT', id, { title: 'C', body: 'D' })).body, { id, title: 'C', body: 'D' });
    assert.equal((await call('DELETE', id)).code, 200);
    assert.equal((await call('GET', id)).code, 404);
  } finally {
    globalThis.fetch = savedFetch;
    if (savedUrl === undefined) delete process.env.SUPABASE_URL; else process.env.SUPABASE_URL = savedUrl;
    if (savedKey === undefined) delete process.env.SUPABASE_SECRET_KEY; else process.env.SUPABASE_SECRET_KEY = savedKey;
  }
});
