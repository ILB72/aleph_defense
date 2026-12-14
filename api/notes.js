import { randomUUID } from 'node:crypto';
import { createClient } from '@supabase/supabase-js';
import { createLoginVerifier } from '../src/verify-login.mjs';
import config from '../aleph.config.json' with { type: 'json' };
import { cookieId, hashId, sameOrigin, sessionAuthorization } from '../src/sessions.mjs';
import { createDeviceRepository, verifyDeviceRequest } from '../src/device-auth.mjs';

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const note = row => ({ id: row.id, title: row.title, body: row.content });

export default async function handler(request, response) {
  response.setHeader('Cache-Control', 'no-store');
  const method = request.method;
  if (!['GET', 'POST', 'PUT', 'DELETE'].includes(method)) {
    response.setHeader('Allow', 'GET, POST, PUT, DELETE');
    return response.status(405).json({ error: 'METHOD_NOT_ALLOWED' });
  }
  let authorization = request.headers?.authorization;
  if (!authorization && !cookieId(request)) return response.status(401).json({ error: 'UNAUTHORIZED' });
  if (!authorization && method !== 'GET' && !sameOrigin(request)) return response.status(403).json({ error: 'FORBIDDEN' });
  try {
    const url = process.env.SUPABASE_URL;
    const secret = process.env.SUPABASE_SECRET_KEY;
    if (!url || !secret || url !== new URL(config.identityProvider.issuer).origin) {
      return response.status(500).json({ error: 'NOTES_UNAVAILABLE' });
    }
    const db = createClient(url, secret, { auth: { autoRefreshToken: false, persistSession: false, detectSessionInUrl: false } });
    if (!authorization) authorization = await sessionAuthorization(db, request);
    const identity = await createLoginVerifier({ config, supabaseSecretKey: secret })(authorization);
    if (!identity?.userId) return response.status(401).json({ error: 'UNAUTHORIZED' });
    if (identity.kind === 'student') {
      const rawSessionId = cookieId(request);
      if (!rawSessionId) return response.status(401).json({ error: 'DEVICE_SIGNATURE_REQUIRED' });
      const deviceError = await verifyDeviceRequest({ repository: createDeviceRepository(db), request,
        ownerId: identity.userId, sessionHash: hashId(rawSessionId) });
      if (deviceError) return response.status(deviceError.status).json(deviceError.body);
    }
    const id = request.query?.noteId;
    if ((id !== undefined && (typeof id !== 'string' || !uuid.test(id))) ||
        (method === 'POST' && id !== undefined) || (['PUT', 'DELETE'].includes(method) && !id)) {
      return response.status(400).json({ error: 'INVALID_REQUEST' });
    }
    const body = request.body;
    if (['POST', 'PUT'].includes(method) && (!body || typeof body !== 'object' || Array.isArray(body)
        || typeof body.title !== 'string' || !body.title.trim() || body.title.length > 200
        || typeof body.body !== 'string' || body.body.length > 10000
        || (method === 'POST' && body.id !== undefined && (typeof body.id !== 'string' || !uuid.test(body.id))))) {
      return response.status(400).json({ error: 'INVALID_REQUEST' });
    }
    if (method === 'PUT' && Object.hasOwn(body, 'owner_id') && body.owner_id !== identity.userId) {
      return response.status(403).json({ error: 'FORBIDDEN' });
    }
    let result;
    if (method === 'POST') {
      const newId = body.id ?? randomUUID();
      result = await db.from('notes').insert({ id: newId, title: body.title, content: body.body, owner_id: identity.userId });
      if (result.error) return response.status(result.error.code === '23505' ? 409 : 502).json({ error: 'NOTES_UNAVAILABLE' });
      return response.status(201).json({ id: newId });
    }
    if (method === 'GET' && !id) {
      result = await db.from('notes').select('id,title,content').eq('owner_id', identity.userId);
      if (result.error || !Array.isArray(result.data)) return response.status(502).json({ error: 'NOTES_UNAVAILABLE' });
      return response.status(200).json(result.data.map(note));
    }
    if (method === 'GET') result = await db.from('notes').select('id,title,content').eq('id', id).eq('owner_id', identity.userId).maybeSingle();
    if (method === 'PUT') result = await db.from('notes').update({ title: body.title, content: body.body }).eq('id', id).eq('owner_id', identity.userId).select('id,title,content').maybeSingle();
    if (method === 'DELETE') result = await db.from('notes').delete().eq('id', id).eq('owner_id', identity.userId).select('id').maybeSingle();
    if (result.error) return response.status(502).json({ error: 'NOTES_UNAVAILABLE' });
    if (!result.data) return response.status(404).json({ error: 'NOT_FOUND' });
    return response.status(200).json(method === 'DELETE' ? { id: result.data.id } : note(result.data));
  } catch {
    return response.status(502).json({ error: 'NOTES_UNAVAILABLE' });
  }
}
