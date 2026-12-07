import { clients, cookie, cookieId, hashId, newId, sameOrigin, sessionAuthorization } from '../src/sessions.mjs';

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (!['GET', 'POST', 'DELETE'].includes(req.method)) return res.status(405).json({ error: 'METHOD_NOT_ALLOWED' });
  if (req.method !== 'GET' && !sameOrigin(req)) return res.status(403).json({ error: 'FORBIDDEN' });
  try {
    const { db, verify } = clients();
    if (req.method === 'GET') {
      const auth = await sessionAuthorization(db, req);
      if (!auth || !(await verify(auth))) return res.status(401).json({ error: 'UNAUTHORIZED' });
      return res.status(200).json({ authenticated: true });
    }
    if (req.method === 'DELETE') {
      const id = cookieId(req);
      if (id) {
        const { error } = await db.from('byteback_sessions').delete().eq('session_hash', hashId(id));
        if (error) return res.status(503).json({ error: 'SESSION_UNAVAILABLE' });
      }
      res.setHeader('Set-Cookie', cookie('', 0));
      return res.status(200).json({ authenticated: false });
    }
    if (!req.headers?.['content-type']?.toLowerCase().startsWith('application/json') ||
        typeof req.body?.email !== 'string' || req.body.email.length > 320 ||
        typeof req.body?.password !== 'string' || req.body.password.length > 1024) {
      return res.status(400).json({ error: 'INVALID_REQUEST' });
    }
    const loginClient = clients().db;
    const { data, error } = await loginClient.auth.signInWithPassword({ email: req.body.email, password: req.body.password });
    const token = data?.session?.access_token;
    if (error) {
      if (error.code === 'email_not_confirmed') return res.status(401).json({ error: 'EMAIL_NOT_CONFIRMED' });
      if (error.code === 'over_request_rate_limit' || error.status === 429) return res.status(429).json({ error: 'RATE_LIMITED' });
      return res.status(401).json({ error: 'LOGIN_FAILED' });
    }
    if (!token || !(await verify(`Bearer ${token}`))) return res.status(401).json({ error: 'LOGIN_FAILED' });
    const expiry = Math.min(Number(data.session.expires_at) * 1000, Date.now() + 15 * 60 * 1000);
    const maxAge = Math.floor((expiry - Date.now()) / 1000);
    if (!Number.isFinite(expiry) || maxAge <= 0) return res.status(401).json({ error: 'LOGIN_FAILED' });
    // Cleanup is opportunistic: a transient failure must not prevent login.
    try { await db.from('byteback_sessions').delete().lt('expires_at', new Date().toISOString()); } catch { /* retry at a later login */ }
    const old = cookieId(req);
    if (old) {
      const result = await db.from('byteback_sessions').delete().eq('session_hash', hashId(old));
      if (result.error) return res.status(503).json({ error: 'SESSION_UNAVAILABLE' });
    }
    const id = newId();
    const saved = await db.from('byteback_sessions').insert({ session_hash: hashId(id), access_token: token, expires_at: new Date(expiry).toISOString() });
    if (saved.error) return res.status(503).json({ error: 'SESSION_UNAVAILABLE' });
    res.setHeader('Set-Cookie', cookie(id, maxAge));
    return res.status(200).json({ authenticated: true });
  } catch {
    return res.status(503).json({ error: 'SESSION_UNAVAILABLE' });
  }
}
