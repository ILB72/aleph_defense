import { createHash, randomBytes } from 'node:crypto';
import { createClient } from '@supabase/supabase-js';
import config from '../aleph.config.json' with { type: 'json' };
import { createLoginVerifier } from './verify-login.mjs';

export const COOKIE = '__Host-byteback_session';
export const ORIGIN = new URL(config.publicAppUrl).origin;
export const sameOrigin = req => req.headers?.origin === ORIGIN && req.headers?.['x-byteback-request'] === '1';
export const hashId = id => createHash('sha256').update(id).digest('hex');
export const newId = () => randomBytes(32).toString('base64url');
export function cookieId(req) {
  const pieces = (req.headers?.cookie ?? '').split(';').map(s => s.trim()).filter(s => s.startsWith(`${COOKIE}=`));
  if (pieces.length !== 1) return null;
  const id = pieces[0].slice(COOKIE.length + 1);
  return /^[A-Za-z0-9_-]{43}$/u.test(id) ? id : null;
}
export function cookie(id, maxAge) {
  return `${COOKIE}=${id}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}
export function clients() {
  const url = process.env.SUPABASE_URL, secret = process.env.SUPABASE_SECRET_KEY;
  if (!url || !secret || url !== new URL(config.identityProvider.issuer).origin) throw new Error('configuration');
  const db = createClient(url, secret, { auth: { autoRefreshToken: false, persistSession: false, detectSessionInUrl: false } });
  return { db, verify: createLoginVerifier({ config, supabaseSecretKey: secret }) };
}
export async function sessionAuthorization(db, req) {
  const id = cookieId(req);
  if (!id) return null;
  const { data, error } = await db.from('byteback_sessions').select('access_token,expires_at')
    .eq('session_hash', hashId(id)).gt('expires_at', new Date().toISOString()).maybeSingle();
  if (error) throw new Error('session_unavailable');
  if (!data || typeof data.access_token !== 'string' || Date.parse(data.expires_at) <= Date.now()) return null;
  return `Bearer ${data.access_token}`;
}
