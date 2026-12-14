import { createClient } from '@supabase/supabase-js';
import { createLoginVerifier } from './verify-login.mjs';
import config from '../aleph.config.json' with { type: 'json' };
import { cookieId, hashId, sameOrigin, sessionAuthorization } from './sessions.mjs';
import { createDeviceRepository, verifyDeviceRequest } from './device-auth.mjs';

export async function createNoteBackupContext(request) {
  let authorization = request.headers?.authorization;
  if (!authorization && !cookieId(request)) return { error: { status: 401, body: { error: 'UNAUTHORIZED' } } };
  if (!authorization && !sameOrigin(request)) return { error: { status: 403, body: { error: 'FORBIDDEN' } } };
  const url = process.env.SUPABASE_URL;
  const secret = process.env.SUPABASE_SECRET_KEY;
  if (!url || !secret || url !== new URL(config.identityProvider.issuer).origin) {
    return { error: { status: 500, body: { error: 'BACKUP_UNAVAILABLE' } } };
  }
  const db = createClient(url, secret, { auth: { autoRefreshToken: false, persistSession: false, detectSessionInUrl: false } });
  if (!authorization) authorization = await sessionAuthorization(db, request);
  const identity = await createLoginVerifier({ config, supabaseSecretKey: secret })(authorization);
  if (!identity?.userId) return { error: { status: 401, body: { error: 'UNAUTHORIZED' } } };
  const rawSessionId = cookieId(request);
  return { db, identity, ownerId: identity.userId, sessionHash: rawSessionId ? hashId(rawSessionId) : null };
}

export const canManageNoteBackup = identity => typeof identity?.userId === 'string'
  && (identity.kind === 'student' || (identity.kind === 'judge' && identity.identity === 'b'));

export function supabaseNoteBackupRepository(db) {
  return {
    async getOwnedNote(id, ownerId) {
      const { data, error } = await db.from('notes').select('id,owner_id,title,content').eq('id', id).eq('owner_id', ownerId).maybeSingle();
      if (error) throw error;
      return data;
    },
    async saveBackup(row) {
      const { error } = await db.from('byteback_note_backups').upsert(row, { onConflict: 'note_id,owner_id' });
      if (error) throw error;
    },
    async getBackup(id, ownerId) {
      const { data, error } = await db.from('byteback_note_backups').select('note_id,owner_id,title,content,content_sha256,created_at')
        .eq('note_id', id).eq('owner_id', ownerId).maybeSingle();
      if (error) throw error;
      return data;
    },
    async getNote(id) {
      const { data, error } = await db.from('notes').select('id,owner_id,title,content').eq('id', id).maybeSingle();
      if (error) throw error;
      return data;
    },
    async updateOwnedNote(id, ownerId, row) {
      const { data, error } = await db.from('notes').update({ title: row.title, content: row.content })
        .eq('id', id).eq('owner_id', ownerId).select('id').maybeSingle();
      if (error || !data) throw error ?? new Error('restore_conflict');
    },
    async insertNote(row) {
      const { error } = await db.from('notes').insert(row);
      if (error) throw error;
    },
    async writeAudit(row) {
      const { error } = await db.from('byteback_note_restore_audit').insert(row);
      if (error) throw error;
    },
  };
}

export async function requireDeviceAuthorization(context, request) {
  if (context.identity.kind === 'judge') return null;
  if (context.identity.kind !== 'student' || !context.sessionHash) {
    return { status: 401, body: { error: 'DEVICE_SIGNATURE_REQUIRED' } };
  }
  const result = await verifyDeviceRequest({ repository: createDeviceRepository(context.db), request,
    ownerId: context.ownerId, sessionHash: context.sessionHash });
  return result;
}

export async function createDeviceContext(request) {
  if (!sameOrigin(request)) return { error: { status: 403, body: { error: 'FORBIDDEN' } } };
  const context = await createNoteBackupContext(request);
  if (context.error) return context;
  if (context.identity.kind !== 'student' || !context.sessionHash) {
    return { error: { status: 403, body: { error: 'FORBIDDEN' } } };
  }
  return context;
}
