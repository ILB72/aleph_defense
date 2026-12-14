import { createNoteBackupService } from '../../src/note-backup-service.mjs';
import { canManageNoteBackup, createNoteBackupContext, requireDeviceAuthorization, supabaseNoteBackupRepository } from '../../src/note-backup-context.mjs';

export default async function handler(request, response) {
  response.setHeader('Cache-Control', 'no-store');
  if (request.method !== 'POST') {
    response.setHeader('Allow', 'POST');
    return response.status(405).json({ error: 'METHOD_NOT_ALLOWED' });
  }
  if (!request.headers?.['content-type']?.toLowerCase().startsWith('application/json')
      || !request.body || typeof request.body !== 'object' || Array.isArray(request.body)
      || Object.keys(request.body).some(key => !['id', 'expectedCurrentHash'].includes(key))
      || (Object.hasOwn(request.body, 'expectedCurrentHash') && request.body.expectedCurrentHash !== null
        && (typeof request.body.expectedCurrentHash !== 'string' || !/^[a-f0-9]{64}$/u.test(request.body.expectedCurrentHash)))) {
    return response.status(400).json({ error: 'INVALID_REQUEST' });
  }
  try {
    const context = await createNoteBackupContext(request);
    if (context.error) return response.status(context.error.status).json(context.error.body);
    if (!canManageNoteBackup(context.identity)) return response.status(403).json({ error: 'FORBIDDEN' });
    const deviceError = await requireDeviceAuthorization(context, request);
    if (deviceError) return response.status(deviceError.status).json(deviceError.body);
    const service = createNoteBackupService(supabaseNoteBackupRepository(context.db));
    const result = await service.restore({ id: request.body.id, ownerId: context.ownerId,
      ...(Object.hasOwn(request.body, 'expectedCurrentHash') ? { expectedCurrentHash: request.body.expectedCurrentHash } : {}) });
    return response.status(result.status).json(result.body);
  } catch {
    return response.status(503).json({ error: 'RESTORE_UNAVAILABLE' });
  }
}
