import { createDeviceRepository } from '../../src/device-auth.mjs';
import { createNoteBackupContext } from '../../src/note-backup-context.mjs';

export default async function handler(request, response) {
  response.setHeader('Cache-Control', 'no-store');
  if (request.method !== 'GET') {
    response.setHeader('Allow', 'GET');
    return response.status(405).json({ error: 'METHOD_NOT_ALLOWED' });
  }
  try {
    const context = await createNoteBackupContext(request);
    if (context.error) return response.status(context.error.status).json(context.error.body);
    if (context.identity.kind !== 'student' || !context.sessionHash) return response.status(403).json({ error: 'FORBIDDEN' });
    const devices = await createDeviceRepository(context.db).listDevices(context.ownerId);
    return response.status(200).json({ devices: devices.map(({ id, status, created_at, approved_at }) => ({ id, status, createdAt: created_at, approvedAt: approved_at })) });
  } catch {
    return response.status(503).json({ error: 'DEVICE_UNAVAILABLE' });
  }
}
