import { RULE_IDS } from '../src/decider.mjs';
import { createNoteBackupContext, requireDeviceAuthorization } from '../src/note-backup-context.mjs';
import { createDeviceRepository } from '../src/device-auth.mjs';
import { buildOperationsReport } from '../src/operations-report.mjs';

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
    const deviceError = await requireDeviceAuthorization(context, request);
    if (deviceError) return response.status(deviceError.status).json(deviceError.body);
    const [devices, backupsResult] = await Promise.all([
      createDeviceRepository(context.db).listDevices(context.ownerId),
      context.db.from('byteback_note_backups').select('created_at')
        .eq('owner_id', context.ownerId).order('created_at', { ascending: false }),
    ]);
    if (backupsResult.error) throw backupsResult.error;
    return response.status(200).json(buildOperationsReport({ rules: RULE_IDS, devices,
      backups: Array.isArray(backupsResult.data) ? backupsResult.data : [] }));
  } catch {
    return response.status(503).json({ error: 'OPERATIONS_UNAVAILABLE' });
  }
}
