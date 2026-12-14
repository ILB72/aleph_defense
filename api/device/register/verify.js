import { createDeviceRepository, verifyDeviceRegistration } from '../../../src/device-auth.mjs';
import { createDeviceContext } from '../../../src/note-backup-context.mjs';

export default async function handler(request, response) {
  response.setHeader('Cache-Control', 'no-store');
  if (request.method !== 'POST') {
    response.setHeader('Allow', 'POST');
    return response.status(405).json({ error: 'METHOD_NOT_ALLOWED' });
  }
  if (!request.headers?.['content-type']?.toLowerCase().startsWith('application/json')
      || !request.body || typeof request.body !== 'object' || Array.isArray(request.body)
      || Object.keys(request.body).some(key => !['challengeId', 'response'].includes(key))
      || typeof request.body.challengeId !== 'string' || !request.body.response || typeof request.body.response !== 'object') {
    return response.status(400).json({ error: 'INVALID_REQUEST' });
  }
  try {
    const context = await createDeviceContext(request);
    if (context.error) return response.status(context.error.status).json(context.error.body);
    const result = await verifyDeviceRegistration({ repository: createDeviceRepository(context.db), ownerId: context.ownerId,
      sessionHash: context.sessionHash, challengeId: request.body.challengeId, response: request.body.response });
    return response.status(result.status).json(result.body);
  } catch {
    return response.status(503).json({ error: 'DEVICE_UNAVAILABLE' });
  }
}
