// Local-only classification of the note paths documented by the fixture and app.
// This function does not authorize requests or determine notices routes.
export function classifyNoteRoute(request) {
  if (!request || typeof request !== 'object' || request.service !== 'notes'
      || typeof request.method !== 'string' || typeof request.path !== 'string'
      || typeof request.route !== 'string' || !Number.isSafeInteger(request.queryLength)
      || request.queryLength < 0) return 'unresolved';
  if (request.queryLength !== 0 || /[?#\\%]/u.test(request.path)) return 'unresolved';
  const collection = /^(\/api)?\/notes$/u.exec(request.path);
  if (collection && request.route === `${request.method} ${request.path}`) return 'note_collection';
  const single = /^(\/api)?\/notes\/([^/]+)$/u.exec(request.path);
  if (!single || !['GET', 'PUT', 'DELETE'].includes(request.method)
      || request.route !== `${request.method} ${single[1] ?? ''}/notes/:id`
      || ['export', 'import', '.', '..', ':id'].includes(single[2].toLowerCase())) return 'unresolved';
  return 'note_single';
}
