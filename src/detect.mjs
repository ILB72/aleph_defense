// 로컬 가상 사건의 회수 제안입니다. 실제 사건 전달이나 회수는 연결되지 않았습니다.
export function detect(events) {
  if (!Array.isArray(events)) throw new TypeError('invalid_detection_events');
  const reads = [];
  for (const event of events) {
    if (event?.method !== 'GET' || typeof event.at !== 'string'
        || typeof event.identity?.sub !== 'string' || !event.identity.sub.trim()) continue;
    const at = Date.parse(event.at);
    if (Number.isFinite(at)) reads.push({ at, subject: event.identity.sub });
  }
  reads.sort((a, b) => a.at - b.at);
  const windows = new Map();
  for (const { at, subject } of reads) {
    const window = windows.get(subject) ?? { times: [], head: 0 };
    window.times.push(at);
    while (at - window.times[window.head] > 10 * 60 * 1000) window.head++;
    if (window.times.length - window.head > 120) {
      return { action: 'propose_revocation', reasonCode: 'burst_read', subject };
    }
    windows.set(subject, window);
  }
  return { action: 'observe' };
}
