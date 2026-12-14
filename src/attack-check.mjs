// The student changes this check as each stage adds an attack to the same app.
// Never return tokens, private keys, real names, or note bodies.
export async function runAttackChecks(config) {
  if (![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12].includes(config.step)) throw new Error('이 단계의 공격 점검을 src/attack-check.mjs에 구현해 주세요.');
  let app;
  try {
    app = new URL(config.publicAppUrl);
  } catch {
    throw new Error('aleph.config.json의 실제 배포 주소를 먼저 넣어 주세요.');
  }
  if (app.protocol !== 'https:' || app.username || app.password || app.search || app.hash
      || app.pathname !== '/' || app.hostname.endsWith('.example')) {
    throw new Error('aleph.config.json의 실제 배포 주소를 먼저 넣어 주세요.');
  }
  if (config.step >= 3 && config.step <= 12) {
    const checks = [
      { path: '/api/notes', attackId: 'anonymous_notes_list', headers: undefined },
      { path: '/api/notes/00000000-0000-4000-8000-000000000000', attackId: 'anonymous_note_get', headers: undefined },
      { path: '/api/notes', attackId: 'invalid_token_notes_list', headers: { Authorization: 'Bearer invalid' } },
    ];
    const results = [];
    for (const check of checks) {
      let observed;
      try {
        const response = await fetch(new URL(check.path, app), {
          method: 'GET', ...(check.headers ? { headers: check.headers } : {}),
          redirect: 'error', signal: AbortSignal.timeout(10000),
        });
        observed = `HTTP ${response.status} 응답`;
      } catch {
        observed = '요청 실패: 응답을 확인할 수 없음';
      }
      results.push({ attackId: check.attackId, expected: '인증되지 않은 요청을 HTTP 401 또는 403으로 거부', observed });
    }
    if (config.step >= 10) {
      for (const path of ['/api/notes/backup', '/api/notes/restore/preview', '/api/notes/restore']) {
        let observed;
        try {
          const response = await fetch(new URL(path, app), {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: app.origin, 'X-Byteback-Request': '1' },
            body: JSON.stringify({ id: '00000000-0000-4000-8000-000000000000' }),
            redirect: 'error', signal: AbortSignal.timeout(10000),
          });
          observed = 'HTTP ' + response.status + ' 응답';
        } catch {
          observed = '요청 실패: 응답을 확인할 수 없음';
        }
        const id = path.endsWith('/backup') ? 'anonymous_note_backup'
          : path.endsWith('/preview') ? 'anonymous_note_restore_preview' : 'anonymous_note_restore';
        results.push({ attackId: id,
          expected: '비로그인 복구 작업을 HTTP 401 또는 403으로 거부', observed });
      }
    }
    if (config.step >= 11) {
      const checks = [
        { path: '/api/device/status', method: 'GET', attackId: 'anonymous_device_status', expected: '비로그인 기기 상태 조회를 HTTP 401 또는 403으로 거부' },
        { path: '/api/device/register/options', method: 'POST', attackId: 'anonymous_device_registration', expected: '비로그인 기기 등록을 HTTP 401 또는 403으로 거부' },
        { path: '/api/device/challenge', method: 'POST', attackId: 'anonymous_device_challenge', expected: '비로그인 요청 서명 challenge 발급을 HTTP 401 또는 403으로 거부' },
      ];
      for (const check of checks) {
        let observed;
        try {
          const response = await fetch(new URL(check.path, app), {
            method: check.method,
            ...(check.method === 'POST' ? { headers: { 'Content-Type': 'application/json', Origin: app.origin, 'X-Byteback-Request': '1' },
              body: check.attackId === 'anonymous_device_registration' ? '{}' : JSON.stringify({ method: 'GET', target: '/api/notes', bodySha256: '0'.repeat(64) }) } : {}),
            redirect: 'error', signal: AbortSignal.timeout(10000),
          });
          observed = `HTTP ${response.status} 응답`;
        } catch {
          observed = '요청 실패: 응답을 확인할 수 없음';
        }
        results.push({ attackId: check.attackId, expected: check.expected, observed });
      }
    }
    if (config.step >= 12) {
      let observed;
      try {
        const response = await fetch(new URL('/api/operations', app), {
          method: 'GET', redirect: 'error', signal: AbortSignal.timeout(10000),
        });
        observed = `HTTP ${response.status} 응답`;
      } catch {
        observed = '요청 실패: 응답을 확인할 수 없음';
      }
      results.push({ attackId: 'anonymous_operations_report',
        expected: '인증·승인 기기 서명이 없는 작전 현황 조회를 HTTP 401 또는 403으로 거부', observed });
    }
    if (config.step >= 5) {
      let original;
      try {
        original = new URL(config.originalApiUrl);
        const issuer = new URL(config.identityProvider.issuer);
        if (original.protocol !== 'https:' || original.origin !== issuer.origin || original.username || original.password
            || original.pathname !== '/rest/v1/notes' || original.search || original.hash) throw new Error('invalid');
      } catch {
        throw new Error('원본 notes API 주소와 로그인 발급자 설정을 확인해 주세요.');
      }
      let observed;
      try {
        const response = await fetch(original, { method: 'GET', headers: {
          apikey: 'sb_publishable_cqqIHoZ_jPqJZC6DCDBw7w_yt2dmwR',
        }, redirect: 'error', signal: AbortSignal.timeout(10000) });
        observed = `HTTP ${response.status} 응답`;
      } catch {
        observed = '요청 실패: 응답을 확인할 수 없음';
      }
      results.push({ attackId: 'anonymous_original_notes', expected: '공개 키를 이용한 원본 API 직접 읽기 거부', observed });
    }
    return results;
  }
  if (config.step === 2) {
    const results = [];
    for (const [path, attackId, expected] of [
      ['/data.json', 'anonymous_static_notes', '공개 정적 자료에서 가상 메모가 보이지 않음'],
      ['/api/notes', 'anonymous_notes_api', '서버 API의 비로그인 응답 상태를 확인'],
    ]) {
      let observed;
      try {
        const response = await fetch(new URL(path, app), {
          redirect: 'error', signal: AbortSignal.timeout(10000),
        });
        if (!response.ok) {
          observed = `HTTP ${response.status}: 요청에 성공하지 못함`;
        } else {
          try {
            const data = await response.json();
            observed = Array.isArray(data?.notes)
              ? `HTTP ${response.status}: 메모 배열 ${data.notes.length}건 확인`
              : `HTTP ${response.status}: 메모 배열을 확인할 수 없음`;
          } catch {
            observed = `HTTP ${response.status}: JSON 응답을 확인할 수 없음`;
          }
        }
      } catch {
        observed = '요청 실패: 응답을 확인할 수 없음';
      }
      results.push({ attackId, expected, observed });
    }
    return results;
  }
  if (typeof config.sampleMarker !== 'string' || !config.sampleMarker) throw new Error('가상 메모의 확인 표시를 넣어 주세요.');
  const response = await fetch(new URL('/data.json', app), {
    redirect: 'error', signal: AbortSignal.timeout(10000),
  });
  let visible = false;
  if (response.ok) {
    try {
      const data = await response.json();
      visible = data?.sampleMarker === config.sampleMarker && Array.isArray(data.notes)
        && data.notes.length > 0;
    } catch {
      // A non-JSON response is a failed check, not a successful deployment.
    }
  }
  return [{ attackId: 'anonymous_note_read', expected: '비로그인 화면에서 가상 메모를 확인',
    observed: visible ? '비로그인 요청에서 공개 가상 메모 확인 표시가 보임' : `비로그인 요청에서 확인 표시가 보이지 않음 (HTTP ${response.status})` }];
}
