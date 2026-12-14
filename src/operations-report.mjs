const ruleDescriptions = Object.freeze({
  device_registered: '서버 계약에서 등록 기기로 확인된 요청만 허용',
  step_up_required: '가상 복합 위험 신호에서 추가 확인 요구',
  note_route: '지원하는 메모 경로만 허용',
});

export function buildOperationsReport({ rules, devices, backups, generatedAt = new Date().toISOString() }) {
  const deviceCounts = { approved: 0, pending: 0, revoked: 0 };
  for (const device of devices) {
    if (Object.hasOwn(deviceCounts, device?.status)) deviceCounts[device.status]++;
  }
  const versions = backups.map(row => ({ savedAt: row.created_at }))
    .sort((a, b) => String(b.savedAt).localeCompare(String(a.savedAt)));
  return {
    generatedAt,
    decisionRules: rules.map(id => ({ id, description: ruleDescriptions[id] ?? '설명 미등록 규칙' })),
    detection: {
      source: 'student_local_fixture',
      status: 'not_connected_to_runtime',
      rule: '같은 주체의 GET 10분 구간이 120건을 넘으면 회수 제안',
      actualEvents: null,
    },
    revocation: {
      source: 'byteback_devices database rows',
      status: 'database_status_only',
      counts: deviceCounts,
      engineEnforcement: 'not_connected',
    },
    restoreVersions: {
      source: 'owner-filtered byteback_note_backups rows; one current snapshot per note',
      count: versions.length,
      items: versions,
    },
    evidenceLimit: '이 응답은 실제 DB 행에서 만든 요약입니다. 요청 ID와 확인 시각은 Vercel 로그에서 별도로 대조해야 합니다.',
  };
}
