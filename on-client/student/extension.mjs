// 이 파일은 학생이 같은 프로젝트에서 이어서 구현합니다.
// 제공 UI를 받은 것만으로 단계 완료를 인정하지 않습니다.

// ---- 13단계: 로그인 사용자·기기·세션 표시 (renderIdentity 전용 도우미) ----
const DEVICE_LABELS = { compliant: '정상(보안 기준 충족)', noncompliant: '점검 필요(보안 기준 미충족)', unknown: '확인 불가' };
const SESSION_LABELS = { active: '사용 중(활성)', expired: '만료', revoked: '취소(철회됨)', unknown: '확인 불가' };
const MODE_LABELS = { demo: '예제 자료', disconnected: '연결 없음', unknown: '확인 불가' };

// ---- 14단계: 접근 판정 표시 (renderDecision 전용 문구) ----
const DECISION_LABELS = { allow: '접근 허용(allow)', deny: '접근 거부(deny)', challenge: '추가 인증 또는 확인 필요(challenge)', unknown: '판정 확인 불가(unknown)' };
const DECISION_NOTES = {
  allow: '정책상 접근이 허용된 결과이며, 실제 앱 접속 성공을 보장하지 않습니다.',
  challenge: '추가 확인이 필요합니다. 이 앱이 확인 절차를 대신 수행하지 않습니다.',
  unknown: '접근 여부를 확인하지 못했습니다. 접근이 허용된 것이 아닙니다.',
};

function idText(tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function idLabel(map, status) {
  return Object.hasOwn(map, status) ? map[status] : '확인 불가';
}

// 실제 연결(connected)이 아닌 모드는 loading·error·ok 모두에서 함께 알린다.
function idModeNote(resource) {
  const mode = resource && resource.mode;
  if (mode === 'connected') return null;
  return idText('p', MODE_LABELS[mode] ?? MODE_LABELS.unknown, 'identity-mode');
}

// 한 자료의 상태 분기. ok일 때만 renderOk 결과를 넣고, 그 밖에는 이전 값 없이 상태 문구만 둔다.
function idSection(title, resource, renderOk) {
  const section = document.createElement('section');
  section.appendChild(idText('h4', title));
  const note = idModeNote(resource);
  if (note) section.appendChild(note);
  if (!resource || resource.status === 'loading') {
    section.appendChild(idText('p', '불러오는 중'));
  } else if (resource.status === 'error') {
    const message = resource.error && typeof resource.error.message === 'string' && resource.error.message
      ? resource.error.message : '서버 응답을 확인하지 못했습니다';
    section.appendChild(idText('p', `연결 실패: ${message}`));
  } else if (resource.status === 'ok' && resource.data != null) {
    section.appendChild(renderOk(resource.data));
  } else {
    section.appendChild(idText('p', '확인 불가'));
  }
  return section;
}

function idMe(data) {
  const box = document.createElement('div');
  const user = data.user || {};
  const device = data.device || {};
  const session = data.session || {};
  box.appendChild(idText('p', `사용자: ${user.label ?? '확인 불가'}`));
  box.appendChild(idText('p', `현재 기기: ${device.label ?? '확인 불가'} · ${idLabel(DEVICE_LABELS, device.status)}`));
  box.appendChild(idText('p', `현재 세션: ${idLabel(SESSION_LABELS, session.status)}`));
  return box;
}

function idList(items, describe, emptyText) {
  if (!Array.isArray(items) || items.length === 0) return idText('p', emptyText);
  const list = document.createElement('ul');
  for (const item of items) list.appendChild(idText('li', describe(item || {})));
  return list;
}

export function createStudentView() {
  return {
    renderIdentity({ me, devices, sessions } = {}) {
      const root = document.createElement('div');
      root.className = 'student-identity';
      root.appendChild(idSection('로그인 사용자', me, idMe));
      root.appendChild(idSection('기기 목록', devices, (data) =>
        idList(data, (d) => `${d.label ?? d.id ?? '이름 없음'} · ${idLabel(DEVICE_LABELS, d.status)}`, '표시할 기기가 없습니다')));
      root.appendChild(idSection('세션 목록', sessions, (data) =>
        idList(data, (s) => `${s.id ?? '번호 없음'} · ${idLabel(SESSION_LABELS, s.status)}`, '표시할 세션이 없습니다')));
      return root;
    },
    renderDecision({ status, mode, data, error, appId } = {}) {
      const root = document.createElement('div');
      root.className = 'student-decision';
      const note = idModeNote({ mode });
      if (note) root.appendChild(note);
      if (status === 'loading') {
        root.appendChild(idText('p', '판정 확인 중'));
      } else if (status === 'error') {
        // 요청 실패는 접근 판정이 아니다: 거부 판정과 구분해 알린다.
        const message = error && typeof error.message === 'string' && error.message ? error.message : '서버 응답을 확인하지 못했습니다';
        root.appendChild(idText('p', `요청 실패: ${message}`));
        root.appendChild(idText('p', '이 결과는 접근 거부 판정이 아니라 요청 실패입니다. 접근 여부는 확인되지 않았습니다.'));
      } else if (status === 'ok' && data && typeof data === 'object') {
        const code = typeof data.decision === 'string' ? data.decision : 'unknown';
        const known = Object.hasOwn(DECISION_LABELS, code);
        const key = known ? code : 'unknown';
        root.appendChild(idText('p', `대상 업무 앱: ${data.appId ?? appId ?? '확인 불가'}`));
        root.appendChild(idText('p', DECISION_LABELS[key]));
        if (DECISION_NOTES[key]) root.appendChild(idText('p', DECISION_NOTES[key]));
        root.appendChild(idText('p', `판정 이유: ${typeof data.reason === 'string' && data.reason ? data.reason : '확인 불가'}`));
        root.appendChild(idText('p', `판정 시각: ${typeof data.checkedAt === 'string' && data.checkedAt ? data.checkedAt : '확인 불가'}`));
      } else if (status === 'idle' || status == null) {
        root.appendChild(idText('p', '앱을 골라 접속을 요청하세요'));
      } else {
        root.appendChild(idText('p', DECISION_LABELS.unknown));
        root.appendChild(idText('p', DECISION_NOTES.unknown));
      }
      return root;
    },
    renderEvents() { return '학생 구현 대기: 본인 접속·XDR 기록을 연결하세요.'; },
    renderStatus() { return '학생 구현 대기: 기기·세션·알림과 연결 점검 상태를 구분하세요.'; },
    renderVulnerabilities() { return '학생 구현 대기: 정확한 설치 버전·OSV 출처·조회 시각·부분 결과·조회 실패를 구분하세요.'; },
    renderAiConnection() { return '학생 구현 대기: 모델 응답 점검과 실제 사건 설명을 구분하고 AI 오류·취소·수동 복구를 안내하세요.'; },
    renderExplanation() { return '학생 구현 대기: 선택한 사건의 근거·규칙·현재 상태와 AI 설명을 연결하세요. 제안은 자동 실행하지 않습니다.'; },
    renderAction() { return '학생 구현 대기: 현재 사건·조치·실제 대상·사람 확인·ACK와 원천 효과·unknown을 구분하세요.'; },
  };
}
