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

// ---- 15단계: 접속 기록·XDR 경보 목록과 상세 (renderEvents 전용) ----
const KIND_LABELS = { access: '접속 기록', xdr: 'XDR 경보' };
const ACCESS_LABELS = { allowed: '접속 허용됨', denied: '접속 거부됨', unknown: '확인 불가' };
const NO_APP = '앱 확인 불가';

function evOption(value, text) {
  const option = document.createElement('option');
  option.value = value;
  option.textContent = text;
  return option;
}

function evSelect(labelText, options, onChange) {
  const label = document.createElement('label');
  label.appendChild(idText('span', `${labelText} `));
  const select = document.createElement('select');
  select.setAttribute('aria-label', labelText);
  for (const [value, text] of options) select.appendChild(evOption(value, text));
  select.addEventListener('change', onChange);
  label.appendChild(select);
  return { label, select };
}

function evAccess(record) {
  const value = record && record.state && typeof record.state.access === 'string' ? record.state.access : 'unknown';
  return value;
}

function evTime(at) {
  const ms = Date.parse(at);
  return Number.isNaN(ms) ? -Infinity : ms;
}

function evDetail(record) {
  const box = document.createElement('div');
  box.setAttribute('data-student-event-detail', String(record.id));
  box.appendChild(idText('h4', `상세 · ${record.id}`));
  box.appendChild(idText('p', `업무 앱: ${record.appId || NO_APP}`));
  box.appendChild(idText('h5', '근거(evidence)'));
  box.appendChild(idList(record.evidence, (e) => `${e.id ?? '번호 없음'}: ${e.text ?? ''}`, '근거가 없습니다'));
  box.appendChild(idText('h5', '적용된 규칙(rules)'));
  box.appendChild(idList(record.rules, (r) => `${r.id ?? '번호 없음'}: ${r.text ?? ''}`, '규칙이 없습니다'));
  box.appendChild(idText('h5', '상태(state)'));
  const state = record.state || {};
  const raw = (v) => (typeof v === 'string' && v ? v : 'unknown');
  const access = raw(state.access);
  const session = raw(state.session);
  const device = raw(state.device);
  const list = document.createElement('ul');
  list.appendChild(idText('li', `접속(access): ${access} — ${Object.hasOwn(ACCESS_LABELS, access) ? ACCESS_LABELS[access] : '확인 불가(unknown)'}`));
  list.appendChild(idText('li', `세션(session): ${session} — ${idLabel(SESSION_LABELS, session)}`));
  list.appendChild(idText('li', `기기(device): ${device} — ${idLabel(DEVICE_LABELS, device)}`));
  box.appendChild(list);
  return box;
}

function evRenderEvents({ status, mode, data, error } = {}) {
  const root = document.createElement('div');
  root.className = 'student-events';
  const note = idModeNote({ mode });
  if (note) root.appendChild(note);
  if (status === 'loading') {
    root.appendChild(idText('p', '기록 불러오는 중'));
    return root;
  }
  if (status === 'error') {
    const message = error && typeof error.message === 'string' && error.message ? error.message : '서버 응답을 확인하지 못했습니다';
    root.appendChild(idText('p', `기록을 불러오지 못했습니다: ${message}`));
    if (error && error.code === 'CONTRACT_MISMATCH') root.appendChild(idText('p', '확인 불가: 서버 응답이 계약과 달라 기록을 표시하지 않습니다.'));
    return root;
  }
  if (status !== 'ok' || !Array.isArray(data)) {
    root.appendChild(idText('p', '확인 불가: 기록을 표시할 수 없습니다.'));
    return root;
  }
  if (data.length === 0) {
    root.appendChild(idText('p', '표시할 기록이 없습니다'));
    return root;
  }

  // 받은 배열을 복사해 최신순으로 정렬한다(원본은 바꾸지 않는다).
  const records = data.filter((r) => r && typeof r === 'object').slice().sort((a, b) => evTime(b.at) - evTime(a.at));
  const uniq = (pick) => [...new Set(records.map(pick))];
  const kinds = uniq((r) => r.kind);
  const apps = uniq((r) => r.appId || '');
  const accesses = uniq(evAccess);
  let selectedId = null;

  const count = idText('p', '');
  const listBox = document.createElement('div');
  const detailBox = document.createElement('div');
  const kindFilter = evSelect('기록 종류', [['all', '전체'], ...kinds.map((k) => [String(k), `${KIND_LABELS[k] ?? '종류 확인 불가'}(${k})`])], draw);
  const appFilter = evSelect('업무 앱', [['all', '전체'], ...apps.map((a) => [a, a || NO_APP])], draw);
  const accessFilter = evSelect('접속 상태', [['all', '전체'], ...accesses.map((s) => [s, `${Object.hasOwn(ACCESS_LABELS, s) ? ACCESS_LABELS[s] : '확인 불가'}(${s})`])], draw);

  function draw() {
    const kind = kindFilter.select.value;
    const app = appFilter.select.value;
    const access = accessFilter.select.value;
    const shown = records.filter((r) => (kind === 'all' || String(r.kind) === kind) && (app === 'all' || (r.appId || '') === app) && (access === 'all' || evAccess(r) === access));
    count.textContent = `표시 ${shown.length}건 / 전체 ${records.length}건`;
    const list = document.createElement('ul');
    for (const record of shown) {
      const row = document.createElement('li');
      row.setAttribute('data-student-event-id', String(record.id));
      row.appendChild(idText('span', `${record.id} · ${record.at ?? '시각 없음'} · ${KIND_LABELS[record.kind] ?? '종류 확인 불가'}(${record.kind}) · ${record.appId || NO_APP} · ${record.summary ?? ''} `));
      const button = idText('button', `${record.id} 상세`);
      button.type = 'button';
      button.setAttribute('aria-label', `${record.id} 상세`);
      button.addEventListener('click', () => { selectedId = record.id; draw(); });
      row.appendChild(button);
      list.appendChild(row);
    }
    listBox.replaceChildren(shown.length ? list : idText('p', '조건에 맞는 기록이 없습니다'));
    const picked = shown.find((r) => r.id === selectedId);
    if (!picked) selectedId = null;
    detailBox.replaceChildren(...(picked ? [evDetail(picked)] : []));
  }

  root.appendChild(kindFilter.label);
  root.appendChild(appFilter.label);
  root.appendChild(accessFilter.label);
  root.appendChild(count);
  root.appendChild(listBox);
  root.appendChild(detailBox);
  draw();
  return root;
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
    renderEvents(input) { return evRenderEvents(input); },
    renderStatus() { return '학생 구현 대기: 기기·세션·알림과 연결 점검 상태를 구분하세요.'; },
    renderVulnerabilities() { return '학생 구현 대기: 정확한 설치 버전·OSV 출처·조회 시각·부분 결과·조회 실패를 구분하세요.'; },
    renderAiConnection() { return '학생 구현 대기: 모델 응답 점검과 실제 사건 설명을 구분하고 AI 오류·취소·수동 복구를 안내하세요.'; },
    renderExplanation() { return '학생 구현 대기: 선택한 사건의 근거·규칙·현재 상태와 AI 설명을 연결하세요. 제안은 자동 실행하지 않습니다.'; },
    renderAction() { return '학생 구현 대기: 현재 사건·조치·실제 대상·사람 확인·ACK와 원천 효과·unknown을 구분하세요.'; },
  };
}
