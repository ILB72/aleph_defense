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
  // 16단계: 이 앱에 연결되지 않은 조치는 요청을 보내지 않는 비활성 안내 버튼으로만 알린다.
  const actions = Array.isArray(record.supportedActions) ? record.supportedActions.filter((a) => typeof a === 'string' && a) : [];
  if (actions.length > 0) {
    box.appendChild(idText('h5', '조치'));
    for (const action of actions) {
      const button = idText('button', `${action} 미지원`);
      button.type = 'button';
      button.disabled = true;
      box.appendChild(button);
    }
    box.appendChild(idText('p', '조치 실행 연결은 준비 중입니다. 아직 지원하지 않는 조치이며 어떤 요청도 보내지 않았습니다.'));
  }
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

// ---- 16단계: 알림·기기·세션·오류·빈 화면 (renderStatus 전용) ----
const RETRY_GUIDE = '다시 시도는 위쪽 다시 불러오기 버튼을 직접 누르세요. 자동으로 다시 요청하지 않습니다.';

function stSafe(value, max = 120) {
  if (typeof value !== 'string' && typeof value !== 'number') return '확인 불가';
  const text = String(value).replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
  return text ? text.slice(0, max) : '확인 불가';
}

function stFailure(what, resource) {
  const box = document.createElement('div');
  const error = resource.error || {};
  const timedOut = typeof error.code === 'string' && error.code.toUpperCase().includes('TIMEOUT');
  const message = typeof error.message === 'string' && error.message ? error.message : '서버 응답을 확인하지 못했습니다';
  box.appendChild(idText('p', `${what}을(를) 불러오지 못했습니다${timedOut ? '(시간 초과)' : ''}: ${message}`));
  box.appendChild(idText('p', RETRY_GUIDE));
  return box;
}

// loading·error·빈 목록·ok를 서로 다른 문장으로 나눈다.
function stSection(title, what, resource, emptyText, renderItems) {
  const section = document.createElement('section');
  section.appendChild(idText('h4', title));
  const note = idModeNote(resource);
  if (note) section.appendChild(note);
  if (!resource || resource.status === 'loading') section.appendChild(idText('p', '불러오는 중'));
  else if (resource.status === 'error') section.appendChild(stFailure(what, resource));
  else if (resource.status === 'ok' && Array.isArray(resource.data)) {
    section.appendChild(resource.data.length === 0 ? idText('p', emptyText) : renderItems(resource.data));
  } else section.appendChild(idText('p', `${what} 확인 불가`));
  return section;
}

function stDiagnosticLines(diagnostics) {
  const d = diagnostics && diagnostics.status === 'ok' && diagnostics.data && typeof diagnostics.data === 'object' ? diagnostics.data : null;
  const engine = d && d.engine && typeof d.engine === 'object' ? d.engine : {};
  return [
    ['requestId', d ? stSafe(d.requestId) : '확인 불가'],
    ['component', d ? stSafe(d.component) : '확인 불가'],
    ['version', d ? stSafe(d.version) : '확인 불가'],
    ['checkedAt', d ? stSafe(d.checkedAt) : '확인 불가'],
    ['engine.mode', d ? stSafe(engine.mode) : '확인 불가'],
    ['engine.code', d ? stSafe(engine.code) : '확인 불가'],
  ];
}

function stRenderStatus({ devices, sessions, notifications, diagnostics, mode } = {}) {
  const root = document.createElement('div');
  root.className = 'student-status';
  const note = idModeNote({ mode });
  if (note) root.appendChild(note);

  root.appendChild(stSection('기기', '기기 목록', devices, '등록된 기기가 없습니다', (items) =>
    idList(items, (d) => `${stSafe(d.label ?? d.id)} · 상태 ${stSafe(d.status)} — ${idLabel(DEVICE_LABELS, d.status)}`, '등록된 기기가 없습니다')));
  const sessionsBox = stSection('세션', '세션', sessions, '현재 연결이 없습니다', (items) =>
    idList(items, (s) => `${stSafe(s.id)} · 상태 ${stSafe(s.status)} — ${idLabel(SESSION_LABELS, s.status)}`, '현재 연결이 없습니다'));
  sessionsBox.appendChild(idText('p', '세션은 현재 검증된 연결 한 개만 표시합니다.'));
  root.appendChild(sessionsBox);

  const alerts = document.createElement('section');
  alerts.appendChild(idText('h4', '알림'));
  if (!Array.isArray(notifications)) alerts.appendChild(idText('p', '알림 확인 불가'));
  else if (notifications.length === 0) alerts.appendChild(idText('p', '주의할 알림이 없습니다'));
  else alerts.appendChild(idList(notifications, (n) => `[자료 ${stSafe(n.resource)}] ${stSafe(n.code)}: ${stSafe(n.message, 200)}`, '주의할 알림이 없습니다'));
  root.appendChild(alerts);

  const diag = document.createElement('section');
  diag.appendChild(idText('h4', '도움정보'));
  if (!diagnostics || diagnostics.status === 'loading') diag.appendChild(idText('p', '불러오는 중'));
  else if (diagnostics.status === 'error') diag.appendChild(stFailure('도움정보', diagnostics));
  else if (diagnostics.status === 'ok') diag.appendChild(idList(stDiagnosticLines(diagnostics), ([k, v]) => `${k}: ${v}`, '도움정보 확인 불가'));
  else diag.appendChild(idText('p', '도움정보는 아직 불러오지 않았습니다. 제공 화면에서 도움정보를 확인하세요.'));
  const result = idText('p', '');
  const copy = idText('button', '도움정보 복사');
  copy.type = 'button';
  copy.addEventListener('click', async () => {
    const text = stDiagnosticLines(diagnostics).map(([k, v]) => `${k}: ${v}`).join('\n');
    try {
      await navigator.clipboard.writeText(text);
      result.textContent = '복사했습니다. 이 정보는 도움 요청에 쓰이며 비밀번호·토큰·키는 포함하지 않습니다.';
    } catch {
      result.textContent = '복사하지 못했습니다. 위 값을 직접 선택해 복사하세요.';
    }
  });
  diag.appendChild(copy);
  diag.appendChild(result);
  root.appendChild(diag);
  return root;
}

// ---- 17단계: AI 연결 상태와 사건 설명 기초 (renderAiConnection·renderExplanation 전용) ----
// 원인 구분: 코드 일부로 찾는다. 위에서부터 처음 맞는 항목을 쓴다.
const AI_CAUSES = [
  [/CANCEL/, '취소', '요청을 취소했습니다. 이전 결과는 현재 결과가 아닙니다.'],
  [/MODEL_LIST_EMPTY|MODEL_NOT_CONFIGURED|NO_MODEL/, '쓸 수 있는 모델 없음', '담당자에게 모델 허용 설정 확인을 요청하세요.'],
  [/PROVISIONING|UNVERIFIED|NOT_READY/, '권한 준비 중·확인 불가', '학생 잘못이 아닙니다. 담당자에게 계정 연결과 앱 권한 확인을 요청하세요.'],
  [/AUTH_REQUIRED|AUTHORIZATION_CHANGED|UNAUTHORIZED/, '인증 실패', '계정 연결을 다시 확인하고, 계속되면 담당자에게 확인을 요청하세요.'],
  [/ACCESS_BLOCKED|FORBIDDEN/, '접근 제한', '계정 연결을 다시 확인하고 담당자에게 이용 권한을 확인하세요.'],
  [/BUDGET|LIMIT_REACHED|QUOTA/, '반 사용량·이용 한도', '담당자에게 확인을 요청하세요.'],
  [/SESSION_CLOSED/, '이용 시간 아님', '현재 AI 이용 시간이 아닙니다. 이용 시간을 확인하세요.'],
  [/RATE_LIMIT|TIMEOUT|NETWORK/, '요청 제한·시간 초과·네트워크', '잠시 뒤 직접 다시 점검하세요.'],
];

function aiCause(code) {
  const upper = typeof code === 'string' ? code.toUpperCase() : '';
  const hit = AI_CAUSES.find(([pattern]) => pattern.test(upper));
  return hit ? { label: hit[1], guide: hit[2] } : { label: '확인 불가', guide: '원인을 확인하지 못했습니다. 담당자에게 확인을 요청하세요.' };
}

const AI_MANUAL = '다시 점검은 사용자가 직접 버튼을 눌러 시작합니다. 자동으로 다시 점검하지 않습니다.';

function aiRenderConnection({ status, mode, data, error, checkedAt } = {}) {
  const root = document.createElement('div');
  root.className = 'student-ai-connection';
  const note = idModeNote({ mode });
  if (note) root.appendChild(note);
  if (status === 'loading') {
    root.appendChild(idText('p', 'AI 연결 점검 중'));
  } else if (status === 'error') {
    const code = error && typeof error.code === 'string' && error.code ? stSafe(error.code, 80) : '확인 불가';
    const message = error && typeof error.message === 'string' && error.message ? stSafe(error.message, 200) : '확인 불가';
    const cause = aiCause(error && error.code);
    root.appendChild(idText('p', `AI 연결 점검 실패 · 오류 코드 ${code}: ${message}`));
    root.appendChild(idText('p', `원인 구분: ${cause.label}`));
    root.appendChild(idText('p', cause.guide));
    root.appendChild(idText('p', AI_MANUAL));
  } else if (status === 'ok' && data && typeof data === 'object') {
    const auth = data.audienceAuthorization;
    root.appendChild(idText('p', auth === 'verified' ? '앱 권한 확인 후 점검(verified)' : auth === 'test' ? '시험 연결 점검(test)' : '권한 확인 방식 확인 불가'));
    root.appendChild(idText('p', `사용 가능한 모델 수: ${Number.isInteger(data.modelCount) ? data.modelCount : '확인 불가'}`));
    root.appendChild(idText('p', `점검 시각: ${stSafe(checkedAt)}`));
    root.appendChild(idText('p', '연결만 점검했습니다. 사건 설명은 아직 실행하지 않았습니다. 모델 목록 응답은 사건 설명이 아닙니다.'));
    root.appendChild(idText('p', AI_MANUAL));
  } else {
    // idle 또는 알 수 없는 상태: 이전 점검 결과를 남기지 않는다.
    root.appendChild(idText('p', 'AI 연결 점검 전'));
    root.appendChild(idText('p', AI_MANUAL));
  }
  return root;
}

// 근거 ID가 기록의 근거에 모두 있는지 확인한다. 없으면 그 설명은 쓰지 않는다.
function aiExplanationUsable(event, data) {
  if (!data || typeof data !== 'object' || typeof data.summary !== 'string' || !data.summary) return false;
  if (data.executed === true) return false;
  const known = new Set((Array.isArray(event.evidence) ? event.evidence : []).map((e) => e && e.id));
  const ids = Array.isArray(data.evidenceIds) ? data.evidenceIds : null;
  if (!ids || ids.some((id) => !known.has(id))) return false;
  const proposals = Array.isArray(data.proposals) ? data.proposals : [];
  return proposals.every((p) => p && Array.isArray(p.evidenceIds) && p.evidenceIds.every((id) => known.has(id)));
}

function aiRenderExplanation({ event, explanation } = {}) {
  const root = document.createElement('div');
  root.className = 'student-explanation';
  if (!event || event.id == null) {
    root.appendChild(idText('p', '보안 기록에서 기록을 먼저 고르세요'));
    return root;
  }
  const eventId = String(event.id);
  const status = explanation && explanation.status;
  if (status === 'loading') {
    root.appendChild(idText('p', `사건 ${eventId}: 설명 요청 중`));
  } else if (status === 'error') {
    const error = explanation.error || {};
    root.appendChild(idText('p', `AI 설명 실패: ${stSafe(error.code, 80)}: ${stSafe(error.message, 200)}`));
    root.appendChild(idText('p', '기록은 그대로입니다. AI 연결이나 응답 문제는 과제 실패가 아닙니다. 이미 실행했다고 답한 설명은 쓸 수 없습니다.'));
  } else if (status === 'ok') {
    const data = explanation.data;
    if (!aiExplanationUsable(event, data)) {
      root.appendChild(idText('p', `사건 ${eventId}: 이 AI 설명은 쓸 수 없습니다. 근거가 맞지 않거나 이미 실행했다고 답했습니다(ON_AI_INVALID_OUTPUT).`));
      root.appendChild(idText('p', '설명 내용을 표시하지 않습니다. 기록은 그대로입니다.'));
      return root;
    }
    root.setAttribute('data-student-explanation-event', eventId);
    root.appendChild(idText('p', `사건 ID: ${eventId}`));
    root.appendChild(idText('h4', 'AI 설명(참고용)'));
    root.appendChild(idText('p', data.summary));
    root.appendChild(idText('h5', '인용한 근거'));
    const evidence = event.evidence || [];
    root.appendChild(idList(data.evidenceIds, (id) => `${id} — ${(evidence.find((e) => e && e.id === id) || {}).text ?? ''}`, '인용한 근거가 없습니다'));
    root.appendChild(idText('h5', '적용된 규칙'));
    root.appendChild(idList(event.rules, (r) => `${r.id ?? '번호 없음'} — ${r.text ?? ''}`, '규칙이 없습니다'));
    root.appendChild(idText('h5', '확인 불가 상태'));
    const state = event.state || {};
    const names = [['access', '접속'], ['session', '세션'], ['device', '기기']];
    const unknowns = names.filter(([k]) => state[k] === 'unknown' || typeof state[k] !== 'string' || !state[k]);
    root.appendChild(unknowns.length
      ? idList(unknowns, ([k, n]) => `${n}: 확인 불가(${typeof state[k] === 'string' && state[k] ? state[k] : '값 없음'}) — 정상이나 안전으로 보지 않습니다`, '')
      : idText('p', '없음'));
    root.appendChild(idText('h5', 'AI 조치 제안'));
    const proposals = Array.isArray(data.proposals) ? data.proposals : [];
    if (proposals.length === 0) {
      const supported = Array.isArray(event.supportedActions) ? event.supportedActions : [];
      root.appendChild(idText('p', supported.length === 0
        ? '연동 시스템이 지원하는 조치가 없어 제안이 없습니다(정상)'
        : 'AI가 제안한 조치가 없습니다'));
    } else {
      root.appendChild(idList(proposals, (p) => `${stSafe(p.action)} — ${stSafe(p.reason, 200)}`, ''));
      root.appendChild(idText('p', '사람 확인이 필요하며 실행되지 않았습니다'));
    }
  } else {
    root.appendChild(idText('p', `사건 ${eventId}: 사건 설명을 아직 요청하지 않았습니다.`));
  }
  return root;
}

// ---- 19단계: AI 조치 제안과 서버 처리 결과 구분 (renderAction 전용) ----
// 표시만 한다. 버튼·요청·확인 번호를 만들지 않고, 제공 화면의 버튼을 쓰게 안내한다.
const ACTION_HEADINGS = {
  idle: '아직 미실행(idle)',
  loading: '연동 시스템에 확인 중(loading) · 결과가 아직 확인되지 않았습니다',
  prepared: '준비됨·미실행(prepared)',
  executing: '서버에 전달 중(executing) · 결과가 아직 확인되지 않았습니다',
  pending: '서버 접수·처리 중(pending) · 서버가 받은 것(ACK)은 효과 확인이 아닙니다. 결과가 아직 확인되지 않았습니다',
  denied: '거절(denied)',
  failed: '실패(failed)',
  unknown: '결과 불명(unknown)',
  expired: '확인 기한 지남(expired) · 다시 준비하세요',
  error: '요청 처리 안 됨(error)',
};

function acRenderAction({ status, event, actionId, target, receipt, observation, message, confirmationExpiresAt, error } = {}) {
  const root = document.createElement('div');
  root.className = 'student-action';
  const confirmed = status === 'succeeded' && observation && observation.effectApplied === true;
  let heading;
  if (confirmed) heading = '효과 확인(succeeded)';
  else if (status === 'succeeded') heading = '결과 불명(unknown) · 서버가 효과를 확인하지 않았습니다';
  else heading = Object.hasOwn(ACTION_HEADINGS, status) ? ACTION_HEADINGS[status] : '조치 상태 확인 불가';
  root.appendChild(idText('p', heading));

  if (status === 'idle' || status == null) {
    root.appendChild(idText('p', '아직 아무 조치도 실행하지 않았습니다. 기록에 연동 시스템이 지원하는 조치가 없으면 조치 준비 버튼이 나오지 않는 것이 정상입니다.'));
  }
  if (status === 'prepared') root.appendChild(idText('p', '사람이 대상과 조치를 확인하기 전에는 실행되지 않습니다. 확인은 제공 화면의 버튼으로 하세요.'));
  if (status === 'unknown' || (status === 'succeeded' && !confirmed)) {
    root.appendChild(idText('p', '효과가 없다고도, 성공했다고도 판단하지 마세요. 제공 화면의 「연동 시스템 결과만 재조회」 버튼으로 결과만 다시 확인하세요.'));
  }
  if ((status === 'denied' || status === 'failed') && typeof message === 'string' && message) root.appendChild(idText('p', `사유: ${stSafe(message, 200)}`));
  if (status === 'error') root.appendChild(idText('p', `${stSafe(error && error.code, 80)}: ${stSafe(error && error.message, 200)}`));

  const eventId = event && event.id != null ? String(event.id) : null;
  if (eventId) {
    root.setAttribute('data-student-action-event', eventId);
    root.appendChild(idText('p', `사건 ID: ${eventId}`));
    const ids = Array.isArray(event.evidence) ? event.evidence.map((e) => e && e.id).filter((id) => typeof id === 'string' && id) : [];
    if (ids.length) root.appendChild(idText('p', `근거 ID: ${ids.map((id) => stSafe(id, 80)).join(', ')}`));
  }
  if (actionId) root.appendChild(idText('p', `조치: ${stSafe(actionId, 80)}`));
  if (target && target.id != null) root.appendChild(idText('p', `실제 대상: ${stSafe(target.id)} · 세대(generation) ${stSafe(target.generation)}`));
  if (receipt && receipt.requestId) {
    root.setAttribute('data-student-action-request', String(receipt.requestId));
    root.appendChild(idText('p', `요청 ID: ${stSafe(receipt.requestId)}`));
  }
  if (receipt && receipt.receiptId) root.appendChild(idText('p', `영수증 ID: ${stSafe(receipt.receiptId)}`));
  if (receipt && receipt.version != null) root.appendChild(idText('p', `버전: ${stSafe(receipt.version)}`));
  if (status === 'prepared' && confirmationExpiresAt) root.appendChild(idText('p', `확인 기한: ${stSafe(confirmationExpiresAt)}`));
  if (confirmed) {
    root.appendChild(idText('p', `관측 시각: ${stSafe(observation.observedAt)}`));
    root.appendChild(idText('p', 'effectApplied: true'));
  }
  return root;
}

// ---- 20단계: 설치 패키지와 공개 취약점 정보 대조 (renderVulnerabilities 전용) ----
// 표시만 한다. 외부 조회는 하지 않고, 제공 서버가 보낸 결과만 그대로 보여 준다.
const VULN_SCAN_LABELS = {
  complete: '모두 조회(complete)',
  partial: '일부 조회 실패(partial)',
  not_checked: '아직 조회 안 함(not_checked)',
  not_configured: '조회 준비 미완료(not_configured)',
  unverifiable: 'lock 파일 확인 불가(unverifiable)',
};
const VULN_PACKAGE_LABELS = {
  known_vulnerabilities: '알려진 항목 있음(known_vulnerabilities)',
  none_found: '알려진 항목 없음(none_found)',
  unverifiable: '조회 확인 불가(unverifiable)',
};

function vuEntry(item) {
  if (typeof item === 'string') return stSafe(item, 80);
  if (!item || typeof item !== 'object') return '확인 불가';
  return `${stSafe(item.id, 80)} (수정 시각 ${stSafe(item.modified)})`;
}

function vuPackageRow(pkg) {
  const row = document.createElement('li');
  const name = typeof pkg.name === 'string' ? pkg.name : '';
  const version = typeof pkg.version === 'string' ? pkg.version : '';
  row.setAttribute('data-student-package-name', name);
  row.setAttribute('data-student-package-version', version);
  const status = typeof pkg.status === 'string' ? pkg.status : 'unverifiable';
  const label = Object.hasOwn(VULN_PACKAGE_LABELS, status) ? VULN_PACKAGE_LABELS[status] : '조회 확인 불가(unverifiable)';
  row.appendChild(idText('p', `${stSafe(name)}@${stSafe(version)} · ${label} · 출처 ${stSafe(pkg.source)} · 조회 시각 ${stSafe(pkg.checkedAt)}`));
  const vulns = Array.isArray(pkg.vulnerabilities) ? pkg.vulnerabilities : [];
  if (vulns.length > 0) {
    if (status === 'unverifiable') row.appendChild(idText('p', '일부 확인·전체 조회 확인 불가: 받은 취약점 ID는 아래에 그대로 둡니다.'));
    row.appendChild(idList(vulns, (v) => vuEntry(v), ''));
  } else if (status === 'unverifiable' || !Object.hasOwn(VULN_PACKAGE_LABELS, status)) {
    row.appendChild(idText('p', '조회를 확인하지 못했습니다. 취약점이 없다는 뜻이 아닙니다.'));
  }
  return row;
}

function vuRenderVulnerabilities({ status, mode, data, error } = {}) {
  const root = document.createElement('div');
  root.className = 'student-vulnerabilities';
  const note = idModeNote({ mode });
  if (note) root.appendChild(note);
  if (status === 'loading') {
    root.appendChild(idText('p', '조회 중'));
  } else if (status === 'error') {
    const message = error && typeof error.message === 'string' && error.message ? error.message : '서버 응답을 확인하지 못했습니다';
    root.appendChild(idText('p', `조회 실패: ${stSafe(error && error.code, 80)}: ${stSafe(message, 200)}`));
    root.appendChild(idText('p', '조회 실패는 취약점이 없다는 뜻이 아닙니다. 이전 결과는 현재 결과가 아니며, 다시 조회는 사용자가 직접 시작합니다.'));
  } else if (status === 'ok' && data && typeof data === 'object') {
    const scan = typeof data.status === 'string' ? data.status : 'unverifiable';
    root.appendChild(idText('p', Object.hasOwn(VULN_SCAN_LABELS, scan) ? VULN_SCAN_LABELS[scan] : 'lock 파일 확인 불가(unverifiable)'));
    root.appendChild(idText('p', `lockfileVersion: ${stSafe(data.lockfileVersion)}`));
    root.appendChild(idText('p', `lockfileHash: ${stSafe(data.lockfileHash, 200)}`));
    root.appendChild(idText('p', `조회 시각: ${stSafe(data.checkedAt)}`));
    const packages = Array.isArray(data.packages) ? data.packages.filter((p) => p && typeof p === 'object') : [];
    if (scan === 'partial') root.appendChild(idText('p', '일부 패키지 조회에 실패했습니다. 조회되지 않은 패키지는 취약점이 없다는 뜻이 아닙니다. 이미 받은 취약점 ID는 그대로 둡니다.'));
    if (packages.length === 0) {
      root.appendChild(idText('p', scan === 'complete' ? '조회한 패키지가 없습니다.' : '조회된 패키지가 없습니다. 조회하지 않았거나 확인하지 못했으므로 취약점이 없다는 뜻이 아닙니다.'));
    } else {
      const list = document.createElement('ul');
      for (const pkg of packages) list.appendChild(vuPackageRow(pkg));
      root.appendChild(list);
    }
  } else {
    // idle 또는 알 수 없는 상태: 이전 표를 남기지 않는다.
    root.appendChild(idText('p', '조회 전'));
  }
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
    renderStatus(input) { return stRenderStatus(input); },
    renderVulnerabilities(input) { return vuRenderVulnerabilities(input); },
    renderAiConnection(input) { return aiRenderConnection(input); },
    renderExplanation(input) { return aiRenderExplanation(input); },
    renderAction(input) { return acRenderAction(input); },
  };
}
