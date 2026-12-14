import { defaultDeviceBrowser } from './device-browser.mjs';

const form = document.querySelector('#login-form');
const email = document.querySelector('#login-email');
const password = document.querySelector('#login-password');
const logout = document.querySelector('#logout');
const status = document.querySelector('#auth-status');
const submit = document.querySelector('#login-submit');
const list = document.querySelector('#notes');
const editor = document.querySelector('#editor');
const noteForm = document.querySelector('#note-form');
const noteTitle = document.querySelector('#note-title');
const noteBody = document.querySelector('#note-body');
const noteStatus = document.querySelector('#note-status');
const noteCancel = document.querySelector('#note-cancel');
const restoreTools = document.querySelector('#restore-tools');
const restoreId = document.querySelector('#restore-id');
const restorePreviewButton = document.querySelector('#restore-preview');
const restoreConfirmButton = document.querySelector('#restore-confirm');
const restoreStatus = document.querySelector('#restore-status');
const operationsTools = document.querySelector('#operations-tools');
const operationsButton = document.querySelector('#operations-refresh');
const operationsStatus = document.querySelector('#operations-status');
const operationsSummary = document.querySelector('#operations-summary');
const installButton = document.querySelector('#install-app');
const installStatus = document.querySelector('#install-status');
const deviceTools = document.querySelector('#device-tools');
const deviceStatus = document.querySelector('#device-approval-status');
const deviceRegisterButton = document.querySelector('#device-register');
const deviceRefreshButton = document.querySelector('#device-refresh');
let revision = 0;
let signedIn = false;
let editingId = null;
let restorePreview = null;
let installPrompt = null;

if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('/sw.js').catch(() => {
    installStatus.textContent = '앱 오프라인 껍데기를 준비하지 못했습니다. 온라인에서 브라우저로 계속 이용할 수 있습니다.';
  });
}

window.addEventListener('beforeinstallprompt', event => {
  event.preventDefault();
  installPrompt = event;
  installButton.hidden = false;
  installStatus.textContent = '설치 가능한 앱입니다. 설치해도 자료 접근 권한은 생기지 않습니다.';
});

installButton.addEventListener('click', async () => {
  if (!installPrompt) {
    installStatus.textContent = '브라우저 메뉴에서 앱 설치를 확인하세요. 설치는 기기 승인이 아닙니다.';
    return;
  }
  const prompt = installPrompt;
  installPrompt = null;
  installButton.hidden = true;
  await prompt.prompt();
  const result = await prompt.userChoice;
  installStatus.textContent = result?.outcome === 'accepted'
    ? '앱을 설치했습니다. 서버 기기 승인 여부는 별도로 확인해야 합니다.'
    : '설치를 취소했습니다. 설치 여부는 서버 승인 상태를 바꾸지 않습니다.';
});

window.addEventListener('appinstalled', () => {
  installButton.hidden = true;
  installStatus.textContent = '앱을 설치했습니다. 서버 기기 승인 여부는 별도로 확인해야 합니다.';
});

function resetEditor() { editingId = null; noteTitle.value = ''; noteBody.value = ''; }
function clearRestorePreview(messageText = '') {
  restorePreview = null;
  restoreConfirmButton.disabled = true;
  restoreStatus.textContent = messageText;
}

async function changeNote(method, id, body) {
  const current = revision;
  if (!signedIn) return;
  try {
    const response = await defaultDeviceBrowser.request(id ? `/api/notes/${encodeURIComponent(id)}` : '/api/notes', {
      method, headers: { 'X-Byteback-Request': '1', ...(body ? { 'Content-Type': 'application/json' } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}), cache: 'no-store',
    });
    if (!response.ok) throw new Error('unavailable');
    if (revision !== current) return;
    resetEditor();
    noteStatus.textContent = method === 'DELETE' ? '메모를 삭제했습니다.' : '메모를 저장했습니다.';
    await loadNotes(current);
  } catch {
    if (revision === current) noteStatus.textContent = '메모를 저장하거나 삭제하지 못했습니다.';
  }
}

noteForm.addEventListener('submit', event => {
  event.preventDefault();
  void changeNote(editingId ? 'PUT' : 'POST', editingId, { title: noteTitle.value, body: noteBody.value });
});
noteCancel.addEventListener('click', () => { resetEditor(); noteStatus.textContent = ''; });

function message(text) {
  const item = document.createElement('li');
  item.textContent = text;
  list.replaceChildren(item);
}

async function loadNotes(current) {
  try {
    const response = await defaultDeviceBrowser.request('/api/notes', {
      cache: 'no-store',
    });
    if (!response.ok) throw new Error('unavailable');
    const data = await response.json();
    if (!Array.isArray(data)) throw new Error('invalid');
    if (current !== revision) return;
    editor.hidden = false;
    restoreTools.hidden = false;
    operationsTools.hidden = false;
    deviceStatus.textContent = '서버가 이 인증 수단의 서명을 확인했습니다. 보호 자료를 표시합니다.';
    list.replaceChildren(...data.map(note => {
      const item = document.createElement('li');
      const title = document.createElement('strong');
      const content = document.createElement('span');
      title.textContent = note.title;
      content.textContent = note.body;
      const edit = document.createElement('button');
      edit.type = 'button'; edit.textContent = '수정';
      edit.addEventListener('click', () => { editingId = note.id; noteTitle.value = note.title; noteBody.value = note.body; noteStatus.textContent = '수정할 내용을 입력하세요.'; });
      const remove = document.createElement('button');
      remove.type = 'button'; remove.textContent = '삭제';
      remove.addEventListener('click', () => { void changeNote('DELETE', note.id); });
      const idLabel = document.createElement('small');
      idLabel.textContent = 'ID: ' + note.id;
      const backup = document.createElement('button');
      backup.type = 'button'; backup.textContent = '백업 만들기';
      backup.addEventListener('click', async () => {
        backup.disabled = true;
        try {
          const response = await defaultDeviceBrowser.request('/api/notes/backup', {
            method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Byteback-Request': '1' },
            body: JSON.stringify({ id: note.id }), cache: 'no-store',
          });
          if (!response.ok) throw new Error('backup_failed');
          restoreId.value = note.id;
          clearRestorePreview('비공개 사본을 만들었습니다. 복구 전에 다시 비교하세요.');
          noteStatus.textContent = '백업한 메모 ID: ' + note.id;
        } catch {
          noteStatus.textContent = '비공개 메모 사본을 만들지 못했습니다.';
        } finally { backup.disabled = false; }
      });
      item.append(title, content, idLabel, edit, remove, backup);
      return item;
    }));
  } catch {
    if (current === revision) {
      editor.hidden = true;
      restoreTools.hidden = true;
      operationsTools.hidden = true;
      message('승인된 기기 서명을 확인하지 못해 보호 자료를 표시하지 않았습니다.');
      deviceStatus.textContent = '승인된 인증 수단으로 확인되지 않았습니다. 자료 접근을 거부했습니다.';
    }
  }
}

async function refreshDeviceStatus(current = revision) {
  deviceStatus.textContent = '서버에서 기기 승인 상태를 확인하고 있습니다.';
  deviceRegisterButton.hidden = true;
  try {
    const response = await fetch('/api/device/status', { cache: 'no-store' });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || !Array.isArray(data.devices)) throw new Error('device_status_unavailable');
    if (current !== revision || !signedIn) return;
    const approved = data.devices.filter(device => device.status === 'approved').length;
    const pending = data.devices.filter(device => device.status === 'pending').length;
    if (approved > 0) {
      deviceStatus.textContent = '서버에 승인된 인증 수단이 있습니다. 보호 자료를 열기 전에 이 요청의 서명을 확인합니다.';
      await loadNotes(current);
    } else {
      editor.hidden = true;
      restoreTools.hidden = true;
      operationsTools.hidden = true;
      message('서버에서 승인된 기기를 확인하기 전에는 보호 자료를 표시하지 않습니다.');
      if (pending > 0) {
        deviceStatus.textContent = '승인 요청이 대기 중입니다. 승인 상태를 다시 확인하세요. 앱 설치는 승인이 아닙니다.';
      } else {
        deviceStatus.textContent = '승인된 기기가 없습니다. 보안 인증 수단을 등록하면 서버에 승인을 요청합니다.';
        deviceRegisterButton.hidden = false;
      }
    }
  } catch {
    if (current !== revision) return;
    editor.hidden = true;
    restoreTools.hidden = true;
    operationsTools.hidden = true;
    message('서버의 기기 승인 상태를 확인하지 못해 보호 자료를 표시하지 않았습니다.');
    deviceStatus.textContent = '승인 상태를 확인하지 못했습니다. 자료 접근을 거부했습니다.';
  }
}

function updateSession(active) {
  signedIn = active;
  const current = ++revision;
  editor.hidden = true;
  restoreTools.hidden = true;
  operationsTools.hidden = true;
  deviceTools.hidden = !signedIn;
  form.hidden = signedIn;
  logout.hidden = !signedIn;
  status.textContent = signedIn ? '로그인했습니다.' : '로그인하지 않았습니다.';
  if (signedIn) {
    message('기기 승인 상태를 확인하는 중입니다.');
    void refreshDeviceStatus(current);
  } else {
    resetEditor(); noteStatus.textContent = '';
    clearRestorePreview();
    deviceRegisterButton.hidden = true;
    deviceStatus.textContent = '기기 승인 상태: 서버 확인 전입니다. 앱 설치는 승인을 의미하지 않습니다.';
    operationsSummary.replaceChildren();
    operationsStatus.textContent = '실제 서버 조회 전입니다.';
    message('로그인하면 가상 자료를 볼 수 있습니다.');
  }
}

deviceRegisterButton.addEventListener('click', async () => {
  deviceRegisterButton.disabled = true;
  deviceStatus.textContent = '보안 인증 수단에서 등록을 진행합니다. 개인 키는 브라우저 저장소에 보관하지 않습니다.';
  try {
    const result = await defaultDeviceBrowser.register();
    deviceStatus.textContent = result.status === 'pending'
      ? '서버가 등록 서명을 확인했습니다. 기기 승인은 검토 대기 중이며 자료는 아직 표시되지 않습니다.'
      : '서버가 기기 등록을 완료하지 못했습니다.';
    await refreshDeviceStatus();
  } catch {
    deviceStatus.textContent = '기기 등록 또는 승인 요청을 완료하지 못했습니다. 자료는 표시하지 않았습니다.';
  } finally { deviceRegisterButton.disabled = false; }
});

deviceRefreshButton.addEventListener('click', () => { void refreshDeviceStatus(); });

operationsButton.addEventListener('click', async () => {
  operationsButton.disabled = true;
  operationsStatus.textContent = '서버 기록을 확인하는 중입니다. 보안 인증 수단의 확인이 필요합니다.';
  try {
    const response = await defaultDeviceBrowser.request('/api/operations', { cache: 'no-store' });
    if (!response.ok) throw new Error('operations_denied');
    const report = await response.json();
    const requestId = response.headers.get('x-vercel-id') ?? '응답 헤더에서 제공되지 않음';
    const responseDate = response.headers.get('date');
    operationsSummary.replaceChildren();
    const add = text => { const item = document.createElement('li'); item.textContent = text; operationsSummary.append(item); };
    add('판정 규칙 (학생 판정기 코드):');
    for (const rule of report.decisionRules) add(`${rule.id}: ${rule.description}`);
    add('운영 탐지 사건: 미연결 (실제 사건 0건이라는 뜻이 아님)');
    add(`기기 상태(DB): 승인 ${report.revocation.counts.approved} · 대기 ${report.revocation.counts.pending} · 폐기 ${report.revocation.counts.revoked}`);
    add(`현재 복구용 백업 스냅샷: ${report.restoreVersions.count}건 · 본문은 표시하지 않음`);
    for (const version of report.restoreVersions.items) {
      add(`백업 스냅샷 · ${version.savedAt ?? '시각 확인 불가'}`);
    }
    add(`요약 생성 시각(UTC): ${report.generatedAt}`);
    add(`요청 ID (Vercel): ${requestId}`);
    add(`응답 시각(서버 Date 헤더): ${responseDate ? new Date(responseDate).toISOString() : '제공되지 않음'}`);
    add('운영 엔진의 사건 전달과 자동 회수는 연결되지 않았습니다.');
    operationsStatus.textContent = '인증된 서버 조회 결과를 표시했습니다.';
  } catch {
    operationsStatus.textContent = '조회가 거부됐거나 서버 기록을 읽을 수 없습니다. 결과를 성공으로 기록하지 마세요.';
  } finally { operationsButton.disabled = false; }
});

async function checkSession() {
  try { const response = await fetch('/api/session', { cache: 'no-store' }); updateSession(response.ok); }
  catch { updateSession(false); status.textContent = '로그인 상태를 확인하지 못했습니다.'; }
}
void checkSession();

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  submit.disabled = true;
  status.textContent = '로그인 중입니다.';
  try {
    const response = await fetch('/api/session', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Byteback-Request': '1' },
      body: JSON.stringify({ email: email.value.trim(), password: password.value }), cache: 'no-store' });
    password.value = '';
    if (response.ok) updateSession(true);
    else {
      const result = await response.json().catch(() => ({}));
      status.textContent = result.error === 'EMAIL_NOT_CONFIRMED' ? '이메일 인증이 완료되지 않았습니다.'
        : result.error === 'RATE_LIMITED' ? '요청이 너무 많습니다. 잠시 후 다시 시도하세요.'
        : response.status === 401 ? '이메일 또는 비밀번호를 확인하세요.' : '로그인 요청을 처리하지 못했습니다.';
    }
  } catch {
    password.value = '';
    status.textContent = '로그인 요청에 실패했습니다. 네트워크 연결을 확인하세요.';
  } finally { submit.disabled = false; }
});

restoreId.addEventListener('input', () => clearRestorePreview());
restorePreviewButton.addEventListener('click', async () => {
  const id = restoreId.value.trim();
  clearRestorePreview('백업과 현재 메모를 확인하고 있습니다.');
  if (!signedIn || !id) { clearRestorePreview('복구할 메모 ID를 입력하세요.'); return; }
  restorePreviewButton.disabled = true;
  try {
    const response = await defaultDeviceBrowser.request('/api/notes/restore/preview', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Byteback-Request': '1' },
      body: JSON.stringify({ id }), cache: 'no-store',
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || data.id !== id || !Array.isArray(data.changedFields)
        || typeof data.backupHash !== 'string' || !(data.currentHash === null || typeof data.currentHash === 'string')) {
      throw new Error(response.status === 409 ? '백업 지문이 맞지 않습니다. 복구하지 않았습니다.'
        : '백업 사본을 확인할 수 없어 복구하지 않았습니다.');
    }
    if (!signedIn || restoreId.value.trim() !== id) return;
    restorePreview = { id, expectedCurrentHash: data.currentHash };
    restoreConfirmButton.disabled = false;
    const current = data.currentHash ? data.currentHash.slice(0, 12) : '삭제됨';
    const fields = data.changedFields.length ? data.changedFields.join(', ') : '변경 없음';
    restoreStatus.textContent = '백업 버전 ' + data.backupVersion + ' · 백업 지문 ' + data.backupHash.slice(0, 12)
      + ' · 현재 지문 ' + current + ' · 변경 범위: ' + fields;
  } catch (error) {
    clearRestorePreview(error.message === '백업 지문이 맞지 않습니다. 복구하지 않았습니다.'
      ? error.message : '백업을 확인하지 못했습니다. 복구하지 않았습니다.');
  } finally { restorePreviewButton.disabled = false; }
});

restoreConfirmButton.addEventListener('click', async () => {
  if (!signedIn || !restorePreview) return;
  const current = restorePreview;
  restoreConfirmButton.disabled = true;
  restoreStatus.textContent = '백업을 다시 검증하고 복구하고 있습니다.';
  try {
    const response = await defaultDeviceBrowser.request('/api/notes/restore', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Byteback-Request': '1' },
      body: JSON.stringify({ id: current.id, expectedCurrentHash: current.expectedCurrentHash }), cache: 'no-store',
    });
    if (response.status === 409) throw new Error('메모가 미리보기 이후 바뀌었습니다. 다시 비교하세요.');
    if (!response.ok) throw new Error('검증된 복구 사본을 적용하지 못했습니다.');
    clearRestorePreview('메모 한 건을 복구했습니다. ID: ' + current.id);
    await loadNotes(revision);
  } catch (error) {
    clearRestorePreview(error.message);
  }
});

logout.addEventListener('click', async () => {
  logout.disabled = true;
  try {
    const response = await fetch('/api/session', { method: 'DELETE', headers: { 'X-Byteback-Request': '1' }, cache: 'no-store' });
    if (response.ok) updateSession(false);
    else status.textContent = '로그아웃 요청에 실패했습니다. 다시 시도하세요.';
  } catch {
    status.textContent = '로그아웃 요청에 실패했습니다. 연결 상태를 확인하세요.';
  } finally { logout.disabled = false; }
});
