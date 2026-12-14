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
let revision = 0;
let signedIn = false;
let editingId = null;
let restorePreview = null;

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
    const response = await fetch(id ? `/api/notes/${encodeURIComponent(id)}` : '/api/notes', {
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
    const response = await fetch('/api/notes', {
      cache: 'no-store',
    });
    if (!response.ok) throw new Error('unavailable');
    const data = await response.json();
    if (!Array.isArray(data)) throw new Error('invalid');
    if (current !== revision) return;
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
          const response = await fetch('/api/notes/backup', {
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
    if (current === revision) message('자료를 불러오지 못했습니다. 로그인 상태와 연결을 확인하세요.');
  }
}

function updateSession(active) {
  signedIn = active;
  const current = ++revision;
  editor.hidden = !signedIn;
  restoreTools.hidden = !signedIn;
  form.hidden = signedIn;
  logout.hidden = !signedIn;
  status.textContent = signedIn ? '로그인했습니다.' : '로그인하지 않았습니다.';
  if (signedIn) {
    message('가상 자료를 불러오는 중입니다.');
    void loadNotes(current);
  } else {
    resetEditor(); noteStatus.textContent = '';
    clearRestorePreview();
    message('로그인하면 가상 자료를 볼 수 있습니다.');
  }
}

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
    const response = await fetch('/api/notes/restore/preview', {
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
    const response = await fetch('/api/notes/restore', {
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
