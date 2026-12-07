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
let revision = 0;
let signedIn = false;
let editingId = null;

function resetEditor() { editingId = null; noteTitle.value = ''; noteBody.value = ''; }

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
      item.append(title, content, edit, remove);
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
  form.hidden = signedIn;
  logout.hidden = !signedIn;
  status.textContent = signedIn ? '로그인했습니다.' : '로그인하지 않았습니다.';
  if (signedIn) {
    message('가상 자료를 불러오는 중입니다.');
    void loadNotes(current);
  } else {
    resetEditor(); noteStatus.textContent = '';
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
