import { createClient } from '@supabase/supabase-js';

const supabase = createClient('https://tqjhovemydjqdgnrtolo.supabase.co',
  'sb_publishable_cqqIHoZ_jPqJZC6DCDBw7w_yt2dmwR');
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
let accessToken = null;
let editingId = null;

function resetEditor() { editingId = null; noteTitle.value = ''; noteBody.value = ''; }

async function changeNote(method, id, body) {
  const token = accessToken;
  const current = revision;
  if (!token) return;
  try {
    const response = await fetch(id ? `/api/notes/${encodeURIComponent(id)}` : '/api/notes', {
      method, headers: { Authorization: `Bearer ${token}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}), cache: 'no-store',
    });
    if (!response.ok) throw new Error('unavailable');
    if (revision !== current) return;
    resetEditor();
    noteStatus.textContent = method === 'DELETE' ? '메모를 삭제했습니다.' : '메모를 저장했습니다.';
    await loadNotes(token, current);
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

async function loadNotes(token, current) {
  try {
    const response = await fetch('/api/notes', {
      headers: { Authorization: `Bearer ${token}` }, cache: 'no-store',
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

function failure(error) {
  const messages = {
    invalid_credentials: '이메일 또는 비밀번호가 올바르지 않습니다.',
    email_not_confirmed: '이메일 인증이 완료되지 않았습니다.',
    over_request_rate_limit: '요청이 너무 많습니다. 잠시 후 다시 시도하세요.',
    over_email_send_rate_limit: '요청이 너무 많습니다. 잠시 후 다시 시도하세요.',
  };
  return messages[error?.code] ?? '로그인 요청을 처리하지 못했습니다. 연결 상태와 계정 설정을 확인하세요.';
}

supabase.auth.onAuthStateChange((_event, session) => {
  const signedIn = Boolean(session);
  const current = ++revision;
  accessToken = session?.access_token ?? null;
  editor.hidden = !accessToken;
  form.hidden = signedIn;
  logout.hidden = !signedIn;
  status.textContent = signedIn ? '로그인했습니다.' : '로그인하지 않았습니다.';
  if (session?.access_token) {
    message('가상 자료를 불러오는 중입니다.');
    void loadNotes(session.access_token, current);
  } else {
    resetEditor(); noteStatus.textContent = '';
    message('로그인하면 가상 자료를 볼 수 있습니다.');
  }
});

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  submit.disabled = true;
  status.textContent = '로그인 중입니다.';
  try {
    const { error } = await supabase.auth.signInWithPassword({ email: email.value.trim(), password: password.value });
    password.value = '';
    if (error) status.textContent = failure(error);
  } catch {
    password.value = '';
    status.textContent = '로그인 요청에 실패했습니다. 네트워크 연결을 확인하세요.';
  } finally { submit.disabled = false; }
});

logout.addEventListener('click', async () => {
  logout.disabled = true;
  try {
    const { error } = await supabase.auth.signOut({ scope: 'local' });
    if (error) status.textContent = '이 기기에서는 로그아웃했지만 서버 세션 해제 요청에 실패했습니다.';
  } catch {
    status.textContent = '로그아웃 요청에 실패했습니다. 연결 상태를 확인하세요.';
  } finally { logout.disabled = false; }
});
