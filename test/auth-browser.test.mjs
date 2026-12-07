import assert from 'node:assert/strict';
import { test } from 'node:test';
import { build } from 'esbuild';
import vm from 'node:vm';

test('login UI sends credentials to SDK and reports success, failure and logout', async () => {
  const elements = Object.fromEntries(['login-form', 'login-email', 'login-password', 'logout', 'auth-status', 'login-submit', 'notes', 'editor', 'note-form', 'note-title', 'note-body', 'note-status', 'note-cancel']
    .map(id => [id, { value: '', hidden: false, disabled: false,
      addEventListener(type, handler) { this[type] = handler; }, replaceChildren(...items) { this.children = items; } }]));
  let onChange;
  let credentials;
  let fail = false;
  const auth = {
    onAuthStateChange(callback) { onChange = callback; },
    async signInWithPassword(value) { credentials = value; if (fail) return { error: { code: 'invalid_credentials' } };
      onChange('SIGNED_IN', { access_token: 'test-access' }); return { error: null }; },
    async signOut(options) { assert.equal(options.scope, 'local'); onChange('SIGNED_OUT', null); return { error: null }; },
  };
  const output = await build({ entryPoints: ['src/auth-browser.mjs'], bundle: true, write: false, format: 'iife',
    plugins: [{ name: 'mock-sdk', setup(b) {
      b.onResolve({ filter: /^@supabase\/supabase-js$/ }, () => ({ path: 'sdk', namespace: 'mock' }));
      b.onLoad({ filter: /.*/, namespace: 'mock' }, () => ({ contents: 'export const createClient = () => globalThis.mockClient;', loader: 'js' }));
    } }] });
  let request;
  vm.runInNewContext(output.outputFiles[0].text, { mockClient: { auth }, fetch: async (url, options) => {
    request = { url, options }; return { ok: true, json: async () => [] };
  }, document: {
    querySelector: selector => elements[selector.slice(1)], createElement: () => ({ append() {} }),
  } });
  onChange('INITIAL_SESSION', null);
  elements['login-email'].value = ' student@example.test ';
  elements['login-password'].value = 'test-only';
  await elements['login-form'].submit({ preventDefault() {} });
  assert.equal(credentials.email, 'student@example.test');
  assert.equal(credentials.password, 'test-only');
  assert.equal(elements['login-password'].value, '');
  assert.equal(elements['login-form'].hidden, true);
  assert.equal(request.url, '/api/notes');
  assert.equal(request.options.headers.Authorization, 'Bearer test-access');
  await elements.logout.click();
  assert.equal(elements['login-form'].hidden, false);
  fail = true;
  await elements['login-form'].submit({ preventDefault() {} });
  assert.match(elements['auth-status'].textContent, /올바르지 않습니다/u);
});
