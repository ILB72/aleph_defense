import assert from 'node:assert/strict';
import { test } from 'node:test';
import { build } from 'esbuild';
import vm from 'node:vm';

test('browser uses server session and bundle excludes Supabase keys', async () => {
  const elements = Object.fromEntries(['login-form', 'login-email', 'login-password', 'logout', 'auth-status', 'login-submit', 'notes', 'editor', 'note-form', 'note-title', 'note-body', 'note-status', 'note-cancel', 'restore-tools', 'restore-id', 'restore-preview', 'restore-confirm', 'restore-status']
    .map(id => [id, { value: '', hidden: false, disabled: false, addEventListener(type, fn) { this[type] = fn; }, replaceChildren() {} }]));
  const output = await build({ entryPoints: ['src/auth-browser.mjs'], bundle: true, write: false, format: 'iife' });
  const source = output.outputFiles[0].text;
  assert.doesNotMatch(source, /sb_publishable_|sb_secret_|eyJ[A-Za-z0-9_-]{15,}\./u);
  const requests = [];
  vm.runInNewContext(source, { fetch: async (url, options) => {
    requests.push({ url, options });
    if (url === '/api/session' && !options.method) return { ok: false, status: 401 };
    return { ok: true, status: 200, json: async () => [] };
  }, document: { querySelector: selector => elements[selector.slice(1)], createElement: () => ({ append() {} }) } });
  await new Promise(resolve => setTimeout(resolve, 0));
  elements['login-email'].value = 'student@example.test';
  elements['login-password'].value = 'test-only';
  await elements['login-form'].submit({ preventDefault() {} });
  assert.equal(elements['login-password'].value, '');
  assert.equal(elements['login-form'].hidden, true);
  assert.equal(requests.find(x => x.options.method === 'POST').url, '/api/session');
  assert.ok(requests.some(x => x.url === '/api/notes' && !x.options.headers?.Authorization));
  await elements.logout.click();
  assert.equal(elements['login-form'].hidden, false);
});
