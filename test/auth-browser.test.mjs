import assert from 'node:assert/strict';
import { test } from 'node:test';
import { build } from 'esbuild';
import vm from 'node:vm';
import { webcrypto } from 'node:crypto';
import { TextEncoder } from 'node:util';

test('browser uses server session and bundle excludes Supabase keys', async () => {
  const elements = Object.fromEntries(['login-form', 'login-email', 'login-password', 'logout', 'auth-status', 'login-submit', 'notes', 'editor', 'note-form', 'note-title', 'note-body', 'note-status', 'note-cancel', 'restore-tools', 'restore-id', 'restore-preview', 'restore-confirm', 'restore-status', 'operations-tools', 'operations-refresh', 'operations-status', 'operations-summary', 'install-app', 'install-status', 'device-tools', 'device-approval-status', 'device-register', 'device-refresh']
    .map(id => [id, { value: '', textContent: '', hidden: id === 'install-app', disabled: false, addEventListener(type, fn) { this[type] = fn; }, replaceChildren() {} }]));
  const output = await build({ entryPoints: ['src/auth-browser.mjs'], bundle: true, write: false, format: 'iife' });
  const source = output.outputFiles[0].text;
  assert.doesNotMatch(source, /sb_publishable_|sb_secret_|eyJ[A-Za-z0-9_-]{15,}\./u);
  assert.doesNotMatch(source, /localStorage|sessionStorage|indexedDB/u);
  const requests = [];
  const windowEvents = {};
  const serviceWorkerRegistrations = [];
  vm.runInNewContext(source, { fetch: async (url, options) => {
    requests.push({ url, options });
    if (url === '/api/session' && !options.method) return { ok: false, status: 401 };
    return { ok: true, status: 200, json: async () => [] };
  }, window: { addEventListener(type, fn) { windowEvents[type] = fn; } },
  crypto: webcrypto, TextEncoder, location: { origin: 'https://alephdefense.vercel.app' }, URL,
  navigator: { serviceWorker: { register: async url => { serviceWorkerRegistrations.push(url); } } },
  document: { querySelector: selector => elements[selector.slice(1)], createElement: () => ({ append() {} }) } });
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.deepEqual(serviceWorkerRegistrations, ['/sw.js']);
  await windowEvents.beforeinstallprompt({ preventDefault() {}, prompt: async () => {}, userChoice: Promise.resolve({ outcome: 'accepted' }) });
  assert.equal(elements['install-app'].hidden, false);
  await elements['install-app'].click();
  assert.match(elements['install-status'].textContent, /승인/);
  elements['login-email'].value = 'student@example.test';
  elements['login-password'].value = 'test-only';
  await elements['login-form'].submit({ preventDefault() {} });
  assert.equal(elements['login-password'].value, '');
  assert.equal(elements['login-form'].hidden, true);
  assert.equal(requests.find(x => x.options.method === 'POST').url, '/api/session');
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.ok(requests.some(x => x.url === '/api/device/status'));
  assert.equal(elements.editor.hidden, true, 'unapproved device keeps protected notes hidden');
  assert.equal(requests.some(x => x.url === '/api/notes'), false, 'unapproved device never requests notes');
  await elements.logout.click();
  assert.equal(elements['login-form'].hidden, false);
});
