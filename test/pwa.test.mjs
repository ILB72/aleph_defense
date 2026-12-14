import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import vm from 'node:vm';

const manifest = JSON.parse(await readFile(new URL('../public/manifest.webmanifest', import.meta.url), 'utf8'));
const html = await readFile(new URL('../public/index.html', import.meta.url), 'utf8');
const offline = await readFile(new URL('../public/offline.html', import.meta.url), 'utf8');
const workerSource = await readFile(new URL('../public/sw.js', import.meta.url), 'utf8');

test('PWA manifest and screens identify install and offline without claiming device approval', () => {
  assert.equal(manifest.display, 'standalone');
  assert.equal(manifest.start_url, '/');
  assert.match(manifest.name, /자료실/u);
  assert.match(html, /rel="manifest"/u);
  assert.match(html, /href="\/icons\/aleph-192\.svg"/u);
  assert.match(html, /앱 설치는 승인이 아니며/u);
  assert.match(offline, /오프라인에서는 로그인하거나 보호된 자료를 읽고 변경할 수 없습니다/u);
  assert.match(offline, /설치.*기기 승인/u);
});

test('service worker caches only public app shell and always bypasses protected APIs', async () => {
  const listeners = {};
  const added = [];
  const removed = [];
  const offlineResponse = { offline: true };
  const caches = {
    open: async () => ({ addAll: async urls => added.push(...urls) }),
    keys: async () => ['aleph-public-shell-old', 'other-cache'],
    delete: async key => { removed.push(key); return true; },
    match: async key => key === '/offline.html' ? offlineResponse : undefined,
  };
  const self = {
    location: { origin: 'https://aleph.example' },
    clients: { claim: async () => {} },
    skipWaiting: async () => {},
    addEventListener: (type, fn) => { listeners[type] = fn; },
  };
  vm.runInNewContext(workerSource, { self, caches, URL, Response, fetch: async () => { throw new Error('offline'); } });

  let installPromise;
  listeners.install({ waitUntil: promise => { installPromise = promise; } });
  await installPromise;
  assert.ok(added.includes('/'));
  assert.ok(added.includes('/offline.html'));
  assert.ok(added.every(path => !path.startsWith('/api/') && path !== '/aleph.json' && path !== '/data.json'));

  let activatePromise;
  listeners.activate({ waitUntil: promise => { activatePromise = promise; } });
  await activatePromise;
  assert.deepEqual(removed, ['aleph-public-shell-old']);

  for (const pathname of ['/api/notes', '/aleph.json', '/data.json']) {
    let handled = false;
    listeners.fetch({ request: { method: 'GET', mode: 'cors', url: 'https://aleph.example' + pathname }, respondWith: () => { handled = true; } });
    assert.equal(handled, false, `${pathname} must go directly to the network`);
  }

  let navigationResponse;
  listeners.fetch({ request: { method: 'GET', mode: 'navigate', url: 'https://aleph.example/private-page' }, respondWith: promise => { navigationResponse = promise; } });
  assert.deepEqual(await navigationResponse, offlineResponse);
});
