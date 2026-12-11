import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { extractAlert } from '../brute-force/read-alerts.mjs';

export async function readAlerts() {
  const fixture = JSON.parse(await readFile(new URL('../fixtures/web-injection.json', import.meta.url), 'utf8'));
  if (fixture?.schema !== 'aleph.xdr.fixture.v1' || fixture.moduleKey !== 'web-injection' || !Array.isArray(fixture.alerts)) throw new Error('invalid_fixture');
  return fixture.alerts.map(extractAlert);
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  try { for (const item of await readAlerts()) process.stdout.write(`${JSON.stringify(item)}\n`); }
  catch { process.stderr.write('경보 파일을 읽을 수 없습니다.\n'); process.exitCode = 1; }
}
