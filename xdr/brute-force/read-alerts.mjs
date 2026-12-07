import { readFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const fixtureUrl = new URL('../fixtures/brute-force.json', import.meta.url);
// Omit the whole field if it resembles a credential; never print matched text.
const sensitive = /(?:password|passwd|pwd|secret|token|api[_-]?key|authorization|bearer|private[ _-]?key|비밀번호|암호|토큰|비밀키)|(?:[A-Za-z0-9_+\/=-]{32,})/iu;
function cleanText(value, maxLength) {
  if (typeof value !== 'string' || value.length > maxLength || sensitive.test(value)
      || /[\p{Cc}\p{Cf}]/u.test(value)) return null;
  return value;
}

export function extractAlert(alert) {
  const timestamp = cleanText(alert?.timestamp, 40);
  const source = cleanText(alert?.data?.srcip, 45);
  const account = cleanText(alert?.data?.srcuser, 64);
  const level = alert?.rule?.level;
  return {
    timestamp: timestamp && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/u.test(timestamp)
      && Number.isFinite(Date.parse(timestamp)) ? timestamp : null,
    source: source && isIP(source) ? source : null,
    account: account && /^[\p{L}\p{N}_.@-]+$/u.test(account) ? account : null,
    level: Number.isInteger(level) && level >= 0 && level <= 15 ? level : null,
    description: cleanText(alert?.rule?.description, 300),
  };
}

export async function readAlerts() {
  const fixture = JSON.parse(await readFile(fixtureUrl, 'utf8'));
  if (fixture?.schema !== 'aleph.xdr.fixture.v1' || fixture.moduleKey !== 'brute-force'
      || !Array.isArray(fixture.alerts)) throw new Error('경보 묶음 형식이 올바르지 않습니다.');
  return fixture.alerts.map(extractAlert);
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === pathToFileURL(fileURLToPath(import.meta.url)).href) {
  try {
    for (const alert of await readAlerts()) process.stdout.write(`${JSON.stringify(alert)}\n`);
  } catch {
    process.stderr.write('경보 파일을 읽을 수 없습니다.\n');
    process.exitCode = 1;
  }
}
