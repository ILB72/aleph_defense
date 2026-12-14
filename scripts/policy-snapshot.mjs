import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import config from '../aleph.config.json' with { type: 'json' };
import { compareExercisePolicy, makeExerciseSnapshot, verifyExerciseSnapshot } from './policy-backup-simulation.mjs';

const root = resolve(import.meta.dirname, '..');
const snapshotPath = resolve(root, 'artifacts', 'step10-policy-backup-v2.json');

export async function currentPolicyText() {
  const [decider, databasePolicy] = await Promise.all([
    readFile(resolve(root, 'src', 'decider.mjs'), 'utf8'),
    readFile(resolve(root, 'supabase', 'notes-backup.sql'), 'utf8'),
  ]);
  return JSON.stringify({ decider, allowedRoutes: config.allowedRoutes, databasePolicy }, null, 2);
}

export async function capturePolicySnapshot() {
  const snapshot = makeExerciseSnapshot(await currentPolicyText());
  await mkdir(dirname(snapshotPath), { recursive: true });
  await writeFile(snapshotPath, JSON.stringify(snapshot, null, 2) + '\n', { encoding: 'utf8', flag: 'wx' });
  return snapshot.digest;
}

export async function compareTestPolicyCopy(currentCopy, trustedDigest) {
  const snapshot = JSON.parse(await readFile(snapshotPath, 'utf8'));
  return compareExercisePolicy(currentCopy, snapshot, trustedDigest);
}

export async function verifyPolicyBackup(trustedDigest) {
  const snapshot = JSON.parse(await readFile(snapshotPath, 'utf8'));
  return verifyExerciseSnapshot(snapshot, trustedDigest);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const digest = await capturePolicySnapshot();
    process.stdout.write('정책 백업 생성 · SHA-256 ' + digest + '\n');
    process.stdout.write('해시는 Aside 진행 기록 등 별도 신뢰 경로에 보관하세요. 정책 본문은 출력하지 않았습니다.\n');
  } catch {
    process.stderr.write('정책 백업을 만들지 못했습니다. 기존 백업은 덮어쓰지 않았습니다.\n');
    process.exitCode = 1;
  }
}
