// 훈련용 경보의 명시적 정황이며 실제 운영 자동 차단 기준이 아닙니다.
const PATTERNS = [
  ['반복 SQL 주입 정황', /SQL\s*(?:구문|표식)|데이터베이스 조회를 이어 붙/u],
  ['반복 스크립트 주입 정황', /스크립트\s*(?:삽입|표식)/u],
  ['반복 경로 역행 정황', /경로(?:를 여러 단계 거슬러|\s*이탈)/u],
  ['반복 명령 주입 정황', /명령\s*구분자/u],
];
const result = (action, confidence, reason) => ({ action, confidence, reason });
export function decide(alert) {
  if (!alert || typeof alert !== 'object' || Array.isArray(alert)) return result('record', 0, '유효하지 않은 경보');
  const description = alert.rule?.description;
  const rawCount = alert.data?.count;
  const count = typeof rawCount === 'string' && /^(?:0|[1-9]\d{0,6})$/u.test(rawCount) ? Number(rawCount) : rawCount;
  if (typeof description !== 'string' || description.length > 1000 || !Number.isInteger(count) || count < 1) return result('record', 0.1, '명시적 주입 신호 없음');
  const negated = /(?:주입|삽입|구문|표식|구분자|경로 이탈)[^.!?]{0,20}(?:아니|아닙|아님|없(?:습|음|다)|않(?:았|습|음))|정상|공지|수업/u.test(description);
  const pattern = !negated && PATTERNS.find(([, re]) => re.test(description));
  const mitre = Array.isArray(alert.rule?.mitre) && alert.rule.mitre.includes('T1190');
  const ip = alert.data?.srcip;
  const ipv4 = typeof ip === 'string' && /^(?:\d{1,3}\.){3}\d{1,3}$/u.test(ip)
    && ip.split('.').every(x => Number(x) <= 255 && String(Number(x)) === x);
  const repeated = /반복|연속|번갈아|\d+번/u.test(description)
    && !/반복(?:되)?(?:지\s*않|이\s*없|은\s*없)/u.test(description);
  if (pattern && mitre && ipv4 && Number.isInteger(alert.rule?.level) && alert.rule.level >= 8 && count >= 5 && repeated)
    return result('block', 0.9, pattern[0]);
  if (pattern || (!negated && /주입처럼 보이는|따옴표|이상한 검색|구분 문자|경로에 up|주소가 평소보다 깁/u.test(description))) return result('alert', 0.6, pattern?.[0] ?? '주입 의심 표기');
  return result('record', 0.2, '명시적 주입 신호 없음');
}
