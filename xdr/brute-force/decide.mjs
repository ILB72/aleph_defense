// patterns.json의 패턴 이름과 조건을 독립 실행 가능한 상수로 둡니다.
const PATTERNS = Object.freeze({
  repeated: Object.freeze({ name: '같은 출발 주소의 짧은 시간 내 반복 로그인 실패',
    condition: '같은 출발 주소에서 짧은 시간 동안 여러 로그인 실패가 발생하거나 이를 집계한 경보가 있는지 확인한다.',
    evidence: 'MITRE ATT&CK T1110은 반복적인 인증 실패를 무차별 대입의 탐지 신호로 설명한다.',
    limitation: '경보의 집계 기간과 실패 횟수가 명시되지 않으면 시도 빈도를 확인할 수 없고, 반복 실패만으로 공격을 확정할 수 없다.' }),
  spray: Object.freeze({ name: '여러 계정을 대상으로 한 패스워드 스프레이 의심',
    condition: '짧은 시간에 같은 출발 주소가 여러 계정에서 로그인 실패를 일으켰다는 관찰 가능한 신호를 확인한다.',
    evidence: 'MITRE ATT&CK T1110.003은 하나 또는 소수의 비밀번호를 여러 계정에 시도하는 패스워드 스프레이를 설명한다.',
    limitation: '현재 경보에는 비밀번호 동일 여부를 확인할 필드가 없으므로 여러 계정에 대한 실패는 의심 신호일 뿐 같은 비밀번호 사용을 추정하거나 확정하지 않는다.' }),
});
// 연습용 기준이며 MITRE가 정한 횟수나 시간은 아닙니다.
const HIGH_FAILURES = 20;
const MAX_WINDOW_MINUTES = 5;

function result(confidence, reason) {
  return { action: confidence >= 0.85 ? 'block' : confidence >= 0.5 ? 'alert' : 'record', confidence, reason };
}

function validSource(value) {
  if (typeof value !== 'string' || value.length > 45) return false;
  const parts = value.split('.');
  if (parts.length === 4) return parts.every(part => /^(?:0|[1-9]\d{0,2})$/u.test(part) && Number(part) <= 255);
  if (!/^[0-9a-f:]+$/iu.test(value) || !value.includes(':')) return false;
  const halves = value.split('::');
  if (halves.length > 2) return false;
  const groups = halves.flatMap(part => part ? part.split(':') : []);
  return groups.every(part => /^[0-9a-f]{1,4}$/iu.test(part))
    && (halves.length === 2 ? groups.length < 8 : groups.length === 8);
}

function accountEvidence(data, description) {
  const described = /(?:여러|다수|다른|바꿔|바꾸|\d+\s*개|두\s*계정)[^.!?\n]{0,25}계정|계정[^.!?\n]{0,25}(?:여러|다수|바꿔|바꾸|\d+\s*개)/u.test(description);
  const present = Object.hasOwn(data, 'accounts');
  const raw = data.accounts;
  const parseCount = value => {
    const n = typeof value === 'number' ? value
      : typeof value === 'string' && /^\d{1,5}$/u.test(value) ? Number(value) : NaN;
    return Number.isSafeInteger(n) && n >= 0 && n <= 10000 ? n : null;
  };
  let list = null, aggregate = null, invalid = false;
  if (present) {
    if (Array.isArray(raw)) list = raw;
    else if (typeof raw === 'string' && raw.length <= 1000 && !/^\d{1,5}$/u.test(raw)) list = raw.split(/[,;]/u);
    else { aggregate = parseCount(raw); if (aggregate === null) invalid = true; }
  }
  let distinct = null;
  if (list !== null) {
    if (list.length > 1000) invalid = true;
    else {
      const valid = list.filter(x => typeof x === 'string' && x.length > 0 && x.length <= 128
        && /^[\p{L}\p{N}_.@-]+$/u.test(x));
      invalid ||= valid.length !== list.length || valid.length === 0;
      distinct = new Set(valid).size;
    }
  }
  for (const name of ['account_count', 'accounts_count']) {
    if (Object.hasOwn(data, name)) {
      const n = parseCount(data[name]);
      if (n === null || (aggregate !== null && aggregate !== n)) invalid = true;
      else aggregate = n;
    }
  }
  if (distinct !== null && aggregate !== null && distinct !== aggregate) invalid = true;
  const count = distinct ?? aggregate;
  if (count !== null && count < 2 && described) invalid = true;
  return { multiple: count === null ? described : count >= 2, uncertain: invalid };
}

export function decide(alert) {
  if (!alert || typeof alert !== 'object' || Array.isArray(alert)) return result(0, '해당 패턴 없음');
  const description = alert.rule?.description;
  const level = alert.rule?.level;
  const data = alert.data;
  if (typeof description !== 'string' || description.length > 2000 || !Number.isInteger(level)
      || level < 0 || level > 15 || !data || typeof data !== 'object' || !validSource(data.srcip)) {
    return result(0, '해당 패턴 없음');
  }
  // A completed successful login is recorded; references such as '성공은 없습니다' are not success.
  const successfulLogin = /(?:성공(?:했|하였|되었습니다|했습|함|했으며)|로그인\s*성공|(?:login|sign[ -]?in)\s+success(?:ful|fully)?)/iu.test(description)
    && !/(?:성공(?:은|이|한\s*적)?\s*(?:없|않|아니)|no\s+(?:successful?\s+)?(?:login\s+)?success)/iu.test(description);
  if (successfulLogin) return result(0.1, '해당 패턴 없음');
  const accountSignal = accountEvidence(data, description);
  const multiAccount = accountSignal.multiple;
  // The same password must be stated; account count alone is not evidence of reuse.
  const samePassword = /(?:같은|동일한?|하나의|한\s*가지|same|identical)[^.!?\n]{0,20}(?:비밀번호|암호|password)/iu.test(description)
    && !/(?:비밀번호|암호|password)[^.!?\n]{0,25}(?:사용하지|사용되지|다르|아니|없|not\s+used|different)/iu.test(description);
  if (samePassword && accountSignal.uncertain) return result(0.55, PATTERNS.spray.name);
  if (multiAccount && samePassword) return result(0.9, PATTERNS.spray.name);
  const failed = /(?:로그인|인증|접속|auth|login|sign[ -]?in)[^.!?\n]{0,50}(?:실패|fail)|실패/iu.test(description)
    || /(?:failed|failure)[^.!?\n]{0,50}(?:login|auth|sign[ -]?in)/iu.test(description);
  if (!failed) return result(0.1, '해당 패턴 없음');
  const rawCount = data.count;
  const count = typeof rawCount === 'number' ? rawCount
    : typeof rawCount === 'string' && /^\d{1,6}$/u.test(rawCount) ? Number(rawCount) : NaN;
  const validCount = Number.isSafeInteger(count) && count >= 0 && count <= 100000;
  const minutes = description.match(/(\d{1,3})\s*분/u);
  const shortWindow = minutes && Number(minutes[1]) > 0 && Number(minutes[1]) <= MAX_WINDOW_MINUTES;
  const describedFailures = description.match(/실패(?:가|는|이)?\s*(\d{1,6})\s*건/u);
  if (multiAccount && !(validCount && count >= HIGH_FAILURES && shortWindow
      && describedFailures && Number(describedFailures[1]) === count)) return result(0.65, PATTERNS.spray.name);
  if (validCount && count >= HIGH_FAILURES && shortWindow) return result(0.9, PATTERNS.repeated.name);
  if (validCount && count >= HIGH_FAILURES && level >= 10
      && Array.isArray(alert.rule?.mitre) && alert.rule.mitre.includes('T1110')) return result(0.85, PATTERNS.repeated.name);
  if (validCount && count >= 3) return result(0.55, PATTERNS.repeated.name);
  return result(0.2, '해당 패턴 없음');
}
