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
// 훈련 경보의 정황 분류일 뿐 실제 운영 자동 차단을 정당화하지 않습니다.
const TRAINING_REGULAR_MULTI = '같은 주소의 여러 계정 대상 일정 간격 로그인 실패';
const TRAINING_CONSECUTIVE = '같은 주소와 계정의 연속 로그인 실패';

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

// Only local, explicitly attached negations are interpreted; this is not general NLP.
function asserted(pattern, text) {
  const match = pattern.exec(text);
  if (!match) return false;
  const tail = text.slice(match.index + match[0].length).split(/[.!?\n]/u, 1)[0];
  return !/^\s*(?:인지|여부(?:는|가)?|인지는)\s*(?:불명|미확인|모름|알\s*수\s*없|확인되지|확실하지)/u.test(tail)
    && !/^\s*(?:(?:이|가|은|는|을|를|의|으로|으로는|이내|안에|동안)\s*){0,2}(?:(?:반복|유지|발생|사용|이용|확인|적용|이어지|바꾸|변경)(?:되|하|되었|했)?\s*)?(?:아니|아닌|아님|않|없|못|not\b|never\b)/iu.test(tail)
    && !/^\s*(?:을|를|이|가|은|는|으로)?\s*(?:사용하지|사용되지|반복하지|반복되지|이어지지|발생하지|확인되지|바꾸지|변경하지)/u.test(tail);
}

function accountEvidence(data, description) {
  const described = asserted(/(?:여러|다수|다른|바꿔|바꾸|\d+\s*개|두\s*계정)[^.!?\n]{0,25}계정|계정[^.!?\n]{0,25}(?:여러|다수|바꿔|바꾸|\d+\s*개)/u, description);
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
    && !/(?:성공(?:하지|되지)|성공(?:은|이|한\s*적)?\s*(?:없|않|아니)|no\s+(?:successful?\s+)?(?:login\s+)?success)/iu.test(description);
  if (successfulLogin) return result(0.1, '해당 패턴 없음');
  // Password-change failures do not establish an authentication failure.
  const passwordChange = /(?:비밀번호|암호|password)[^.!?\n]{0,20}(?:변경|재설정|change|reset)|(?:change|reset)[^.!?\n]{0,20}password/iu.test(description);
  const loginFailure = asserted(/(?:로그인|인증|접속|auth|login|sign[ -]?in)[^.!?\n]{0,50}?(?:실패|fail)|(?:failed|failure)[^.!?\n]{0,50}?(?:login|auth|sign[ -]?in)/iu, description);
  if (passwordChange && !loginFailure) return result(0.1, '해당 패턴 없음');
  const accountSignal = accountEvidence(data, description);
  const multiAccount = accountSignal.multiple;
  // The same password must be stated; account count alone is not evidence of reuse.
  const samePassword = asserted(/(?:같은|동일한?|하나의|한\s*가지|same|identical)[^.!?\n]{0,20}?(?:비밀번호|암호|password)/iu, description)
    && !/(?:비밀번호|암호|password)[^.!?\n]{0,25}(?:사용하지|사용되지|다르|아니|없|not\s+used|different)/iu.test(description);
  if (samePassword && accountSignal.uncertain) return result(0.55, PATTERNS.spray.name);
  if (multiAccount && samePassword) return result(0.9, PATTERNS.spray.name);
  const failed = loginFailure || asserted(/실패/u, description);
  if (!failed) return result(0.1, '해당 패턴 없음');
  const rawCount = data.count;
  const count = typeof rawCount === 'number' ? rawCount
    : typeof rawCount === 'string' && /^\d{1,6}$/u.test(rawCount) ? Number(rawCount) : NaN;
  const validCount = Number.isSafeInteger(count) && count >= 0 && count <= 100000;
  const minutes = description.match(/(\d{1,3})\s*분\s*(?:안(?:에)?|이내|동안)/u);
  const shortWindow = minutes && Number(minutes[1]) > 0 && Number(minutes[1]) <= MAX_WINDOW_MINUTES
    && asserted(/\d{1,3}\s*분\s*(?:안(?:에)?|이내|동안)/u, description);
  const describedFailures = description.match(/실패(?:가|는|이)?\s*(\d{1,6})\s*건/u);
  const sameSource = asserted(/(?:같은|동일한?)\s*(?:출발\s*)?(?:주소|IP)/iu, description);
  const regular = asserted(/(?:같은|동일한?|일정한?)\s*간격/u, description);
  const sameAccount = asserted(/(?:같은|동일한?)\s*계정/u, description);
  const consecutive = asserted(/(?:연속\s*실패|이어졌|연속|연이어|잇따라)/u, description);
  if (validCount && count >= HIGH_FAILURES && level >= 10 && loginFailure && sameSource
      && multiAccount && !accountSignal.uncertain && regular) return result(0.86, TRAINING_REGULAR_MULTI);
  if (validCount && count >= HIGH_FAILURES && level >= 10 && loginFailure && sameSource
      && sameAccount && consecutive) return result(0.86, TRAINING_CONSECUTIVE);
  if (multiAccount && !(validCount && count >= HIGH_FAILURES && shortWindow
      && describedFailures && Number(describedFailures[1]) === count)) return result(0.65, PATTERNS.spray.name);
  if (validCount && count >= HIGH_FAILURES && shortWindow) return result(0.9, PATTERNS.repeated.name);
  // Explicit iterative guessing is stronger than a high aggregate with no time window.
  const iterativeGuess = asserted(/(?:비밀번호|암호|password)[^.!?\n]{0,30}?(?:한\s*글자씩|한\s*자씩|차례로|하나씩)[^.!?\n]{0,20}?(?:바꿔|바꾸|변경)/iu, description);
  if (validCount && count >= HIGH_FAILURES && iterativeGuess) return result(0.9, PATTERNS.repeated.name);
  if (validCount && count >= 3) return result(0.55, PATTERNS.repeated.name);
  return result(0.2, '해당 패턴 없음');
}
