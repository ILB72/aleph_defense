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
// 훈련 경보의 정황 분류일 뿐 실제 운영 자동 차단을 정당화하지 않습니다.
const TRAINING_REGULAR_MULTI = '같은 주소의 여러 계정 대상 일정 간격 로그인 실패';
const TRAINING_CONSECUTIVE = '같은 주소와 계정의 연속 로그인 실패';
const TRAINING_MULTI_ACCOUNT = '여러 계정의 인증 실패 의심 (비밀번호 동일성 미확인)';
const TRAINING_LOCKOUT_RETRY = '잠금 이후 인증 실패 재시도';
const TRAINING_UNUSUAL_SOURCE = '평소와 다른 주소의 로그인 실패';
const TRAINING_IRREGULAR = '한 주소의 불규칙한 반복 실패 (시간창 미기재)';
const TRAINING_REPEATED_UNBOUNDED = 'T1110 반복 로그인 실패 정황 (시간창 미기재)';
const TRAINING_HIGH_VOLUME_UNBOUNDED = 'T1110 고빈도 로그인 실패 정황 (시간창 미기재)';
const TRAINING_ITERATIVE_GUESS = '비밀번호를 단계적으로 바꾸는 반복 시도';
const TRAINING_FAILED_CREDENTIAL_CHECK = '현재 비밀번호 반복 검증 실패 (로그인 아님, 검토 필요)';
const TRAINING_FAILURES_BEFORE_SUCCESS = 'T1110 반복 로그인 실패 집계 뒤 성공 (검토 필요)';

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
  const prefix = text.slice(Math.max(0, match.index - 24), match.index);
  const tail = text.slice(match.index + match[0].length).split(/[.!?\n]/u, 1)[0];
  if (/(?:이\s*아닌|이\s*외|이상|초과|미만|not\s+)\s*$/iu.test(prefix)) return false;
  return !/^\s*(?:인지|여부(?:는|가)?|인지는)\s*(?:불명|미확인|모름|알\s*수\s*없|확인되지|확실하지)/u.test(tail)
    && !/^\s*(?:(?:이|가|은|는|을|를|의|으로|으로는|이내|안에|동안)\s*){0,2}(?:(?:반복|유지|발생|사용|이용|확인|적용|이어지|바꾸|변경)(?:되|하|되었|했)?\s*)?(?:아니|아닌|아님|않|없|못|not\b|never\b)/iu.test(tail)
    && !/^\s*(?:을|를|이|가|은|는|으로)?\s*(?:사용하지|사용되지|반복하지|반복되지|이어지지|발생하지|확인되지|바꾸지|변경하지)/u.test(tail);
}

function accountEvidence(data, description) {
  const described = asserted(/(?:(?:여러|다수|다른|두|\d+\s*개)\s*계정|계정[^.!?\n]{0,25}(?:여러|다수|다른|바꿔|바꾸|\d+\s*개))/u, description);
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
  const hasT1110 = Array.isArray(alert.rule?.mitre) && alert.rule.mitre.includes('T1110');
  // A completed successful login is recorded; references such as '성공은 없습니다' are not success.
  const successfulLogin = /(?:성공(?:했|하였|되었습니다|했습|함|했으며)|로그인\s*성공|(?:login|sign[ -]?in)\s+success(?:ful|fully)?)/iu.test(description)
    && !/(?:성공(?:하지|되지)|성공(?:은|이|한\s*적)?\s*(?:없|않|아니)|no\s+(?:successful?\s+)?(?:login\s+)?success)/iu.test(description);
  if (successfulLogin) {
    // A plain successful login remains record. A T1110 aggregate that explicitly
    // reports repeated login failures followed by success is an ambiguous event.
    const failureSequence = /(?:로그인|login)[^.!?\n]{0,20}?실패(?:가|는|이)?\s*(\d{1,6})\s*건[^.!?\n]*(?:그\s*뒤|이후|뒤에)[^.!?\n]*성공/iu.exec(description);
    const failureCount = failureSequence ? Number(failureSequence[1]) : NaN;
    const reportedCount = typeof data.count === 'number' ? data.count
      : typeof data.count === 'string' && /^\d{1,6}$/u.test(data.count) ? Number(data.count) : NaN;
    const accountValid = typeof data.srcuser === 'string' && data.srcuser.length > 0
      && data.srcuser.length <= 128 && /^[\p{L}\p{N}_.@-]+$/u.test(data.srcuser);
    if (hasT1110 && accountValid && failureSequence && failureCount > 1
        && Number.isSafeInteger(reportedCount) && reportedCount === failureCount) {
      return result(0.55, TRAINING_FAILURES_BEFORE_SUCCESS);
    }
    return result(0.1, '해당 패턴 없음');
  }
  // Password-change failures do not establish an authentication failure.
  const passwordChange = /(?:비밀번호|암호|password)[^.!?\n]{0,20}(?:변경|재설정|change|reset)|(?:change|reset)[^.!?\n]{0,20}password/iu.test(description);
  const loginFailure = asserted(/(?:로그인|인증|접속|auth|login|sign[ -]?in)[^.!?\n]{0,50}?(?:실패|fail)|(?:failed|failure)[^.!?\n]{0,50}?(?:login|auth|sign[ -]?in)/iu, description);
  if (passwordChange && !loginFailure) {
    const currentCredentialFailure = asserted(/(?:현재\s*비밀번호|current\s+password)[^.!?\n]{0,25}(?:실패|fail)|(?:실패|fail)[^.!?\n]{0,25}(?:현재\s*비밀번호|current\s+password)/iu, description);
    const describedFailureCount = description.match(/실패(?:가|는|이)?\s*(\d{1,6})\s*건/u);
    const reportedCount = typeof data.count === 'number' ? data.count
      : typeof data.count === 'string' && /^\d{1,6}$/u.test(data.count) ? Number(data.count) : NaN;
    const accountValid = typeof data.srcuser === 'string' && data.srcuser.length > 0
      && data.srcuser.length <= 128 && /^[\p{L}\p{N}_.@-]+$/u.test(data.srcuser);
    if (hasT1110 && currentCredentialFailure && accountValid && describedFailureCount
        && Number(describedFailureCount[1]) > 1
        && Number(describedFailureCount[1]) === reportedCount) {
      return result(0.55, TRAINING_FAILED_CREDENTIAL_CHECK);
    }
    return result(0.1, '해당 패턴 없음');
  }
  const accountSignal = accountEvidence(data, description);
  const multiAccount = accountSignal.multiple;
  // The same password must be stated; account count alone is not evidence of reuse.
  const samePassword = asserted(/(?:같은|동일한?|하나의|한\s*가지|same|identical)[^.!?\n]{0,20}?(?:비밀번호|암호|password)/iu, description)
    && !/(?:비밀번호|암호|password)[^.!?\n]{0,25}(?:사용하지|사용되지|다르|아니|없|not\s+used|different)/iu.test(description);
  if (samePassword && accountSignal.uncertain) return result(0.55, PATTERNS.spray.name);
  if (hasT1110 && multiAccount && samePassword) return result(0.9, PATTERNS.spray.name);
  const failed = loginFailure || asserted(/실패/u, description);
  const authenticationFailure = loginFailure || (hasT1110 && asserted(/실패/u, description));
  if (!failed) return result(0.1, '해당 패턴 없음');
  const rawCount = data.count;
  const count = typeof rawCount === 'number' ? rawCount
    : typeof rawCount === 'string' && /^\d{1,6}$/u.test(rawCount) ? Number(rawCount) : NaN;
  const validCount = Number.isSafeInteger(count) && count >= 0 && count <= 100000;
  const minutes = description.match(/(\d{1,3})\s*분\s*(?:안(?:에)?|이내|동안)/u);
  const boundedWindow = minutes && Number(minutes[1]) > 0
    && asserted(/\d{1,3}\s*분\s*(?:안(?:에)?|이내|동안)/u, description);
  const describedFailures = description.match(/실패(?:가|는|이)?\s*(\d{1,6})\s*건/u);
  const countMatchesDescription = validCount && describedFailures
    && Number(describedFailures[1]) === count;
  const repeatedFailures = (validCount && count > 1)
    || (describedFailures && Number(describedFailures[1]) > 1);
  const sameSource = asserted(/(?:같은|동일한?)\s*(?:출발\s*)?(?:주소|IP)|한\s*주소/iu, description);
  const unusualSource = asserted(/(?:평소와\s*다른|낯선)\s*(?:출발\s*)?(?:주소|IP)/u, description);
  const irregularTiming = asserted(/(?:간격(?:은|이)?\s*(?:고르지\s*않습니다?|불규칙합니다)|불규칙한\s*간격)/u, description);
  const regular = asserted(/(?:같은|동일한?|일정한?)\s*간격/u, description);
  const sameAccount = asserted(/(?:같은|동일한?|한)\s*계정/u, description);
  const consecutive = asserted(/(?:연속\s*실패|이어졌|연속|연이어|잇따라)/u, description);
  const accountRotation = asserted(/(?:계정|account)[^.!?\n]{0,35}(?:바꿔|바꾸|변경|차례로|번갈아)|(?:바꿔|바꾸|변경|번갈아)[^.!?\n]{0,35}(?:계정|account)/iu, description);
  const highVolumeFailures = countMatchesDescription && count >= 10;
  const iterativeGuess = asserted(/(?:비밀번호|암호|password)[^.!?\n]{0,30}?(?:한\s*글자씩|한\s*자씩|차례로|하나씩)[^.!?\n]{0,20}?(?:바꿔|바꾸|변경)/iu, description);
  const lockoutRetry = asserted(/(?:잠금|잠겼)[^.!?\n]{0,30}(?:실패|시도|다시\s*넣)|(?:실패|시도)[^.!?\n]{0,30}(?:잠금|잠겼)/u, description);
  const accountFailure = hasT1110 && multiAccount && !accountSignal.uncertain
    && asserted(/(?:계정(?:에|에서)\s*(?:로그인\s*)?실패|실패(?:가|는|이)?\s*\d+\s*건씩[^.!?\n]{0,15}(?:계정|account))/iu, description);
  const noSuccess = /(?:성공(?:은|이|한\s*적이)?\s*(?:없|하지\s*않|발생하지\s*않)|no\s+(?:login\s+)?success)/iu.test(description);
  const hasSourceIdentity = typeof data.srcuser === 'string' && data.srcuser.length > 0
    && data.srcuser.length <= 128 && /^[\p{L}\p{N}_.@-]+$/u.test(data.srcuser);

  // Training-only clear cases require a named T1110 signal plus an observed attack pattern.
  // The count is checked against the alert text where both are present; no global count,
  // severity, or maximum-window cutoff is treated as an attack rule by itself.
  if (hasT1110 && loginFailure && multiAccount && !accountSignal.uncertain && sameSource && regular) {
    return result(0.9, TRAINING_REGULAR_MULTI);
  }
  if (hasT1110 && loginFailure && sameSource && sameAccount && consecutive
      && repeatedFailures && (!describedFailures || countMatchesDescription)) {
    return result(0.9, TRAINING_CONSECUTIVE);
  }
  if (hasT1110 && loginFailure && accountRotation && highVolumeFailures && boundedWindow) {
    return result(0.9, PATTERNS.spray.name);
  }
  if (hasT1110 && loginFailure && highVolumeFailures && boundedWindow) {
    return result(0.9, PATTERNS.repeated.name);
  }
  // A high-volume aggregate without a stated time window remains clear only when the
  // alert independently corroborates T1110, source, account, matching count and no success.
  if (hasT1110 && loginFailure && countMatchesDescription && repeatedFailures && noSuccess && hasSourceIdentity) {
    return result(0.9, TRAINING_HIGH_VOLUME_UNBOUNDED);
  }
  if (hasT1110 && iterativeGuess && highVolumeFailures) {
    return result(0.9, TRAINING_ITERATIVE_GUESS);
  }
  // Keep unrelated repeated failures and bare account metadata at record. An
  // ambiguous classification needs an authentication failure, or T1110 plus an
  // explicit multi-account failure / lockout retry pattern.
  if (accountFailure) return result(0.65, TRAINING_MULTI_ACCOUNT);
  if (hasT1110 && lockoutRetry) {
    return result(0.55, TRAINING_LOCKOUT_RETRY);
  }
  // A repeated login failure from an explicitly unusual source is ambiguous, not clear.
  if (hasT1110 && loginFailure && unusualSource && repeatedFailures) {
    return result(0.55, TRAINING_UNUSUAL_SOURCE);
  }
  // Irregular timing does not prove automation, but repeated T1110 login failures
  // from one source remain worth review without claiming a bounded time window.
  if (hasT1110 && authenticationFailure && sameSource && irregularTiming && repeatedFailures) {
    return result(0.55, TRAINING_IRREGULAR);
  }
  if (loginFailure && sameAccount && boundedWindow && repeatedFailures) {
    return result(0.55, PATTERNS.repeated.name);
  }
  if (loginFailure && sameSource && repeatedFailures && (sameAccount || multiAccount)) {
    return result(0.55, multiAccount ? TRAINING_MULTI_ACCOUNT : TRAINING_REPEATED_UNBOUNDED);
  }
  return result(0.2, '해당 패턴 없음');
}
