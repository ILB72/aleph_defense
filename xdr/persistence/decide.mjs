// 훈련 경보의 정황 판단이며 실제 호스트 격리 근거가 아닙니다.
const PATTERNS = ['의심스러운 서비스 등록', '의심스러운 예약 작업', '의심스러운 시작 항목 변경'];
const result = (action, confidence, reason) => ({ action, confidence, reason });
export function decide(alert) {
  if (!alert || typeof alert !== 'object' || Array.isArray(alert)) return result('record', 0, '유효하지 않은 경보');
  const description = alert.rule?.description;
  if (typeof description !== 'string' || description.length > 1000) return result('record', 0.1, '지속성 신호 없음');
  const mitre = Array.isArray(alert.rule?.mitre) && alert.rule.mitre.some(x => x === 'T1543' || x === 'T1053');
  const service = /서비스/u.test(description), task = /예약 작업/u.test(description);
  const startup = /시작 폴더|시작 프로그램/u.test(description);
  const unfamiliar = /처음 보는|평소 목록에 없는|임의 문자열/u.test(description);
  const unsigned = /서명 없|서명이 없/u.test(description);
  const temporary = /임시 (?:폴더|파일)/u.test(description);
  const strong = (service && unsigned && (temporary || /바뀌|변경|연속/u.test(description)))
    || (task && unfamiliar && temporary) || (startup && unfamiliar && /추가|등록/u.test(description))
    || (startup && task && temporary) || (service && unfamiliar && /다시 켜도 남|지속/u.test(description));
  if (mitre && strong && Number.isInteger(alert.rule?.level) && alert.rule.level >= 10 && !/(?:아니|아닙|아님|않았)/u.test(description)) {
    const name = /예약 작업/u.test(description) ? PATTERNS[1] : /시작 폴더|시작 프로그램/u.test(description) ? PATTERNS[2] : PATTERNS[0];
    return result('block', 0.9, name);
  }
  const unknownSignature = /서명[^.!?]{0,20}(?:확인되지 않|확인 안|미확인|모릅|모르)/u.test(description);
  const newTask = task && /새|추가|만들|생성|등록/u.test(description) && !/기존|평소.*그대로/u.test(description);
  const changedStartup = startup && /변경|추가|등록|새/u.test(description)
    && !/읽기만|변경(?:은|이) 없|(?:추가|등록|변경)(?:되)?지\s*않/u.test(description);
  const uncertainTaskName = task && /이름/u.test(description) && /비슷|불명|모르|알 수 없/u.test(description);
  const temporaryExecutable = temporary && /실행 파일|프로그램/u.test(description);
  // A changed service or a single observed scheduled task warrants review when
  // the alert does not identify it as an established, expected activity.
  const established = /기존|평소|운영체제 업데이트/u.test(description);
  const serviceChange = service && /(?:설명|상태)[^.!?]{0,20}(?:바뀌|변경)|멈췄[^.!?]{0,30}다시 시작/u.test(description) && !established;
  const unexplainedTask = task && /작업이\s*(?:하나|1건|한 건)/u.test(description) && !established;
  if (mitre && ((unknownSignature && (service || task || startup || /시작 항목/u.test(description)))
      || newTask || changedStartup || uncertainTaskName || temporaryExecutable || serviceChange || unexplainedTask)) {
    return result('alert', 0.6, task ? PATTERNS[1] : startup ? PATTERNS[2] : PATTERNS[0]);
  }
  return result('record', 0.2, '명확한 지속성 신호 없음');
}
