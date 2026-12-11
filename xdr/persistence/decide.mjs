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
  if (mitre && /서명은 확인되지 않았|서명은 아직 모릅니다|서비스 등록은 없습니다|시작 폴더 변경|예약 작업 이름이 수업 과제와 비슷/u.test(description)) return result('alert', 0.6, PATTERNS[2]);
  return result('record', 0.2, '명확한 지속성 신호 없음');
}
