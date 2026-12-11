// 수업용 정황 판단이며 실제 계정 탈취 또는 세션 회수의 증거가 아닙니다.
const PATTERNS = ['관리자 그룹 추가 정황', '낯선 관리자 명령 정황', '시간 외 권한 사용 정황'];
const result = (action, confidence, reason) => ({ action, confidence, reason });
export function decide(alert) {
  if (!alert || typeof alert !== 'object' || Array.isArray(alert)) return result('record', 0, '유효하지 않은 경보');
  const d = alert.rule?.description;
  if (typeof d !== 'string' || d.length > 1000) return result('record', 0.1, '권한 악용 신호 없음');
  const mitre = Array.isArray(alert.rule?.mitre) && alert.rule.mitre.some(x => x === 'T1068' || x === 'T1078');
  const group = /관리자 그룹/u.test(d), admin = /관리자 명령|권한 명령|명령 실행/u.test(d);
  const added = /추가|들어가|들어왔/u.test(d), unfamiliar = /처음 보|처음 봅|원격 주소/u.test(d);
  const multiple = /계정\s*(?:[2-9]|[1-9]\d+)개/u.test(d);
  const elevated = /방금 관리자|권한으로 바뀌|다른 계정의 권한/u.test(d);
  const unusualTime = /수업 시간 밖|업무처럼 보이지 않는 시각/u.test(d);
  const renewed = /그룹에서 빠진 계정.*다시 관리자로/u.test(d);
  const strong = (group && added && (unfamiliar || multiple || admin || renewed))
    || (admin && (elevated || (unusualTime && unfamiliar))) || (elevated && unfamiliar);
  if (mitre && strong && Number.isInteger(alert.rule?.level) && alert.rule.level >= 10 && !/아니|아닙|아님|취소|실패/u.test(d))
    return result('block', 0.9, unusualTime ? PATTERNS[2] : group ? PATTERNS[0] : PATTERNS[1]);
  const groupChange = /그룹/u.test(d) && /추가|만들|생성|설명[^.!?]{0,20}(?:바뀌|변경)/u.test(d);
  const accountTypeLookup = /계정 종류/u.test(d) && /조회/u.test(d);
  if (mitre && (/권한 상승|관리자 명령|로컬 그룹/u.test(d) || groupChange || accountTypeLookup)) return result('alert', 0.6, PATTERNS[1]);
  return result('record', 0.2, '명확한 권한 악용 신호 없음');
}
