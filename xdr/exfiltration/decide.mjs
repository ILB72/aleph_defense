// 수업용 정황 판단이며 실제 자료 유출이나 운영 차단의 증거가 아닙니다.
const PATTERNS = ['낯선 목적지의 대량 전송 정황', '시간 외 압축 자료 전송 정황', '비정상 경로의 반복 전송 정황'];
const result = (action, confidence, reason) => ({ action, confidence, reason });
export function decide(alert) {
  if (!alert || typeof alert !== 'object' || Array.isArray(alert)) return result('record', 0, '유효하지 않은 경보');
  const d = alert.rule?.description;
  if (typeof d !== 'string' || d.length > 1000) return result('record', 0.1, '전송 이상 신호 없음');
  const mitre = Array.isArray(alert.rule?.mitre) && alert.rule.mitre.some(x => x === 'T1041' || x === 'T1048');
  const unfamiliar = /처음 보는|평소에 쓰지 않던/u.test(d);
  const repeated = /반복|연속|\d+번/u.test(d);
  const bulk = /대용량|큰 파일|메모 묶음|자료실 전체|자료\s*(?:[1-9]\d{2,})건/u.test(d);
  const unusualTime = /수업 시간 밖|업무 시간 밖/u.test(d);
  const compressed = /압축 파일/u.test(d);
  const twoDestinations = /목적지 두 곳/u.test(d);
  const strong = (unfamiliar && (bulk || (compressed && (unusualTime || repeated || twoDestinations))))
    || (repeated && (bulk || /쓰지 않던 포트/u.test(d) || unusualTime))
    || (/짧은 시간/u.test(d) && /자료실 전체/u.test(d));
  if (mitre && strong && Number.isInteger(alert.rule?.level) && alert.rule.level >= 10 && !/실패|아니|아닙|아님/u.test(d))
    return result('block', 0.9, unusualTime && compressed ? PATTERNS[1] : /명령 통로|포트/u.test(d) ? PATTERNS[2] : PATTERNS[0]);
  if (mitre && /평소와 다른 주소|전송량이 평소보다|처음 보는 주소|한 번에 읽힌|백업처럼|파일 수가 한 번 늘|명령 통로|일부만 다른 주소/u.test(d)) return result('alert', 0.6, PATTERNS[0]);
  // These low-confidence cases require review, not an assertion of a completed leak.
  if (mitre && Number.isInteger(alert.rule?.level) && alert.rule.level >= 5
      && ((/압축 파일/u.test(d) && /만들/u.test(d) && /외부 전송[^.!?]{0,15}없/u.test(d))
        || (/전송이 실패/u.test(d) && /처음 봅|처음 보/u.test(d))))
    return result('alert', 0.5, '전송 관련 약한 정황 확인');
  return result('record', 0.2, '명확한 유출 신호 없음');
}
