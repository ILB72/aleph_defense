// 수업용 정황 판단입니다. 관찰된 문자열은 실행하거나 반환하지 않습니다.
const PATTERNS = ['원격 조회 구문 정황', '취약점 점검 도구 정황'];
const result = (action, confidence, reason) => ({ action, confidence, reason });
export function decide(alert) {
  if (!alert || typeof alert !== 'object' || Array.isArray(alert)) return result('record', 0, '유효하지 않은 경보');
  const description = typeof alert.rule?.description === 'string' ? alert.rule.description : '';
  const fields = [alert.data?.url, alert.data?.useragent].filter(s => typeof s === 'string' && s.length <= 8192);
  const inputs = fields.flatMap(s => { try { return [s, decodeURIComponent(s)]; } catch { return [s]; } });
  const lookup = inputs.some(s => /\$\{jndi\s*:\s*(?:ldap|ldaps|rmi|dns)\s*:[^{}\s]+\}/iu.test(s));
  const mitre = Array.isArray(alert.rule?.mitre) && alert.rule.mitre.includes('T1190');
  if (lookup && mitre && Number.isInteger(alert.rule?.level) && alert.rule.level >= 8) return result('block', 0.9, PATTERNS[0]);
  const tool = /(?:취약점\s*)?점검\s*(?:도구|흔적)/u.test(description) && !/아니|없/u.test(description);
  const incomplete = (/조회 형태가 잘린|취약점.*점검/u.test(description) && !/수업용|비슷|없/u.test(description))
    || (/취약점 이름 검색이\s*(?:[2-9]|[1-9]\d+)건/u.test(description) && !/악용 구문은 없/u.test(description));
  if (lookup || tool || incomplete) return result('alert', 0.6, tool ? PATTERNS[1] : PATTERNS[0]);
  // These weak indicators require review only; they do not establish exploitation.
  if (mitre && Number.isInteger(alert.rule?.level) && alert.rule.level >= 5
      && /CVE-\d{4}-\d+|jndi|취약점|조회 구문|라이브러리|점검 도구/iu.test(description))
    return result('alert', 0.5, '취약점 관련 표기 확인');
  return result('record', 0.2, '명확한 악용 정황 없음');
}
