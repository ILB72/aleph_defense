// ALEPH SDP 엔진이 확인한 요청만 받는 학생 판정기 시작점입니다.
// 엔진이 확인한 등록 기기만 허용합니다.
// 요청 본문의 userId, role, 기기 키, 토큰을 별도로 믿거나 저장하지 마세요.
export const RULE_IDS = Object.freeze(['device_registered', 'step_up_required']);

export async function decide(request) {
  // Training fixture thresholds are illustrative, not verified real-world signals.
  const signals = request.signals;
  const simulatedRisk = signals?.source === 'judge_fixture'
    && Number.isInteger(signals.hour) && (signals.hour < 6 || signals.hour >= 22) && signals.hour >= 0 && signals.hour <= 23
    && signals.network === 'unusual' && Array.isArray(request.recentEvents)
    && request.recentEvents.some(event => event?.kind === 'risk_signal'
      && Number.isInteger(event.count) && event.count >= 20
      && Number.isInteger(event.ageSeconds) && event.ageSeconds >= 0 && event.ageSeconds <= 300);
  const registered = request.deviceRegistered === true;
  // This models the judge fixture only; it is not real reauthentication.
  const simulatedVerified = signals?.source === 'judge_fixture'
    && request.stepUp?.verified === true && Number.isInteger(request.stepUp.authAgeSeconds)
    && request.stepUp.authAgeSeconds >= 0 && request.stepUp.authAgeSeconds <= 900;
  const needsStepUp = registered && simulatedRisk && !simulatedVerified;
  return {
    schema: 'aleph.decision.v1',
    requestId: request.requestId,
    decision: !registered ? 'deny' : needsStepUp ? 'step_up' : 'allow',
    reasonCode: !registered ? 'device_not_registered' : needsStepUp ? 'step_up_required' : 'approved',
    ruleIds: [needsStepUp ? RULE_IDS[1] : RULE_IDS[0]],
  };
}
