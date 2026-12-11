import { appendFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { decide as decideAlert } from './decide.mjs';
import { decide as existingDecider } from '../../src/decider.mjs';

const defaultLog = new URL('../alerts.log', import.meta.url);
const MAX_TTL_MS = 60 * 60 * 1000;

// Local demonstration only: rules remain in this instance's memory.
export function createResponder({ now = () => Date.now(), ttlMs = 15 * 60 * 1000,
  writeLog = line => appendFile(defaultLog, line, { encoding: 'utf8', mode: 0o600 }),
  simulatedVerifiedDestination } = {}) {
  if (typeof now !== 'function' || typeof writeLog !== 'function'
      || (simulatedVerifiedDestination !== undefined && typeof simulatedVerifiedDestination !== 'function')
      || !Number.isSafeInteger(ttlMs) || ttlMs <= 0 || ttlMs > MAX_TTL_MS) throw new TypeError('invalid_responder_config');
  const candidates = new Map();
  const seen = new Set();
  let queue = Promise.resolve();

  function active(nowMs) {
    for (const [id, rule] of candidates) if (rule.expiresAtMs <= nowMs) candidates.delete(id);
    return [...candidates.values()].map(({ expiresAtMs, ...rule }) => ({ ...rule }));
  }

  async function handle(alert) {
    const nowMs = now();
    if (!Number.isSafeInteger(nowMs) || nowMs < 0 || nowMs + ttlMs > 8640000000000000) throw new TypeError('invalid_time');
    active(nowMs);
    if (!alert || typeof alert !== 'object' || Array.isArray(alert)
        || typeof alert.id !== 'string' || !/^ex-\d{1,12}$/u.test(alert.id)
        || typeof alert.data?.dstip !== 'string' || !isIP(alert.data.dstip)) {
      return { status: 'invalid', candidate: null };
    }
    if (seen.has(alert.id)) return { status: 'duplicate', candidate: null };
    const judgment = decideAlert(alert);
    if (judgment.action !== 'block' || !Number.isFinite(judgment.confidence) || judgment.confidence < 0.85) {
      seen.add(alert.id);
      return { status: 'no_candidate', candidate: null };
    }
    const expiresAtMs = nowMs + ttlMs;
    const candidate = { ruleId: 'xdr.exfiltration', action: 'deny', destinationIp: alert.data.dstip,
      alertId: alert.id, expiresAt: new Date(expiresAtMs).toISOString(), expiresAtMs };
    // Only fixed labels, a constrained alert ID and expiration enter the log.
    await writeLog(`${JSON.stringify({ event: 'xdr_block_candidate', alertId: alert.id, expiresAt: candidate.expiresAt })}\n`);
    candidates.set(alert.id, candidate);
    seen.add(alert.id);
    const { expiresAtMs: _ignored, ...publicCandidate } = candidate;
    return { status: 'candidate', candidate: publicCandidate };
  }

  return {
    handle(alert) {
      const pending = queue.then(() => handle(alert));
      queue = pending.catch(() => {});
      return pending;
    },
    activeCandidates() {
      const nowMs = now();
      if (!Number.isSafeInteger(nowMs) || nowMs < 0) throw new TypeError('invalid_time');
      return active(nowMs);
    },
    async evaluateExisting(request) {
      return { existingDecision: await existingDecider(request), xdrStatus: 'unmapped_request_destination' };
    },
    // The caller supplies a trusted fixture lookup; request headers are never read.
    // This separate simulation result is not an aleph.decision.v1 engine response.
    async evaluateSimulation(request) {
      if (!simulatedVerifiedDestination) throw new Error('simulation_destination_not_configured');
      if (!request || typeof request.requestId !== 'string' || request.requestId.length > 100) throw new TypeError('invalid_request');
      const existingDecision = await existingDecider(request);
      const destination = await simulatedVerifiedDestination(request.requestId);
      if (typeof destination !== 'string' || !isIP(destination)) {
        return { existingDecision, xdr: { status: 'unverified_destination', action: null, alertId: null } };
      }
      const nowMs = now();
      if (!Number.isSafeInteger(nowMs) || nowMs < 0) throw new TypeError('invalid_time');
      const match = active(nowMs).find(rule => rule.destinationIp === destination);
      return { existingDecision, xdr: match
        ? { status: 'matched_simulation', action: 'deny', alertId: match.alertId }
        : { status: 'no_match_simulation', action: null, alertId: null } };
    },
  };
}
