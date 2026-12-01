/** Pure verdict logic for the Playground concurrency harness. */

const PASS = 'pass';
const FAIL = 'fail';
const NOT_MEASURED = 'not-measured';

function verdictOf(claims) {
  const values = Object.values(claims);
  if (values.includes(FAIL)) return FAIL;
  if (values.includes(NOT_MEASURED)) return 'partial';
  return PASS;
}

function numericDelta(before, after) {
  if (!Number.isFinite(before) || !Number.isFinite(after)) return null;
  return after - before;
}

/**
 * The cap was respected only when every replica reported both gauges and
 * stayed within the configured local capacity. A missing gauge is not a pass.
 */
export function evaluateCapRespected(scrapes, maxLocal) {
  if (!Number.isFinite(maxLocal)) return null;
  if (!Array.isArray(scrapes) || scrapes.length === 0) return false;
  return scrapes.every((scrape) => Number.isFinite(scrape?.localSessions) &&
    Number.isFinite(scrape?.localCapacity) &&
    scrape.localCapacity === maxLocal &&
    scrape.localSessions <= maxLocal);
}

/**
 * Decide whether the probe rejection came from the replica cap, that it created
 * no shared row, and that the replica ended at its cap. Claims that could not be
 * measured make the verdict partial instead of passed.
 */
export function evaluateCapProbe({
  maxLocal,
  startingSessions,
  full,
  after,
  rejected,
  failures = [],
  otherReplicaAdmitted = null,
}) {
  const localDelta = numericDelta(full?.rejections?.localCapacity, after?.rejections?.localCapacity);
  const globalDelta = numericDelta(full?.rejections?.globalCapacity, after?.rejections?.globalCapacity);
  const sessionsDelta = numericDelta(full?.globalSessions, after?.globalSessions);

  const claims = {
    rejectedWithCapacityError: rejected == null
      ? NOT_MEASURED
      : rejected.status === 503 && rejected.json?.error === 'VisitorSessionCapacityError' ? PASS : FAIL,
    rejectionFromLocalCap: localDelta === null || globalDelta === null
      ? NOT_MEASURED
      : localDelta > 0 && globalDelta === 0 ? PASS : FAIL,
    noSessionRow: sessionsDelta === null ? NOT_MEASURED : sessionsDelta === 0 ? PASS : FAIL,
    replicaAtLocalCap: Number.isFinite(after?.localSessions)
      ? (after.localSessions === maxLocal ? PASS : FAIL)
      : NOT_MEASURED,
    fillCompleted: Number.isFinite(startingSessions)
      ? (failures.length === 0 ? PASS : FAIL)
      : NOT_MEASURED,
    otherReplicaAdmits: otherReplicaAdmitted === true ? PASS : otherReplicaAdmitted === false ? FAIL : NOT_MEASURED,
  };

  return {
    verdict: verdictOf(claims),
    claims,
    deltas: { localRejections: localDelta, globalRejections: globalDelta, globalSessions: sessionsDelta },
  };
}

/** A 2xx audit verification that reports a broken chain is a failed session. */
export function auditVerificationFailure(response) {
  if (!response) return null;
  if (response.ok === true) return null;
  return { status: 200, error: 'chain-verification' };
}
