import assert from 'node:assert/strict';
import test from 'node:test';
import { renderMarkdown, summarize } from '../scripts/load-harness-report.mjs';
import { sumMetric } from '../scripts/load-harness.mjs';
import { auditVerificationFailure, evaluateCapProbe, evaluateCapRespected } from '../scripts/load-harness-checks.mjs';

function probeInput(overrides = {}) {
  return {
    maxLocal: 25,
    startingSessions: 25,
    full: {
      localSessions: 25,
      globalSessions: 100,
      rejections: { localCapacity: 0, globalCapacity: 0 },
    },
    after: {
      localSessions: 25,
      globalSessions: 100,
      rejections: { localCapacity: 1, globalCapacity: 0 },
    },
    rejected: { status: 503, json: { error: 'VisitorSessionCapacityError' } },
    failures: [],
    otherReplicaAdmitted: true,
    ...overrides,
  };
}

test('summarize reports nearest-rank percentiles and an empty result', () => {
  assert.deepEqual(summarize([]), { count: 0, p50: null, p95: null, p99: null, max: null });
  assert.deepEqual(summarize([4, 1, 3, 2]), { count: 4, p50: 2, p95: 4, p99: 4, max: 4 });
});

test('rejection counters sum every origin and read zero before the first rejection', () => {
  assert.equal(sumMetric('', 'playground_admission_rejections_total', 'reason="local-capacity"'), 0);
  assert.equal(sumMetric('# TYPE playground_admission_rejections_total counter\n', 'playground_admission_rejections_total', 'reason="capacity"'), 0);
  const text =
    'playground_admission_rejections_total{origin="aaa",reason="local-capacity"} 2\n' +
    'playground_admission_rejections_total{origin="bbb",reason="local-capacity"} 3\n' +
    'playground_admission_rejections_total{origin="aaa",reason="capacity"} 7\n';
  assert.equal(sumMetric(text, 'playground_admission_rejections_total', 'reason="local-capacity"'), 5);
  assert.equal(sumMetric(text, 'playground_admission_rejections_total', 'reason="capacity"'), 7);
});

test('a rejection from the local cap with no new row passes', () => {
  const result = evaluateCapProbe(probeInput());
  assert.equal(result.verdict, 'pass');
  assert.deepEqual(result.claims, {
    rejectedWithCapacityError: 'pass',
    rejectionFromLocalCap: 'pass',
    noSessionRow: 'pass',
    replicaAtLocalCap: 'pass',
    fillCompleted: 'pass',
    otherReplicaAdmits: 'pass',
  });
});

test('a rejection that also moved the global cap counter fails', () => {
  const result = evaluateCapProbe(probeInput({
    after: {
      localSessions: 25,
      globalSessions: 100,
      rejections: { localCapacity: 1, globalCapacity: 1 },
    },
  }));
  assert.equal(result.claims.rejectionFromLocalCap, 'fail');
  assert.equal(result.verdict, 'fail');
});

test('unmeasured counters and counts make the probe partial, not passed', () => {
  const result = evaluateCapProbe(probeInput({
    full: { localSessions: 25, globalSessions: null, rejections: { localCapacity: null, globalCapacity: null } },
    after: { localSessions: 25, globalSessions: null, rejections: { localCapacity: null, globalCapacity: null } },
    otherReplicaAdmitted: null,
  }));
  assert.equal(result.claims.rejectionFromLocalCap, 'not-measured');
  assert.equal(result.claims.noSessionRow, 'not-measured');
  assert.equal(result.claims.otherReplicaAdmits, 'not-measured');
  assert.equal(result.verdict, 'partial');
});

test('an unmeasured fill or rejection is never a pass', () => {
  assert.equal(evaluateCapProbe(probeInput({ rejected: null })).verdict, 'partial');
  const noBaseline = evaluateCapProbe(probeInput({ startingSessions: null }));
  assert.equal(noBaseline.claims.fillCompleted, 'not-measured');
  assert.equal(noBaseline.verdict, 'partial');
  const missingGauge = evaluateCapProbe(probeInput({
    after: { localSessions: null, globalSessions: 100, rejections: { localCapacity: 1, globalCapacity: 0 } },
  }));
  assert.equal(missingGauge.claims.replicaAtLocalCap, 'not-measured');
  assert.equal(missingGauge.verdict, 'partial');
});

test('a wrong rejection status or a failed fill fails the probe', () => {
  assert.equal(evaluateCapProbe(probeInput({
    rejected: { status: 200, json: { humanDid: 'did:key:z' } },
  })).verdict, 'fail');
  assert.equal(evaluateCapProbe(probeInput({
    failures: [{ operation: 'cap-probe-fill', status: 503, error: 'VisitorSessionCapacityError' }],
  })).verdict, 'fail');
});

test('cap respected requires both gauges on every replica and the configured cap', () => {
  assert.equal(evaluateCapRespected([
    { localSessions: 25, localCapacity: 25 },
    { localSessions: 20, localCapacity: 25 },
  ], 25), true);

  for (const scrapes of [
    [{ localSessions: 25, localCapacity: 25 }, { localSessions: null, localCapacity: 25 }],
    [{ localSessions: 25, localCapacity: 25 }, { localSessions: 25, localCapacity: null }],
    [{ localSessions: 25, localCapacity: 20 }],
    [{ localSessions: 26, localCapacity: 25 }],
    [null],
    [],
  ]) {
    assert.equal(evaluateCapRespected(scrapes, 25), false, JSON.stringify(scrapes));
  }
  assert.equal(evaluateCapRespected([{ localSessions: 1, localCapacity: 25 }], null), null);
});

test('a 2xx audit verification only passes when the chain reports ok', () => {
  assert.equal(auditVerificationFailure(null), null);
  assert.equal(auditVerificationFailure({ ok: true }), null);
  assert.deepEqual(auditVerificationFailure({ ok: false, failedAt: 3 }), { status: 200, error: 'chain-verification' });
  assert.deepEqual(auditVerificationFailure({}), { status: 200, error: 'chain-verification' });
});

test('the report renders cap, probe claims, per-replica latency and error truncation', () => {
  const report = {
    config: { sessions: 100, replicas: ['http://a', 'http://b'], timeoutMs: 1000, maxLocal: 25, capProbe: true },
    durationMs: 500,
    wallClockMs: 2000,
    totals: { sessions: 100, completed: 100, errors: 55 },
    latencies: { login: { count: 1, p50: 10, p95: 20, p99: 30, max: 40 } },
    replicas: [{
      url: 'http://a',
      assigned: 50,
      completed: 50,
      localSessions: 25,
      localCapacity: 25,
      connections: { shared: 10, direct: 2, control: 4 },
      resources: { cpuPercent: 120, memoryBytes: 1000, memoryLimitBytes: 2000 },
      latencies: { login: { count: 1, p50: 10, p95: 20, p99: 30, max: 40 } },
      errors: 0,
    }],
    capRespected: true,
    capProbe: {
      replica: 'http://a',
      maxLocal: 25,
      filled: 0,
      rejectedStatus: 503,
      rejectedError: 'VisitorSessionCapacityError',
      globalSessionsBefore: 100,
      globalSessionsAfter: 100,
      localSessionsAfter: 25,
      otherReplicaAdmitted: null,
      otherReplicaError: null,
      claims: { rejectedWithCapacityError: 'pass', otherReplicaAdmits: 'not-measured' },
      verdict: 'partial',
    },
    errors: Array.from({ length: 55 }, () => ({ replica: 'http://a', operation: 'x', status: 500, error: 'E' })),
  };

  const markdown = renderMarkdown(report);
  assert.match(markdown, /Run duration: 500 ms/);
  assert.match(markdown, /Wall clock: 2000 ms/);
  assert.match(markdown, /Cap respected: true/);
  assert.match(markdown, /Filled by probe: 0 \(replica was already at its cap\)/);
  assert.match(markdown, /Capacity \/ local sessions after: 25 \/ 25/);
  assert.match(markdown, /Verdict: partial/);
  assert.match(markdown, /rejectedWithCapacityError: pass/);
  assert.match(markdown, /otherReplicaAdmits: not-measured/);
  assert.match(markdown, /\| http:\/\/a \| login \| 1 \| 10 \| 20 \| 30 \|/);
  assert.match(markdown, /2000/);
  assert.match(markdown, /y 5 más/);
});
