/** Report assembly and rendering for the Playground concurrency harness. */

const MAX_RENDERED_ERRORS = 50;

function percentile(sortedValues, percent) {
  if (sortedValues.length === 0) return null;
  const rank = Math.ceil((percent / 100) * sortedValues.length);
  return sortedValues[Math.min(sortedValues.length - 1, Math.max(0, rank - 1))];
}

export function summarize(values) {
  if (values.length === 0) return { count: 0, p50: null, p95: null, p99: null, max: null };
  const sorted = [...values].sort((left, right) => left - right);
  return {
    count: sorted.length,
    p50: Number(percentile(sorted, 50).toFixed(1)),
    p95: Number(percentile(sorted, 95).toFixed(1)),
    p99: Number(percentile(sorted, 99).toFixed(1)),
    max: Number(sorted.at(-1).toFixed(1)),
  };
}

export function buildReport({ config, startedAt, finishedAt, durationMs, wallClockMs, perReplica, errors, capProbe }) {
  const overall = new Map();
  for (const replica of perReplica) {
    for (const [operation, values] of replica.latencies) {
      if (!overall.has(operation)) overall.set(operation, []);
      overall.get(operation).push(...values);
    }
  }
  return {
    startedAt: startedAt.toISOString(),
    finishedAt: finishedAt.toISOString(),
    durationMs: Math.round(durationMs),
    wallClockMs: Math.round(wallClockMs),
    config: {
      sessions: config.sessions,
      replicas: config.replicas,
      timeoutMs: config.timeoutMs,
      maxLocal: config.maxLocal,
      capProbe: config.capProbe,
    },
    totals: {
      sessions: config.sessions,
      completed: perReplica.reduce((sum, replica) => sum + replica.completed, 0),
      errors: errors.length,
    },
    latencies: Object.fromEntries([...overall].map(([operation, values]) => [operation, summarize(values)])),
    replicas: perReplica.map((replica) => ({
      url: replica.url,
      assigned: replica.assigned,
      completed: replica.completed,
      localCapacity: replica.scrape?.localCapacity ?? null,
      localSessions: replica.scrape?.localSessions ?? null,
      localRuntimes: replica.scrape?.localRuntimes ?? null,
      globalSessions: replica.scrape?.globalSessions ?? null,
      connections: replica.scrape?.connections ?? null,
      resources: replica.resources,
      latencies: Object.fromEntries([...replica.latencies].map(([operation, values]) => [operation, summarize(values)])),
      errors: replica.failures.length,
    })),
    capProbe,
    errors,
  };
}

function renderLatencyTable(report) {
  const lines = [
    '## Latency (ms)',
    '',
    '| Route | Count | p50 | p95 | p99 | Max |',
    '|---|---|---|---|---|---|',
  ];
  for (const [operation, stats] of Object.entries(report.latencies)) {
    lines.push(`| ${operation} | ${stats.count} | ${stats.p50} | ${stats.p95} | ${stats.p99} | ${stats.max} |`);
  }
  return lines;
}

function renderLatencyPerReplica(report) {
  const lines = [
    '## Latency per replica (ms)',
    '',
    '| Replica | Route | Count | p50 | p95 | p99 |',
    '|---|---|---|---|---|---|',
  ];
  for (const replica of report.replicas) {
    for (const [operation, stats] of Object.entries(replica.latencies)) {
      lines.push(`| ${replica.url} | ${operation} | ${stats.count} | ${stats.p50} | ${stats.p95} | ${stats.p99} |`);
    }
  }
  return lines;
}

function renderCapProbe(probe) {
  const lines = [
    '',
    '## Local cap probe',
    '',
    `- Replica: ${probe.replica}`,
    `- Capacity / local sessions after: ${probe.maxLocal} / ${probe.localSessionsAfter ?? 'n/a'}`,
    `- Filled by probe: ${probe.filled}` +
      `${probe.filled === 0 && probe.localSessionsAfter === probe.maxLocal ? ' (replica was already at its cap)' : ''}`,
    `- Rejected: ${probe.rejectedStatus} ${probe.rejectedError ?? ''}`.trimEnd(),
    `- Global rows before/after: ${probe.globalSessionsBefore ?? 'n/a'}/${probe.globalSessionsAfter ?? 'n/a'}`,
    `- Other replica admitted a login: ${probe.otherReplicaAdmitted ?? 'not measured'}` +
      `${probe.otherReplicaError ? ` (error: ${probe.otherReplicaError})` : ''}`,
    '- Claims:',
  ];
  for (const [claim, result] of Object.entries(probe.claims)) {
    lines.push(`  - ${claim}: ${result}`);
  }
  lines.push(`- Verdict: ${probe.verdict}`);
  return lines;
}

export function renderMarkdown(report) {
  const lines = [
    '# Playground load harness',
    '',
    `- Sessions: ${report.config.sessions}`,
    `- Replicas: ${report.config.replicas.length}`,
    `- Run duration: ${report.durationMs} ms`,
    `- Wall clock: ${report.wallClockMs} ms`,
    `- Completed sessions: ${report.totals.completed}/${report.totals.sessions}`,
    `- Errors: ${report.totals.errors}`,
    '',
    ...renderLatencyTable(report),
    '',
    '## Replicas',
    '',
    '| Replica | Assigned | Local | Capacity | CPU % (run avg) | Memory peak anon (2 samples) | Memory limit | Connections (shared/direct/control) |',
    '|---|---|---|---|---|---|---|---|',
  ];
  for (const replica of report.replicas) {
    const resources = replica.resources ?? {};
    lines.push(`| ${replica.url} | ${replica.assigned} | ${replica.localSessions ?? 'n/a'} | ` +
      `${replica.localCapacity ?? 'n/a'} | ${resources.cpuPercent ?? 'n/a'} | ${resources.memoryBytes ?? 'n/a'} | ` +
      `${resources.memoryLimitBytes ?? 'n/a'} | ` +
      `${replica.connections?.shared ?? 'n/a'}/${replica.connections?.direct ?? 'n/a'}/${replica.connections?.control ?? 'n/a'} |`);
  }
  lines.push('', ...renderLatencyPerReplica(report));
  if (report.capRespected !== null && report.capRespected !== undefined) {
    lines.push('', '## Local cap', '', `- Cap respected: ${report.capRespected}`);
  }
  if (report.capProbe) lines.push(...renderCapProbe(report.capProbe));
  if (report.errors.length > 0) {
    lines.push('', '## Errors', '', '| Replica | Operation | Status | Error |', '|---|---|---|---|');
    for (const error of report.errors.slice(0, MAX_RENDERED_ERRORS)) {
      lines.push(`| ${error.replica ?? 'n/a'} | ${error.operation} | ${error.status} | ${error.error ?? ''} |`);
    }
    if (report.errors.length > MAX_RENDERED_ERRORS) {
      lines.push(`| ... | ... | ... | ... y ${report.errors.length - MAX_RENDERED_ERRORS} más |`);
    }
  }
  return `${lines.join('\n')}\n`;
}
