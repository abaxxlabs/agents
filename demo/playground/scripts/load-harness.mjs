#!/usr/bin/env node
/** Concurrency harness: 100 isolated Playground sessions pinned to replicas. */
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { pathToFileURL } from 'node:url';
import { buildReport, renderMarkdown } from './load-harness-report.mjs';
import { auditVerificationFailure, evaluateCapProbe, evaluateCapRespected } from './load-harness-checks.mjs';

const SESSION_COOKIES = ['__Host-visitorSessionId', 'visitorSessionId'];
const EXPECTED_STATUS = new Set([200, 201]);
const ORDER_COLUMNS = ['orders.instrument'];
const QUERY_SQL = 'SELECT instrument FROM orders ORDER BY instrument LIMIT 3';
const DIRECT_WRITE_SQL = "UPDATE orders_plaintext SET status = 'LOAD' WHERE id = 1";

function positiveInteger(value, name) {
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1) throw new Error(`${name} must be a positive integer`);
  return parsed;
}

const VALUE_FLAGS = new Set([
  'replicas', 'sessions', 'timeout-ms', 'max-local', 'docker-project', 'docker-containers', 'output',
]);

function parseArgs(argv) {
  const flags = {};
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (!arg.startsWith('--')) throw new Error(`unexpected argument: ${arg}`);
    const name = arg.slice(2);
    if (name === 'cap-probe') {
      flags.capProbe = true;
      continue;
    }
    if (!VALUE_FLAGS.has(name)) throw new Error(`unknown flag: --${name}`);
    const value = argv[index + 1];
    if (value === undefined || value.startsWith('--')) throw new Error(`--${name} requires a value`);
    flags[name] = value;
    index += 1;
  }
  return flags;
}

function resolveConfig(argv, env) {
  const flags = parseArgs(argv);
  const replicas = (flags.replicas ?? env.PLAYGROUND_LOAD_REPLICAS ?? '')
    .split(',').map((entry) => entry.trim()).filter(Boolean)
    .map((entry) => {
      const url = new URL(entry);
      if (!['http:', 'https:'].includes(url.protocol) || url.pathname !== '/' || url.search || url.hash) {
        throw new Error(`replica must be a bare http(s) origin: ${entry}`);
      }
      return url.origin;
    });
  if (replicas.length === 0) throw new Error('--replicas or PLAYGROUND_LOAD_REPLICAS is required');
  if (new Set(replicas).size !== replicas.length) throw new Error('replicas must be unique');

  const sessions = positiveInteger(flags.sessions ?? env.PLAYGROUND_LOAD_SESSIONS ?? 100, 'sessions');
  const timeoutMs = positiveInteger(flags['timeout-ms'] ?? env.PLAYGROUND_LOAD_TIMEOUT_MS ?? 30_000, 'timeout-ms');
  const maxLocal = flags['max-local'] === undefined
    ? (env.PLAYGROUND_MAX_LOCAL_SESSIONS === undefined ? null : positiveInteger(env.PLAYGROUND_MAX_LOCAL_SESSIONS, 'max-local'))
    : positiveInteger(flags['max-local'], 'max-local');
  const project = flags['docker-project'];
  const containers = flags['docker-containers']?.split(',').map((entry) => entry.trim()).filter(Boolean)
    ?? replicas.map((url, index) => (project ? `${project}-playground-${index + 1}-1` : null));
  if (containers.some(Boolean) && containers.length !== replicas.length) {
    throw new Error('--docker-containers must list one container per replica');
  }
  if (flags.capProbe && maxLocal === null) throw new Error('--cap-probe requires --max-local');

  const output = resolve(flags.output ?? join('test-results', `playground-load-${Date.now()}`));
  return {
    replicas,
    sessions,
    timeoutMs,
    maxLocal,
    capProbe: Boolean(flags.capProbe),
    containers,
    output,
  };
}

function createClient(replica, timeoutMs) {
  const jar = new Map();

  function storeCookies(response) {
    for (const header of response.headers.getSetCookie()) {
      const [pair, ...attributes] = header.split(';').map((part) => part.trim());
      const separator = pair.indexOf('=');
      if (separator < 0 || !SESSION_COOKIES.includes(pair.slice(0, separator))) continue;
      // The login response also clears the legacy copy at Path=/api; ignore it.
      const path = attributes.find((part) => /^path=/i.test(part));
      if (path && path.slice(5).trim() !== '/') continue;
      const name = pair.slice(0, separator);
      const maxAge = attributes.find((part) => /^max-age=/i.test(part));
      if (maxAge && Number(maxAge.split('=')[1]) <= 0) jar.delete(name);
      else jar.set(name, pair.slice(separator + 1));
    }
  }

  async function call(method, path, body) {
    const headers = {};
    if (method === 'POST') {
      headers.origin = replica;
      headers['content-type'] = 'application/json';
    }
    if (jar.size > 0) headers.cookie = [...jar].map(([name, value]) => `${name}=${value}`).join('; ');
    const response = await fetch(new URL(path, replica), {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
    storeCookies(response);
    const text = await response.text();
    let json;
    try {
      json = text ? JSON.parse(text) : undefined;
    } catch {
      json = undefined;
    }
    return { status: response.status, json };
  }

  return {
    get: (path) => call('GET', path),
    post: (path, body) => call('POST', path, body),
  };
}

function errorCode(error) {
  if (error?.name === 'TimeoutError') return 'timeout';
  const cause = error?.cause?.code;
  return typeof cause === 'string' && /^[A-Z][A-Z0-9_]*$/.test(cause) ? cause : 'network';
}

function createRecorder(replica) {
  const latencies = new Map();
  const failures = [];

  async function record(operation, request) {
    if (!latencies.has(operation)) latencies.set(operation, []);
    const started = performance.now();
    try {
      const response = await request();
      latencies.get(operation).push(performance.now() - started);
      if (!EXPECTED_STATUS.has(response.status)) {
        failures.push({ replica, operation, status: response.status, error: response.json?.error ?? null });
        return null;
      }
      return response.json ?? {};
    } catch (error) {
      latencies.get(operation).push(performance.now() - started);
      failures.push({ replica, operation, status: 0, error: errorCode(error) });
      return null;
    }
  }

  return { record, latencies, failures };
}

async function runSession({ index, replica, timeoutMs }) {
  const visitor = createClient(replica, timeoutMs);
  const recorder = createRecorder(replica);
  const humanDid = index % 2 === 0 ? 'alice' : 'bob';

  const login = await recorder.record('login', () => visitor.post('/api/login', { humanDid }));
  if (!login) return recorder;
  const agent = await recorder.record('agent-create', () => visitor.post('/api/agents', {
    humanDid: login.humanDid,
    name: `load-${index}-${Date.now()}`,
  }));
  if (!agent) return recorder;
  const credential = await recorder.record('credential', () => visitor.post('/api/credentials', {
    humanDid: login.humanDid,
    agent: agent.did,
    columns: ORDER_COLUMNS,
    expiresIn: '5m',
  }));
  if (!credential) return recorder;
  const query = await recorder.record('query', () => visitor.post('/api/query', {
    agent: agent.did,
    credential: credential.credential,
    sql: QUERY_SQL,
  }));
  if (!query) return recorder;
  const direct = await recorder.record('direct-sql', () => visitor.post('/api/sim/raw', { sql: DIRECT_WRITE_SQL }));
  if (!direct) return recorder;
  if (direct.rowCount !== 1) {
    recorder.failures.push({ replica, operation: 'direct-sql', status: 200, error: 'row-count' });
    return recorder;
  }
  if (!await recorder.record('raw-bytes', () => visitor.get('/api/sim/raw-bytes'))) return recorder;
  if (!await recorder.record('audit', () => visitor.get('/api/audit'))) return recorder;
  if (!await recorder.record('reset', () => visitor.post('/api/sim/reset', {}))) return recorder;
  const verify = await recorder.record('audit-verify', () => visitor.post('/api/audit/verify', {}));
  const verifyFailure = auditVerificationFailure(verify);
  if (verifyFailure) recorder.failures.push({ replica, operation: 'audit-verify', ...verifyFailure });
  return recorder;
}

function parseMetric(text, name, labels = '') {
  const suffix = labels ? `{${labels}}` : '';
  const match = text.match(new RegExp(`^${name}${suffix} (\\S+)$`, 'm'));
  return match ? Number(match[1]) : null;
}

// Rejection counters are keyed by origin fingerprint and only exist after the
// first rejection, so a missing family reads as zero.
export function sumMetric(text, name, label) {
  let total = 0;
  for (const line of text.split('\n')) {
    if (!line.startsWith(`${name}{`) || !line.includes(label)) continue;
    const value = Number(line.slice(line.lastIndexOf(' ') + 1));
    if (Number.isFinite(value)) total += value;
  }
  return total;
}

async function scrapeMetrics(replica, timeoutMs) {
  const response = await fetch(new URL('/metrics', replica), { signal: AbortSignal.timeout(timeoutMs) });
  if (response.status !== 200) throw new Error(`metrics returned ${response.status}`);
  const text = await response.text();
  return {
    localSessions: parseMetric(text, 'playground_local_sessions'),
    localCapacity: parseMetric(text, 'playground_local_session_capacity'),
    localRuntimes: parseMetric(text, 'playground_runtimes_active'),
    globalSessions: parseMetric(text, 'playground_sessions_active'),
    rejections: {
      localCapacity: sumMetric(text, 'playground_admission_rejections_total', 'reason="local-capacity"'),
      globalCapacity: sumMetric(text, 'playground_admission_rejections_total', 'reason="capacity"'),
    },
    connections: {
      shared: parseMetric(text, 'playground_pool_connections', 'pool="shared",state="total"'),
      direct: parseMetric(text, 'playground_pool_connections', 'pool="direct",state="total"'),
      control: parseMetric(text, 'playground_pool_connections', 'pool="control",state="total"'),
    },
  };
}

async function waitForReplica(replica, timeoutMs, deadlineMs = 120_000) {
  const client = createClient(replica, timeoutMs);
  const deadline = Date.now() + deadlineMs;
  for (;;) {
    try {
      const health = await client.get('/healthz');
      const ready = health.status === 200 ? await client.get('/readyz') : { status: 0 };
      if (health.status === 200 && ready.status === 200) return;
    } catch {}
    if (Date.now() + 1_000 > deadline) throw new Error(`replica not ready: ${replica}`);
    await new Promise((done) => setTimeout(done, 1_000));
  }
}

function readContainerUsage(container) {
  try {
    // memory.stat anon excludes page cache, which memory.current would include.
    const output = execFileSync('docker', ['exec', container, 'sh', '-c',
      'cat /sys/fs/cgroup/cpu.stat; echo ---; cat /sys/fs/cgroup/memory.stat; echo ---; cat /sys/fs/cgroup/memory.max',
    ], { encoding: 'utf8', timeout: 10_000 });
    const [cpu, memory, limitText] = output.split('---');
    const usage = Number(/^usage_usec (\d+)$/m.exec(cpu ?? '')?.[1]);
    const anon = Number(/^anon (\d+)$/m.exec(memory ?? '')?.[1]);
    const limit = (limitText ?? '').trim();
    return {
      cpuUsec: Number.isFinite(usage) ? usage : null,
      memoryBytes: Number.isFinite(anon) ? anon : null,
      memoryLimitBytes: limit === '' || limit === 'max' ? null : Number(limit),
    };
  } catch {
    return null;
  }
}

function summarizeResources(before, after, elapsedMs) {
  if (!before || !after) return null;
  const cpuPercent = before.cpuUsec !== null && after.cpuUsec !== null && elapsedMs > 0
    ? Number((((after.cpuUsec - before.cpuUsec) / 1000 / elapsedMs) * 100).toFixed(2))
    : null;
  const memory = [before.memoryBytes, after.memoryBytes].filter(Number.isFinite);
  return {
    cpuPercent,
    memoryBytes: memory.length > 0 ? Math.max(...memory) : null,
    memoryLimitBytes: after.memoryLimitBytes ?? before.memoryLimitBytes,
  };
}

async function runCapProbe({ replica, otherReplica, maxLocal, timeoutMs }) {
  const errors = [];
  const tryScrape = async (url) => {
    try {
      return { scrape: await scrapeMetrics(url, timeoutMs), error: null };
    } catch (error) {
      const code = errorCode(error);
      errors.push({ replica: url, operation: 'metrics-probe', status: 0, error: code });
      return { scrape: null, error: code };
    }
  };

  const { scrape: before } = await tryScrape(replica);
  const opened = [];
  const failures = [];
  const startingSessions = before?.localSessions ?? null;
  if (Number.isFinite(startingSessions)) {
    for (let index = startingSessions; index < maxLocal; index += 1) {
      // Each fill login needs a fresh cookie jar; reusing one cookie would reuse the session.
      try {
        const response = await createClient(replica, timeoutMs).post('/api/login', { humanDid: 'alice' });
        if (response.status !== 200) {
          failures.push({ operation: 'cap-probe-fill', status: response.status, error: response.json?.error ?? null });
          break;
        }
        opened.push(index);
      } catch (error) {
        failures.push({ operation: 'cap-probe-fill', status: 0, error: errorCode(error) });
        break;
      }
    }
  }

  const { scrape: full } = await tryScrape(replica);
  let rejected = null;
  if (full) {
    try {
      rejected = await createClient(replica, timeoutMs).post('/api/login', { humanDid: 'bob' });
    } catch (error) {
      rejected = { status: 0, json: { error: errorCode(error) } };
    }
  }
  const { scrape: after } = await tryScrape(replica);

  let otherReplicaAdmitted = null;
  let otherReplicaError = null;
  if (otherReplica) {
    const other = await tryScrape(otherReplica);
    otherReplicaError = other.error;
    if ((other.scrape?.localSessions ?? Number.POSITIVE_INFINITY) <
      (other.scrape?.localCapacity ?? Number.NEGATIVE_INFINITY)) {
      try {
        const response = await createClient(otherReplica, timeoutMs).post('/api/login', { humanDid: 'alice' });
        otherReplicaAdmitted = response.status === 200;
      } catch (error) {
        otherReplicaError = errorCode(error);
      }
    }
  }

  const evaluation = evaluateCapProbe({
    maxLocal,
    startingSessions,
    full,
    after,
    rejected,
    failures,
    otherReplicaAdmitted,
  });

  return {
    replica,
    otherReplica: otherReplica ?? null,
    maxLocal,
    localSessionsBefore: startingSessions,
    filled: opened.length,
    rejectedStatus: rejected?.status ?? null,
    rejectedError: rejected?.json?.error ?? null,
    globalSessionsBefore: full?.globalSessions ?? null,
    globalSessionsAfter: after?.globalSessions ?? null,
    localSessionsAfter: after?.localSessions ?? null,
    otherReplicaAdmitted,
    otherReplicaError,
    failures,
    ...evaluation,
    errors,
  };
}

async function main() {
  const config = resolveConfig(process.argv.slice(2), process.env);
  const startedAt = new Date();
  for (const replica of config.replicas) await waitForReplica(replica, config.timeoutMs);

  const perReplica = config.replicas.map((url) => ({
    url,
    assigned: 0,
    completed: 0,
    latencies: new Map(),
    failures: [],
    scrape: null,
    resources: null,
  }));
  const errors = [];

  const usageBefore = config.containers.map((name) => (name ? readContainerUsage(name) : null));
  const runStarted = performance.now();
  const tasks = Array.from({ length: config.sessions }, async (_, index) => {
    const replicaIndex = index % config.replicas.length;
    const bucket = perReplica[replicaIndex];
    bucket.assigned += 1;
    const recorder = await runSession({ index, replica: bucket.url, timeoutMs: config.timeoutMs });
    bucket.completed += recorder.failures.length === 0 ? 1 : 0;
    for (const [operation, values] of recorder.latencies) {
      if (!bucket.latencies.has(operation)) bucket.latencies.set(operation, []);
      bucket.latencies.get(operation).push(...values);
    }
    for (const failure of recorder.failures) {
      bucket.failures.push(failure);
      errors.push(failure);
    }
  });
  await Promise.all(tasks);
  const runElapsedMs = performance.now() - runStarted;
  const usageAfter = config.containers.map((name) => (name ? readContainerUsage(name) : null));

  for (const bucket of perReplica) {
    try {
      bucket.scrape = await scrapeMetrics(bucket.url, config.timeoutMs);
    } catch (error) {
      errors.push({ replica: bucket.url, operation: 'metrics', status: 0, error: errorCode(error) });
    }
  }
  perReplica.forEach((bucket, index) => {
    bucket.resources = summarizeResources(usageBefore[index], usageAfter[index], runElapsedMs);
  });

  let capProbe = null;
  if (config.capProbe) {
    capProbe = await runCapProbe({
      replica: config.replicas[0],
      otherReplica: config.replicas[1] ?? null,
      maxLocal: config.maxLocal,
      timeoutMs: config.timeoutMs,
    });
    errors.push(...capProbe.errors);
    for (const bucket of perReplica) {
      try {
        bucket.scrape = await scrapeMetrics(bucket.url, config.timeoutMs);
      } catch (error) {
        errors.push({ replica: bucket.url, operation: 'metrics', status: 0, error: errorCode(error) });
      }
    }
  }

  const finishedAt = new Date();
  const report = buildReport({
    config,
    startedAt,
    finishedAt,
    durationMs: runElapsedMs,
    wallClockMs: finishedAt - startedAt,
    perReplica,
    errors,
    capProbe,
  });
  report.capRespected = evaluateCapRespected(perReplica.map((replica) => replica.scrape), config.maxLocal);
  mkdirSync(config.output, { recursive: true });
  writeFileSync(join(config.output, 'report.json'), `${JSON.stringify(report, null, 2)}\n`);
  writeFileSync(join(config.output, 'report.md'), renderMarkdown(report));

  console.log(renderMarkdown(report));
  console.log(`Report written to ${config.output}`);
  const failed = errors.length > 0 || capProbe?.verdict === 'fail' || report.capRespected === false;
  return failed ? 1 : 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main()
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error) => {
      console.error(error?.message ?? String(error));
      process.exitCode = 2;
    });
}
