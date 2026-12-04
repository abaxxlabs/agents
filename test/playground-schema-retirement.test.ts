import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import pg from 'pg';
import { spawnSync } from 'node:child_process';
import { appendFileSync, existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const playgroundRoot = join(repoRoot, 'demo', 'playground');
const DB_URL =
  process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:54322/postgres';
const MASTER_KEY = 'ab'.repeat(32);
const SANDBOX_ROLES = [
  'agents_playground_sandbox_query',
  'agents_playground_sandbox_raw',
  'agents_playground_sandbox_control',
  'agents_playground_sandbox_probe',
];
const SANDBOX_ENV_NAMES = [
  'PLAYGROUND_SANDBOX_QUERY_DB_PASSWORD',
  'PLAYGROUND_SANDBOX_RAW_DB_PASSWORD',
  'PLAYGROUND_SANDBOX_CONTROL_DB_PASSWORD',
];
const CANONICAL_INSTRUMENTS = [
  'LNG-JKM-SEP26',
  'LNG-JKM-OCT26',
  'NG-HH-SEP26',
  'EU-CARBON-DEC26',
  'LNG-JKM-NOV26',
  'NG-HH-OCT26',
  'EU-CARBON-SEP26',
  'LNG-JKM-DEC26',
];

async function isPostgresReachable(): Promise<boolean> {
  const p = new pg.Pool({ connectionString: DB_URL, max: 1, connectionTimeoutMillis: 2000 });
  try {
    await p.query('SELECT 1');
    await p.end();
    return true;
  } catch {
    await p.end().catch(() => undefined);
    return false;
  }
}

const postgresReachable = await isPostgresReachable();
const playgroundDepsInstalled = existsSync(join(playgroundRoot, 'node_modules', 'pg'));
const requireSuite = process.env.PLAYGROUND_SCHEMA_SUITE === 'required';
const distEntryPoints = [
  join(repoRoot, 'dist', 'index.js'),
  join(repoRoot, 'dist', 'sql', 'index.js'),
];
const distBuilt = distEntryPoints.every((p) => existsSync(p));

function suiteMode(): 'run' | 'skip' {
  if (postgresReachable && playgroundDepsInstalled && distBuilt) return 'run';
  if (!requireSuite) return 'skip';
  const missing = [
    !postgresReachable ? 'a reachable Postgres at DATABASE_URL' : null,
    !playgroundDepsInstalled ? 'demo/playground/node_modules (npm ci in demo/playground)' : null,
    !distBuilt ? 'the root dist/ build (npm run build)' : null,
  ].filter((v) => v !== null);
  throw new Error(`the playground schema suite cannot run — missing: ${missing.join('; ')}`);
}

const describeFn = suiteMode() === 'skip' ? describe.skip : describe;

function databaseUrl(name: string): string {
  const url = new URL(DB_URL);
  url.pathname = `/${name}`;
  return url.toString();
}

function parseEnvFile(path: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of readFileSync(path, 'utf8').split('\n')) {
    const eq = line.indexOf('=');
    if (eq > 0) out[line.slice(0, eq).trim()] = line.slice(eq + 1).trim();
  }
  return out;
}

async function waitDistReady(budgetMs = 120_000): Promise<void> {
  const deadline = Date.now() + budgetMs;
  for (;;) {
    const stableFor = 400;
    const start = Date.now();
    let present = distEntryPoints.every((p) => existsSync(p));
    while (present && Date.now() - start < stableFor) {
      await new Promise<void>((res) => setTimeout(res, 100));
      present = distEntryPoints.every((p) => existsSync(p));
    }
    if (present) return;
    if (Date.now() > deadline) {
      throw new Error('root dist/ did not become stable before the setup-db spawn');
    }
  }
}

async function runSetupDb(envFile: string, db: string): Promise<void> {
  const baseEnv = {
    ...process.env,
    DATABASE_URL: databaseUrl(db),
    AGENTS_MASTER_KEY: MASTER_KEY,
    PLAYGROUND_ENV_FILE: envFile,
    PLAYGROUND_ADMIN_DATABASE_URL: databaseUrl(db),
  };
  for (let attempt = 0; ; attempt += 1) {
    const result = spawnSync(process.execPath, [join(playgroundRoot, 'scripts', 'setup-db.mjs')], {
      cwd: playgroundRoot,
      env: baseEnv,
      encoding: 'utf8',
      timeout: 120_000,
    });
    if (result.status === 0) return;
    const output = `${result.stderr ?? ''}${result.stdout ?? ''}`;
    const distRace = output.includes('ERR_MODULE_NOT_FOUND') && output.includes('/dist/');
    if (!distRace || attempt >= 3) {
      throw new Error(
        `setup-db failed (attempt ${attempt + 1}): ${result.stderr ?? ''}\n${result.stdout ?? ''}`,
      );
    }
    rmSync(envFile, { force: true });
    await waitDistReady();
  }
}

interface SurfaceState {
  schemas: number;
  public_policies: number;
  sandbox_id_columns: number;
  reset_absent: boolean;
  plaintext_rows: number;
  orders_rows: number;
  sandbox_keys: number;
  sandbox_columns: number;
  function_default_acl_rows: number;
  pgcrypto_schema: string | null;
  pgcrypto_functions_without_public_execute: number;
}

interface SandboxRole {
  rolname: string;
  rolcanlogin: boolean;
  has_password: boolean;
}

// Reproduces the schema the retired plane left behind on a database that was
// provisioned before this change: schemas, RLS policy, control function,
// encryption metadata and the four restricted roles.
const LEGACY_SURFACE_SQL = `
  DO $$
  DECLARE role_name TEXT;
  BEGIN
    FOREACH role_name IN ARRAY ARRAY[
      'agents_playground_sandbox_query',
      'agents_playground_sandbox_raw',
      'agents_playground_sandbox_control',
      'agents_playground_sandbox_probe'
    ] LOOP
      IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = role_name) THEN
        EXECUTE format('CREATE ROLE %I', role_name);
      END IF;
    END LOOP;
  END
  $$;
  ALTER ROLE agents_playground_sandbox_query LOGIN PASSWORD 'legacy-sandbox-password';
  ALTER ROLE agents_playground_sandbox_raw LOGIN PASSWORD 'legacy-sandbox-password';
  ALTER ROLE agents_playground_sandbox_control LOGIN PASSWORD 'legacy-sandbox-password';
  ALTER ROLE agents_playground_sandbox_probe NOLOGIN PASSWORD 'legacy-sandbox-password';
  CREATE SCHEMA IF NOT EXISTS sandbox;
  CREATE SCHEMA IF NOT EXISTS sandbox_guard;
  CREATE SCHEMA IF NOT EXISTS sandbox_private;
  ALTER DEFAULT PRIVILEGES FOR ROLE CURRENT_ROLE REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
  CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA sandbox_private;
  CREATE TABLE sandbox.orders_plaintext (
    sandbox_id UUID NOT NULL,
    id         INTEGER NOT NULL,
    instrument TEXT NOT NULL,
    PRIMARY KEY (sandbox_id, id)
  );
  ALTER TABLE sandbox.orders_plaintext ENABLE ROW LEVEL SECURITY;
  CREATE POLICY sandbox_boundary ON sandbox.orders_plaintext USING (true) WITH CHECK (true);
  CREATE TABLE sandbox_private.context_secret (secret BYTEA NOT NULL);
  INSERT INTO sandbox.orders_plaintext VALUES
    ('a1a1a1a1-0000-4000-8000-000000000001', 1, 'LNG-JKM-SEP26');
  CREATE FUNCTION public.reset_orders_plaintext_sandbox() RETURNS void
    LANGUAGE sql SECURITY DEFINER AS $body$ DELETE FROM orders_plaintext $body$;
  GRANT USAGE ON SCHEMA sandbox TO agents_playground_sandbox_query, agents_playground_sandbox_raw, agents_playground_sandbox_probe;
  GRANT USAGE ON SCHEMA sandbox_private TO agents_playground_sandbox_control, agents_playground_sandbox_probe;
  GRANT SELECT ON sandbox.orders_plaintext TO agents_playground_sandbox_query, agents_playground_sandbox_raw;
  GRANT SELECT ON agent_keys, agent_columns TO agents_playground_sandbox_query;
  INSERT INTO agent_keys (table_name, column_name, encrypted_key, algorithm)
    VALUES ('sandbox_orders', 'price', decode('00', 'hex'), 'aes-256-gcm');
  INSERT INTO agent_columns (table_name, column_name, key_id, original_type, is_encrypted)
    SELECT 'sandbox_orders', 'price', id, 'numeric', true
    FROM agent_keys WHERE table_name = 'sandbox_orders' AND column_name = 'price';
`;

describeFn('playground schema retirement (live Postgres required)', () => {
  const db = `playground_schema_${process.pid}_${Date.now() % 1_000_000}`;
  let tempDir: string;
  let envFile: string;
  let admin: pg.Pool;
  let freshFingerprint: string;
  let canReadPasswordHashes = false;

  const openAdmin = () => {
    admin = new pg.Pool({ connectionString: databaseUrl(db), max: 2 });
    admin.on('error', () => {});
  };

  // The template database cannot be cloned while a connection is open on it.
  const closeAdmin = () => admin?.end().catch(() => undefined);

  async function surfaceState(): Promise<SurfaceState> {
    const {
      rows: [row],
    } = await admin.query(`
      SELECT
        (SELECT count(*)::int FROM pg_namespace
          WHERE nspname IN ('sandbox', 'sandbox_guard', 'sandbox_private')) AS schemas,
        (SELECT count(*)::int FROM pg_policy p
          JOIN pg_class c ON c.oid = p.polrelid
          JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname = 'public' AND c.relname = 'orders_plaintext') AS public_policies,
        (SELECT count(*)::int FROM information_schema.columns
          WHERE table_schema = 'public' AND table_name = 'orders_plaintext'
            AND column_name = 'sandbox_id') AS sandbox_id_columns,
        to_regprocedure('public.reset_orders_plaintext_sandbox()') IS NULL AS reset_absent,
        (SELECT count(*)::int FROM public.orders_plaintext) AS plaintext_rows,
        (SELECT count(*)::int FROM public.orders) AS orders_rows,
        (SELECT count(*)::int FROM agent_keys WHERE table_name = 'sandbox_orders') AS sandbox_keys,
        (SELECT count(*)::int FROM agent_columns WHERE table_name = 'sandbox_orders') AS sandbox_columns,
        (SELECT count(*)::int FROM pg_default_acl d JOIN pg_roles r ON r.oid = d.defaclrole
          WHERE r.rolname = current_user AND d.defaclobjtype = 'f') AS function_default_acl_rows,
        (SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
          WHERE e.extname = 'pgcrypto') AS pgcrypto_schema,
        (SELECT count(*)::int
          FROM pg_depend d
          JOIN pg_proc p ON p.oid = d.objid
          JOIN pg_extension e ON e.oid = d.refobjid
          WHERE d.classid = 'pg_proc'::regclass
            AND d.refclassid = 'pg_extension'::regclass
            AND e.extname = 'pgcrypto'
            AND d.deptype = 'e'
            AND NOT EXISTS (
              SELECT 1 FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) acl
              WHERE acl.grantee = 0 AND acl.privilege_type = 'EXECUTE'
            )) AS pgcrypto_functions_without_public_execute
    `);
    return row as SurfaceState;
  }

  async function ordersFingerprint(): Promise<string> {
    const {
      rows: [{ fingerprint }],
    } = await admin.query(`
      SELECT md5(coalesce(string_agg(
        id::text || '|' || encode(price, 'hex') || '|' || encode(counterparty, 'hex'),
        ',' ORDER BY id), '')) AS fingerprint
      FROM orders
    `);
    return fingerprint;
  }

  async function instruments(): Promise<string[]> {
    const { rows } = await admin.query('SELECT instrument FROM orders_plaintext ORDER BY id');
    return rows.map((row) => row.instrument);
  }

  async function sandboxSchemasIn(database: string): Promise<number> {
    const pool = new pg.Pool({ connectionString: databaseUrl(database), max: 1 });
    try {
      const {
        rows: [{ n }],
      } = await pool.query(`
        SELECT count(*)::int AS n FROM pg_namespace
        WHERE nspname IN ('sandbox', 'sandbox_guard', 'sandbox_private')
      `);
      return n;
    } finally {
      await pool.end().catch(() => undefined);
    }
  }

  async function sandboxRoles(): Promise<SandboxRole[]> {
    const { rows } = await admin.query(
      canReadPasswordHashes
        ? `SELECT rolname, rolcanlogin, rolpassword IS NOT NULL AS has_password
           FROM pg_authid WHERE rolname = ANY($1) ORDER BY rolname`
        : `SELECT rolname, rolcanlogin, NULL::boolean AS has_password
           FROM pg_roles WHERE rolname = ANY($1) ORDER BY rolname`,
      [SANDBOX_ROLES],
    );
    return rows as SandboxRole[];
  }

  async function databasesReferencingRoles(roles: string[]): Promise<string[]> {
    const { rows } = await admin.query(
      `SELECT DISTINCT d.datname
       FROM pg_shdepend s
       JOIN pg_database d ON d.oid = s.dbid
       JOIN pg_roles r ON r.oid = s.refobjid
       WHERE s.refclassid = 'pg_authid'::regclass
         AND r.rolname = ANY($1)
         AND d.datname NOT LIKE $2`,
      [roles, `${db}%`],
    );
    return rows.map((row) => row.datname);
  }

  async function expectRolesRetired(): Promise<void> {
    const remaining = await sandboxRoles();
    if (remaining.length === 0) return;
    // A leftover clone from another database can hold the roles. Setup must
    // still leave them inert, and none of the databases it owns may hold them.
    const references = await databasesReferencingRoles(remaining.map((role) => role.rolname));
    expect(references).not.toHaveLength(0);
    for (const role of remaining) {
      expect(role.rolcanlogin, `${role.rolname} must not accept logins`).toBe(false);
      if (canReadPasswordHashes) {
        expect(role.has_password, `${role.rolname} must not keep a password`).toBe(false);
      }
    }
  }

  beforeAll(async () => {
    const maintenance = new pg.Pool({ connectionString: DB_URL, max: 1 });
    await maintenance.query(`CREATE DATABASE ${db}`);
    await maintenance.end();
    tempDir = mkdtempSync(join(tmpdir(), 'playground-schema-'));
    envFile = join(tempDir, '.env');
    await runSetupDb(envFile, db);
    openAdmin();
    const {
      rows: [{ rolsuper }],
    } = await admin.query('SELECT rolsuper FROM pg_roles WHERE rolname = current_user');
    canReadPasswordHashes = rolsuper;
  }, 240_000);

  afterAll(async () => {
    await closeAdmin();
    const maintenance = new pg.Pool({ connectionString: DB_URL, max: 1 });
    try {
      await maintenance.query(
        'SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = ANY($1) AND pid <> pg_backend_pid()',
        [[db, `${db}_shared`, `${db}_control`, `${db}_orphan`]],
      );
      if (!/^[a-z0-9_]+$/.test(db)) throw new Error(`unsafe database identifier: ${db}`);
      for (const name of [`${db}_orphan`, `${db}_shared`, `${db}_control`, db]) {
        await maintenance.query(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
      }
    } finally {
      await maintenance.end();
    }
    rmSync(tempDir, { recursive: true, force: true });
  }, 60_000);

  it('provisions the canonical fixture without the sandbox surface', async () => {
    const state = await surfaceState();
    expect(state.schemas).toBe(0);
    expect(state.public_policies).toBe(0);
    expect(state.sandbox_id_columns).toBe(0);
    expect(state.reset_absent).toBe(true);
    expect(state.plaintext_rows).toBe(8);
    expect(state.orders_rows).toBe(8);
    expect(state.sandbox_keys).toBe(0);
    expect(state.sandbox_columns).toBe(0);
    expect(state.function_default_acl_rows).toBe(0);
    expect(state.pgcrypto_schema).toBeNull();
    expect(await instruments()).toEqual(CANONICAL_INSTRUMENTS);
    await expectRolesRetired();
    freshFingerprint = await ordersFingerprint();
  }, 60_000);

  it('converges an existing database that still carries the sandbox surface', async () => {
    appendFileSync(envFile, `${SANDBOX_ENV_NAMES.map((name) => `${name}=stale`).join('\n')}\n`);
    await admin.query(LEGACY_SURFACE_SQL);

    // The previous setup cloned the plane into the shared fixture database too.
    // Setup must drop that clone before it can drop roles cluster-wide.
    const shared = new pg.Pool({ connectionString: databaseUrl(`${db}_shared`), max: 1 });
    shared.on('error', () => {});
    try {
      await shared.query(LEGACY_SURFACE_SQL);
    } finally {
      await shared.end().catch(() => undefined);
    }

    // Sanity: the legacy surface is really there, otherwise convergence is vacuous.
    const legacy = await surfaceState();
    expect(legacy.schemas).toBe(3);
    expect(legacy.function_default_acl_rows).toBe(1);
    expect(await sandboxSchemasIn(`${db}_shared`)).toBe(3);
    const legacyRoles = await sandboxRoles();
    expect(legacyRoles).toHaveLength(4);
    expect(legacyRoles.filter((role) => role.rolcanlogin)).toHaveLength(3);
    if (canReadPasswordHashes) {
      expect(legacyRoles.every((role) => role.has_password)).toBe(true);
    }
    const {
      rows: [{ has_agent_key_access }],
    } = await admin.query(
      "SELECT has_table_privilege('agents_playground_sandbox_query', 'public.agent_keys', 'SELECT') AS has_agent_key_access",
    );
    expect(has_agent_key_access).toBe(true);
    expect(
      (await admin.query('SELECT to_regclass($1) AS t', ['sandbox.orders_plaintext'])).rows[0].t,
    ).not.toBeNull();

    await closeAdmin();
    await runSetupDb(envFile, db);
    openAdmin();

    const state = await surfaceState();
    expect(state.schemas).toBe(0);
    expect(await sandboxSchemasIn(`${db}_shared`)).toBe(0);
    expect(state.public_policies).toBe(0);
    expect(state.sandbox_id_columns).toBe(0);
    expect(state.reset_absent).toBe(true);
    expect(state.plaintext_rows).toBe(8);
    expect(state.orders_rows).toBe(8);
    expect(state.sandbox_keys).toBe(0);
    expect(state.sandbox_columns).toBe(0);
    expect(state.function_default_acl_rows).toBe(0);
    expect(state.pgcrypto_schema).toBe('public');
    expect(state.pgcrypto_functions_without_public_execute).toBe(0);
    expect(await instruments()).toEqual(CANONICAL_INSTRUMENTS);
    expect(await ordersFingerprint()).toBe(freshFingerprint);

    await expectRolesRetired();

    const env = parseEnvFile(envFile);
    for (const name of SANDBOX_ENV_NAMES) expect(env[name]).toBeUndefined();
    expect(env.PLAYGROUND_NAIVE_DB_PASSWORD).toBeTruthy();
    expect(env.PLAYGROUND_SHARED_DATABASE_URL).toBeTruthy();
  }, 180_000);

  it('keeps the canonical fixture read-only for the direct role', async () => {
    const env = parseEnvFile(envFile);
    const url = new URL(databaseUrl(db));
    url.username = 'agents_playground_naive';
    url.password = env.PLAYGROUND_NAIVE_DB_PASSWORD;
    const naive = new pg.Pool({ connectionString: url.toString(), max: 1 });
    naive.on('error', () => {});
    try {
      const { rows } = await naive.query('SELECT id FROM orders_plaintext ORDER BY id');
      expect(rows.map((row) => row.id)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
      await expect(
        naive.query("UPDATE orders_plaintext SET status = 'X' WHERE id = 1"),
      ).rejects.toMatchObject({ code: '42501' });
      await expect(naive.query('DELETE FROM orders_plaintext WHERE id = 1')).rejects.toMatchObject({
        code: '42501',
      });
    } finally {
      await naive.end().catch(() => undefined);
    }
  }, 60_000);

  it('re-runs on an already converged database without failing', async () => {
    await closeAdmin();
    await runSetupDb(envFile, db);
    openAdmin();
    const state = await surfaceState();
    expect(state.schemas).toBe(0);
    expect(state.plaintext_rows).toBe(8);
    expect(state.reset_absent).toBe(true);
    expect(state.function_default_acl_rows).toBe(0);
    expect(await instruments()).toEqual(CANONICAL_INSTRUMENTS);
    expect(await ordersFingerprint()).toBe(freshFingerprint);
  }, 180_000);

  it('disables a sandbox role that a leftover database still references', async () => {
    appendFileSync(envFile, `${SANDBOX_ENV_NAMES.map((name) => `${name}=stale`).join('\n')}\n`);
    await closeAdmin();

    const maintenance = new pg.Pool({ connectionString: DB_URL, max: 1 });
    try {
      await maintenance.query(`CREATE DATABASE "${db}_orphan" TEMPLATE "${db}"`);
    } finally {
      await maintenance.end();
    }
    const orphan = new pg.Pool({ connectionString: databaseUrl(`${db}_orphan`), max: 1 });
    orphan.on('error', () => {});
    try {
      await orphan.query(LEGACY_SURFACE_SQL);
    } finally {
      await orphan.end().catch(() => undefined);
    }
    openAdmin();
    expect(await sandboxRoles()).toHaveLength(4);
    await closeAdmin();

    // Setup must not fail when a database it does not own still references the
    // roles. It must leave them inert and prune their credentials.
    await runSetupDb(envFile, db);
    openAdmin();

    const roles = await sandboxRoles();
    expect(roles).toHaveLength(4);
    for (const role of roles) {
      expect(role.rolcanlogin, `${role.rolname} must not accept logins`).toBe(false);
      if (canReadPasswordHashes) {
        expect(role.has_password, `${role.rolname} must not keep a password`).toBe(false);
      }
    }
    const env = parseEnvFile(envFile);
    for (const name of SANDBOX_ENV_NAMES) expect(env[name]).toBeUndefined();

    const cleanup = new pg.Pool({ connectionString: DB_URL, max: 1 });
    try {
      await cleanup.query(
        'SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()',
        [`${db}_orphan`],
      );
      await cleanup.query(`DROP DATABASE IF EXISTS "${db}_orphan" WITH (FORCE)`);
    } finally {
      await cleanup.end();
    }
    for (const role of roles) {
      await admin.query(`DROP ROLE IF EXISTS ${role.rolname}`).catch(() => undefined);
    }
  }, 180_000);
});
