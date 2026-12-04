/**
 * Removes the dormant shared sandbox data plane: the three schemas, their RLS
 * policies and control functions, the encrypted fixture metadata, the four
 * restricted roles and the credentials persisted for them.
 *
 * The schema phase runs before the shared fixture is rebuilt so the clone does
 * not inherit the plane. Roles are cluster-wide, so they are dropped only after
 * every database owned by setup no longer references them. Safe to re-run.
 */
import pg from 'pg';
import { writeFileSync } from 'node:fs';
import { withoutEnvironmentEntries } from '../src/env-file.mjs';

const SANDBOX_SCHEMAS = ['sandbox', 'sandbox_guard', 'sandbox_private'];
const SANDBOX_ROLES = [
  'agents_playground_sandbox_query',
  'agents_playground_sandbox_raw',
  'agents_playground_sandbox_control',
  'agents_playground_sandbox_probe',
];
const PROTECTED_KEY_TABLE = 'sandbox_orders';

const SANDBOX_PASSWORD_ENV_NAMES = [
  'PLAYGROUND_SANDBOX_QUERY_DB_PASSWORD',
  'PLAYGROUND_SANDBOX_RAW_DB_PASSWORD',
  'PLAYGROUND_SANDBOX_CONTROL_DB_PASSWORD',
];

async function dropSchemas(client) {
  // The plane tightened the setup role's default privileges for new functions.
  // Restore the PostgreSQL default so a converged database matches a fresh one.
  await client.query(
    'ALTER DEFAULT PRIVILEGES FOR ROLE CURRENT_ROLE GRANT EXECUTE ON FUNCTIONS TO PUBLIC',
  );
  // The extension lives in sandbox_private for the retired HMAC signer. Move it
  // out instead of dropping it: a database that had pgcrypto before the plane
  // existed must keep it. The plane revoked PUBLIC EXECUTE on every function in
  // that schema, pgcrypto's included, so restore the default ACL after the move.
  await client.query(`
    DO $$
    DECLARE
      extension_schema TEXT;
      member RECORD;
    BEGIN
      SELECT n.nspname INTO extension_schema
      FROM pg_extension e
      JOIN pg_namespace n ON n.oid = e.extnamespace
      WHERE e.extname = 'pgcrypto';
      IF extension_schema = 'sandbox_private' THEN
        EXECUTE 'ALTER EXTENSION pgcrypto SET SCHEMA public';
        FOR member IN
          SELECT p.oid::regprocedure AS signature
          FROM pg_depend d
          JOIN pg_proc p ON p.oid = d.objid
          JOIN pg_extension e ON e.oid = d.refobjid
          WHERE d.classid = 'pg_proc'::regclass
            AND d.refclassid = 'pg_extension'::regclass
            AND e.extname = 'pgcrypto'
            AND d.deptype = 'e'
        LOOP
          EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO PUBLIC', member.signature);
        END LOOP;
      END IF;
    END
    $$;
  `);
  await client.query('DELETE FROM agent_columns WHERE table_name = $1', [PROTECTED_KEY_TABLE]);
  await client.query('DELETE FROM agent_keys WHERE table_name = $1', [PROTECTED_KEY_TABLE]);
  for (const schema of SANDBOX_SCHEMAS) {
    await client.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
  }
}

async function revokeSandboxPrivileges(client) {
  const { rows } = await client.query(
    'SELECT rolname FROM pg_roles WHERE rolname = ANY($1) ORDER BY rolname',
    [SANDBOX_ROLES],
  );
  for (const { rolname } of rows) {
    await client.query(`REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM ${rolname}`);
    await client.query(`REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM ${rolname}`);
    await client.query(`REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM ${rolname}`);
  }
}

export async function retireSandboxSurface(pool) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await dropSchemas(client);
    await revokeSandboxPrivileges(client);
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

export async function finalizeSandboxRetirement({ databaseUrl, envPath, envContents }) {
  const client = new pg.Client({ connectionString: databaseUrl });
  await client.connect();
  const blockedRoles = [];
  try {
    const { rows } = await client.query(
      'SELECT rolname FROM pg_roles WHERE rolname = ANY($1) ORDER BY rolname',
      [SANDBOX_ROLES],
    );
    for (const { rolname } of rows) {
      try {
        await client.query(`DROP ROLE IF EXISTS ${rolname}`);
      } catch (error) {
        // The password is about to be removed from the env file, so a role that
        // still authenticates would keep a live credential. Disable it and
        // verify, instead of reporting success for an ALTER that failed.
        try {
          await client.query(`ALTER ROLE ${rolname} NOLOGIN PASSWORD NULL`);
        } catch (disableError) {
          throw new Error(
            `Could not drop or disable ${rolname}. The setup role needs ADMIN OPTION on it: ` +
              `${disableError.message}`,
          );
        }
        const {
          rows: [state],
        } = await client.query('SELECT rolcanlogin FROM pg_roles WHERE rolname = $1', [rolname]);
        if (state?.rolcanlogin) {
          throw new Error(
            `Could not drop or disable ${rolname}. The setup role needs ADMIN OPTION on it.`,
          );
        }
        blockedRoles.push(rolname);
        const detail = error.detail ? ` (${error.detail})` : '';
        console.warn(`⚠ Left ${rolname} in place, disabled: ${error.message}${detail}`);
      }
    }
  } finally {
    await client.end();
  }

  let nextEnvContents = envContents;
  if (typeof envPath === 'string' && typeof envContents === 'string') {
    nextEnvContents = withoutEnvironmentEntries(envContents, SANDBOX_PASSWORD_ENV_NAMES);
    if (nextEnvContents !== envContents) {
      writeFileSync(envPath, nextEnvContents, { mode: 0o600 });
    }
  }

  return { envContents: nextEnvContents, blockedRoles };
}
