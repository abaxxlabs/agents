# Demo: Agents++ — Order Book with per-agent scoped access

Real integration with [`@abaxxlabs/agents`](https://github.com/abaxxlabs/agents), linked directly to this repository's package.

**Use case:** a trading desk lets an AI agent query its order book. The human authenticates, creates the agent (Ed25519 keypair + DID) and issues it a credential that defines exactly which columns it can see and for how long. `price` and `counterparty` are encrypted at rest (AES-256-GCM, BYOK) and are only decrypted if the credential includes them. Successful queries and policy rejections are signed and chained into an append-only audit trail.

## Quick start with Docker

From `demo/playground` in a clean repository clone:

```bash
docker compose up --build
```

Use Docker Engine 28.3.3 or newer and Docker Compose 2.20 or newer. Older Docker Engine releases do not provide the same loopback-publishing guarantees.

Open [http://127.0.0.1:3100](http://127.0.0.1:3100). Compose builds the repository package, starts a dedicated PostgreSQL 16 database, runs the idempotent setup after PostgreSQL becomes healthy, and starts the Playground only after setup succeeds. No provider API key is required.

Once startup completes, check database readiness from a second terminal:

```bash
curl -fsS http://127.0.0.1:3100/readyz
```

The application port is published only on host loopback. PostgreSQL is not published to the host. If port 3100 is already in use, select another loopback port without changing the container:

```bash
PLAYGROUND_PORT=3110 docker compose up --build
```

Normal `stop`, `start`, and `restart` operations retain the database and generated master key in named Docker volumes. To stop the stack without deleting them:

```bash
docker compose down
```

For a full reset that removes both the Playground database and generated local key:

```bash
docker compose down --volumes
```

The next `docker compose up --build` creates a fresh database and key.

## Local demo boundaries

`alice` and `bob` are fixed local mock identities, not production authentication. A browser login creates a signed visitor session cookie. Scoped queries read the shared read-only orders fixture through one process-wide PostgreSQL pool, while each visitor's agent identities, credentials and audit chain stay in a private in-memory SQLite store. The scoped pool defaults to 10 connections; set `PLAYGROUND_SHARED_POOL_MAX` to change it. Direct SQL uses a second process-wide pool with the restricted `agents_playground_naive` role and still runs inside a per-request temporary copy. No per-visitor PostgreSQL pool or database is created. Mock identity and UI filtering are not production tenancy boundaries.

Visitor sessions are signed with an HMAC cookie. The signature is verified on any replica without a database read, and every visitor request then does one shared-store resolve; renewing routes add one touch. The SDK runtime stays local to the replica that created it, so the gateway must route the visitor back to that replica with session affinity. A request that lands on a replica without the runtime receives `410 SessionLost` with `detail: "start-a-new-session"`; the identity is never reassigned. The control database stores admission and expiry metadata and the keyed origin fingerprint. Absolute TTL defaults to 4 hours and inactivity TTL to 1 hour. Polling, rejected requests and probes never extend the inactivity deadline. A janitor runs on every replica, claims expired rows with `SKIP LOCKED`, releases capacity and closes locally expired runtimes. A graceful shutdown releases the rows of the sessions it closes, so a deploy does not hold the cap until the inactivity TTL. A restart loses only the live runtimes on that replica: later requests receive `410 SessionLost` with `detail: "start-a-new-session"` and the visitor authenticates again. The cookie is kept until that re-login so the old row can be released. There is no startup sweep. Replicas must share a synchronized clock.

The Playground owns the HTTP and network boundary and validates request input. Agents++ remains responsible for validating credentials and enforcing agent ownership and query scope.

## HTTP boundary modes

The server defaults to `PLAYGROUND_HTTP_MODE=local`. Docker Compose explicitly uses this mode, so the existing loopback-only demo keeps its current behavior.

To select `PLAYGROUND_HTTP_MODE=public`, provide both settings:

```bash
PLAYGROUND_PUBLIC_ORIGIN=https://playground.example.com
PLAYGROUND_TRUSTED_PROXY_IPS=10.0.0.12,10.0.0.0/24,2001:db8::/32
```

`PLAYGROUND_PUBLIC_ORIGIN` must be one HTTPS origin without a path, query, or credentials. `PLAYGROUND_TRUSTED_PROXY_IPS` is a comma-separated list of trusted proxy networks for the immediate network peer: literal IP addresses (exact match, equivalent to `/32` or `/128`) and IPv4 or IPv6 CIDR networks. In public mode, requests must come from a peer inside one of those networks; `Host`, a supplied `Origin`, and supplied `X-Forwarded-Host` / `X-Forwarded-Proto` values must match the configured origin. Forwarded headers never make an untrusted peer trusted, and zero-width networks such as `0.0.0.0/0` or `::/0` are rejected at startup along with every malformed entry: the server refuses to serve traffic rather than trust a broader network. Public `POST /api/*` requests must include that exact `Origin`. The visitor cookie is `HttpOnly`, `SameSite=Lax`, and scoped to `/`; it is also `Secure` in public mode. `X-Forwarded-For` is used only to identify clients for session rate limiting, and only after the connection is confirmed to come from a trusted proxy.

API responses use `Cache-Control: no-store`. Responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`; public mode also sends HSTS. Unexpected server and database errors return a generic response and logs contain only the error type and safe error code. Expected validation, authorization, and bounded SQL-timeout messages remain available to the demo.

`GET /healthz` reports process health without checking PostgreSQL or creating a visitor session. `GET /readyz` runs `SELECT 1` against the control pool and the shared fixture pool and reports only ready/not-ready; neither probe creates a visitor database. Readiness results, including failures, are cached in memory for two seconds per server instance, and concurrent probes share a pending check. Probe responses retain `Cache-Control: no-store`. Compose uses `/healthz` for its liveness check.

New visitor sessions are limited globally per client origin to 10 attempts per 60 seconds by default. The origin is the resolved client address, stored as an HMAC-SHA-256 fingerprint and exported as its first 12 hex characters, never as a raw IP. The window lives in PostgreSQL, so the limit is shared by every replica instead of multiplying by the pod count. Configure `PLAYGROUND_NEW_SESSION_RATE_LIMIT` and `PLAYGROUND_NEW_SESSION_RATE_WINDOW_MS` to change those positive-integer values. Valid sessions can still be reused after the new-session limit is reached. Public mode uses `X-Forwarded-For` only after the socket peer passes the trusted-proxy check; the ingress must replace or append the actual client address to that header. This application-level rate limit still depends on the ingress sanitizing forwarded headers correctly and does not replace a gateway-wide limit.

## Sessions, metrics and connection budget

Admission checks the shared global row count and, on each replica, a local cap. The local cap counts live runtimes, slot reservations taken before the shared admission, and runtimes whose close is still pending, so a reservation held by an in-flight login or a closing runtime still consumes capacity. It defaults to 25 (`PLAYGROUND_MAX_LOCAL_SESSIONS`): a replica at its limit returns `503 VisitorSessionCapacityError` without creating a row or a runtime, while the other replicas keep admitting. Existing sessions on that replica continue to be served. The reservation is taken before the per-origin rate limit and the global admission check; under a concurrent login flood that keeps reservations busy, a legitimate new visitor can receive that 503 without any row being created. That is the chosen tradeoff to avoid creating runtimes above the memory bound.

The signed cookie carries only the sandbox identifier, issue time and absolute expiry. The cookie key is derived from `AGENTS_MASTER_KEY` with HKDF under a dedicated label; set `PLAYGROUND_SESSION_COOKIE_KEY` to a 64-character hex value to supply it explicitly. Every replica must share that key. The signature is verified without a database read, but each visitor request still resolves the shared session row, and renewing routes add one touch. The runtime is local, so session affinity is required for this milestone: the gateway must keep each visitor on the replica that owns the runtime. A valid cookie whose runtime is absent from the replica receives `410 SessionLost` rather than a silent reassignment; any-replica serving without affinity is not supported. The UI clears its state and asks the visitor to authenticate again.

Session settings:

| Variable | Default | Meaning |
|---|---|---|
| `PLAYGROUND_SESSION_ABSOLUTE_TTL_MS` | `14400000` (4 h) | Absolute session lifetime. Never extended by activity. |
| `PLAYGROUND_SESSION_INACTIVITY_TTL_MS` | `3600000` (1 h) | Inactivity lifetime. Must not exceed the absolute TTL. The old `PLAYGROUND_VISITOR_INACTIVITY_TTL_MS` name is still accepted. |
| `PLAYGROUND_MAX_VISITOR_SESSIONS` | `10` | Global active-session cap across replicas. |
| `PLAYGROUND_MAX_LOCAL_SESSIONS` | `25` | Local cap per replica: live runtimes, slot reservations taken before shared admission, and runtimes whose close is pending. A replica at its local cap returns `503 VisitorSessionCapacityError` without creating a session row or runtime. |
| `PLAYGROUND_SESSION_JANITOR_INTERVAL_MS` | `30000` | Janitor sweep interval. |
| `PLAYGROUND_SESSION_JANITOR_BATCH_SIZE` | `100` | Maximum expired rows per sweep. |
| `PLAYGROUND_SESSION_JANITOR_MAX_ATTEMPTS` | `3` | Bounded sweep retries before the next tick. |
| `PLAYGROUND_SESSION_JANITOR_RETRY_DELAY_MS` | `250` | Linear backoff base between sweep retries. |

`GET /metrics` exposes Prometheus text for active and expired sessions, admissions and rejections by keyed origin fingerprint (bounded to 128 distinct series, then `other`), local occupancy (`playground_local_sessions`, `playground_local_session_capacity`), request latency by fixed route and status, pool usage by pool and state, and parser errors. `playground_sessions_active` is the global count across replicas; the local gauges are per replica and include logins in flight. In `public` mode the endpoint sits behind the same trusted-proxy and Host/Proto boundary as the API: scrape it from the internal network with the forwarded headers the ingress normally supplies, or keep it off the public ingress. Scrapes are per replica. Restarted replicas keep their old session rows until the inactivity TTL, or until the visitor re-authenticates and the old row is released; graceful shutdown releases the rows of the sessions it closes. Size the global cap with that restart window in mind. The gateway must keep visitors on the replica that owns their runtime: a request that reaches another replica returns `410 SessionLost` with `detail: "start-a-new-session"`, and any-replica serving without affinity is not supported in this milestone.

Connection budget per replica, with defaults:

- shared fixture pool: 10 connections (`PLAYGROUND_SHARED_POOL_MAX`)
- direct SQL pool: 2 connections (`PLAYGROUND_DIRECT_SQL_POOL_MAX`)
- admission and session metadata pool: 4 connections (`PLAYGROUND_CONTROL_POOL_MAX`)

That is 16 connections per replica, and no per-visitor connection pool. The local cap sizes how many sessions a replica holds; the pool maxima size its connections. Ten replicas use 160 connections; add PgBouncer in transaction pooling before that reaches the PostgreSQL connection limit. The former per-visitor pools were 10 app + 2 direct connections each.

## Manual requirements

- Node.js ≥ 20.3
- PostgreSQL 16 (or Docker)
- The repository package built at `../../dist`

## Manual setup

From the repository root:

```bash
npm install
npm run build
```

From `demo/playground`, install the demo dependencies:

```bash
npm install
```

### Dedicated PostgreSQL

Start a fresh dedicated PostgreSQL container (from any directory). Host port 54322 must be free; do not reuse an unrelated database already listening there. This publishes PostgreSQL only on loopback and matches the default setup connection:

```bash
docker run --detach --name abaxx-playground-pg \
  --env POSTGRES_PASSWORD=postgres \
  --publish 127.0.0.1:54322:5432 \
  postgres:16-alpine
```

Check that PostgreSQL is accepting connections before proceeding (repeat while it is starting):

```bash
docker exec abaxx-playground-pg pg_isready -U postgres -d postgres
```

The container uses the image's default `postgres` database and administrative user. Setup requires those administrative privileges; the serving process does not. The Docker Engine version recommendation in Quick start also applies to this loopback publication.

### Initialize and start the Playground

From `demo/playground`, run migrations, seed the order book, encrypt the protected columns, and start the server:

```bash
npm run setup
npm start
```

Open [http://127.0.0.1:3100](http://127.0.0.1:3100). From a second terminal, check readiness with `curl -fsS http://127.0.0.1:3100/readyz`.

The `setup` and `start` scripts first validate that `node_modules/@abaxxlabs/agents` resolves to the repository root and that the required entrypoints are built.

`npm run setup` is idempotent. It defaults to `postgresql://postgres:postgres@localhost:54322/postgres` and appends missing runtime configuration to `.env` without erasing its existing content (new files are created in mode 0600; do not commit them): `AGENTS_MASTER_KEY`, `PLAYGROUND_RUNTIME_DATABASE_URL`, `PLAYGROUND_SHARED_DATABASE_URL` and `PLAYGROUND_NAIVE_DB_PASSWORD`. It never writes `DATABASE_URL`; that value is an input. It applies the canonical migrations from `../../migrations`; it keeps no local copy. It also rebuilds a dedicated `<database>_shared` copy for scoped reads, so the runtime database stays free of scoped traffic. Re-running setup rebuilds that copy and terminates active scoped connections. Setup creates and preserves a separate `<database>_control` database for global admission, expiry metadata and per-origin rate windows; it never receives visitor connections and the serving process reaches it with the restricted runtime role. The database name must be at most 55 characters so `<database>_control` fits PostgreSQL's 63-byte identifier limit. The protected fixture must retain its eight rows; the disposable direct-SQL fixture is reset to its canonical eight rows whenever setup runs.

The setup claims the database with its own marker before creating or encrypting the business tables. If it finds `orders`, `orders_plaintext` or a canonical `agents` table without Playground tracking, it stops and demands a fresh dedicated database instead of assuming ownership or inferring previous migrations.

## External PostgreSQL with Compose

Use a dedicated database and provide a hostname reachable from the container. On Linux, `host.docker.internal` is mapped to the Docker host. The `playground` database must already exist (setup creates tables, roles and the derived `<database>_shared` and `<database>_control` databases, never the runtime database itself). External setup currently requires a PostgreSQL superuser or an equivalent administrative provisioning account with the full privileges setup needs to create databases, create roles, set role passwords, transfer table ownership, and revoke/grant `TEMPORARY` on the database. A database owner with `CREATEROLE` alone is not currently supported. The running Playground reaches the admission control database with the restricted `agents_playground_app` role and never holds administrative credentials; scoped queries use the same restricted role, while direct SQL uses the separate `agents_playground_naive` role. Setup creates the demo's `agents_playground_naive` role for the shared direct-SQL comparison fixture. Run setup first, then start the Playground without the Compose PostgreSQL dependency:

From `demo/playground`:

```bash
PLAYGROUND_DATABASE_URL=postgresql://postgres:postgres@host.docker.internal:5432/playground \
  docker compose run --build --rm --no-deps setup

PLAYGROUND_DATABASE_URL=postgresql://postgres:postgres@host.docker.internal:5432/playground \
  docker compose up --no-deps playground
```

Setup probes these privileges before making any change and fails with a clear error when they are missing.

Set `PLAYGROUND_MASTER_KEY` to an existing 64-character hex key when reconnecting to encrypted data. If omitted on a new dedicated database, setup generates and persists one in the Compose configuration volume. Setup refuses databases containing unmanaged `orders`, `orders_plaintext`, or canonical Agents++ tables.

## Docker build context verification

Compose uses the repository root as its build context. `Dockerfile.dockerignore` beside the Playground Dockerfile supplies the complete exclusion list: Docker gives it precedence over the root `.dockerignore`, rather than merging the two. It excludes environment files, installed dependencies, Git metadata, build output, generated CSS, logs, archives, and local tooling state while keeping the package sources, lockfiles, build configuration, migrations, vendored code, and Playground inputs.

From `demo/playground`, run the opt-in check with Docker Engine and Buildx available:

```bash
npm run test:docker-context
```

The check copies the actual ignore rules into a temporary fixture with the same `demo/playground/Dockerfile` path. A `FROM scratch` build exports `COPY . /context` to a temporary local directory, without pulling a base image or building the application. It checks excluded markers at the root and nested levels, retained build-input markers, and precedence over a contradictory root ignore file, then removes its temporary files. This checks Docker's filtering behavior; the full application build is covered separately by the Compose check.

See Docker's [ignore-file rules](https://docs.docker.com/build/building/context/#dockerignore-files) and [local exporter](https://docs.docker.com/build/exporters/local-tar/).

## Compose verification

The end-to-end check builds a disposable stack, verifies fixture seed counts, visitor-scoped direct SQL and authorized decryption, the signed session cookie, restart session-loss responses, graceful shutdown and closed database pools, performs a full volume reset, exercises an external PostgreSQL path without the Compose database (including a clean early failure for an unprivileged setup user), and removes its test resources:

From `demo/playground`:

```bash
npm run test:compose
```

Set `PLAYGROUND_SMOKE_BASE_URL` to a deployed HTTPS origin to run the HTTP-only remote smoke against that service instead: no local containers are started and PostgreSQL is not queried directly. The value must be a bare origin without a path, query, or credentials; an empty or invalid value fails before either smoke starts.

Each remote run opens three visitor sessions (Alice, Bob, and a second Alice for the isolation checks). The server holds a session until its inactivity TTL elapses and the HTTP surface exposes no logout, so several runs started within one TTL window can reach `PLAYGROUND_MAX_VISITOR_SESSIONS` (default 10) and receive a 503; the effective session cap and TTL depend on the deployed instance's configuration. No visitor database is provisioned.

## Concurrency measurement at 100 sessions

`npm run load` opens the requested number of independent sessions, pins each one to a replica as session affinity would, and runs the agreed mix: login, agent and credential, scoped query, direct SQL, raw-bytes, audit, reset and audit verification. It records client-side p50/p95/p99 per route and per replica, the `/metrics` occupancy and pool connections of each replica, container CPU (cgroup delta over the run) and memory at the end of the run when container names are supplied, and every unexpected status or network error. The run fails if any session does not complete its flow.

The load override starts four replicas on host ports 3101-3104 against the same PostgreSQL, with a global cap of 120 and a local cap of 25 per replica. It raises the per-origin new-session limit because the whole run arrives from one host:

```bash
docker compose -p agents-playground-load \
  -f docker-compose.yml -f docker-compose.load.yml up -d --build

npm run load -- \
  --replicas http://127.0.0.1:3101,http://127.0.0.1:3102,http://127.0.0.1:3103,http://127.0.0.1:3104 \
  --sessions 100 --max-local 25 --cap-probe \
  --docker-project agents-playground-load

docker compose -p agents-playground-load \
  -f docker-compose.yml -f docker-compose.load.yml down --volumes
```

Set the same replica URLs for a cluster-internal run and list the containers with `--docker-containers` when their names do not follow the Compose pattern. `--cap-probe` fills the first replica to its local cap when it has room (otherwise it uses the cap the replica already reached), sends one more login, and records a verdict. It requires `503 VisitorSessionCapacityError`, the `reason="local-capacity"` rejection counter to rise while `reason="capacity"` stays flat, and no change in the global session count, which proves the rejection came from the replica cap and created no row. A short run over a fresh stack, `--sessions 8 --max-local 25 --cap-probe`, also records that another replica with local headroom still admits. The 100-session run leaves every replica at its cap, so that claim is not measured and the probe verdict is `partial` rather than `pass`.

The report is written to `test-results/playground-load-<timestamp>/report.json` and `report.md`. The probe verdict is `pass`, `fail` or `partial`: it is `partial` when a claim could not be measured, for example when every replica is already at its cap and the cross-replica admission cannot be exercised. The process exits nonzero on `fail`, on any recorded error, or when the cap was exceeded; a `partial` verdict alone does not fail the run. The report validates the harness and the local cap under a short burst. It does not size pods or set a sustained-capacity number: the committed default of 25 per replica is the planning hypothesis for four replicas at 100 sessions, and pod sizing, affinity and the integrated sustained run are closed in the separate deployment and capacity work. Sessions stay alive until their TTL, so reset the stack between runs or leave headroom under the global cap. Container CPU is the cgroup delta over the run and is expressed relative to one core. Memory is the anonymous memory from `memory.stat` read before the run and again after it, and the report keeps the higher of the two readings, so it is an approximation rather than a steady-state or continuous peak; it excludes page cache and shows the container limit when one exists. The harness targets local or internal endpoints: in `public` mode the HTTP boundary requires the `Host`, `Origin` and `X-Forwarded-Proto` values the ingress supplies, which the harness does not send. A recorded local Compose run at 100 sessions with 25 per replica is in [reports/playground-load.md](reports/playground-load.md); it validates the harness and the cap, not cluster capacity.

## Removing pre-cutover visitor databases

Releases before the shared-fixture cutover created one `agents_playground_visitor_*` database per login. The current server never creates or drops them. Inspect the leftovers with the administrative connection, then drop only the databases that pass the ownership, marker and idle-connection checks:

```bash
DATABASE_URL=<administrative-url> npm run cleanup:visitor-databases           # dry run
DATABASE_URL=<administrative-url> npm run cleanup:visitor-databases -- --apply
```

The script refuses any candidate whose name does not match, is a template, is owned by another role, lost the Playground ownership marker, or still has open connections. It is idempotent.

## Shared-row SQL isolation proof

This bounded, non-serving proof builds the canonical Playground image from the current checkout by default and reuses its native SQLite runtime proof. It does not duplicate that image packaging or runtime lifecycle implementation. It does not change the current serving path, SQL routes or canonical migrations.

From `demo/playground`, with Docker and host Node.js 22+ available:

```bash
npm run proof:sandbox-isolation
```

To reuse an already-built compatible image instead of rebuilding, run `npm run proof:sandbox-isolation -- --image <image-reference>`. The image must supply `scripts/sqlite-runtime-proof/runtime.mjs`, the real linked SDK and native SQLite under Node 22 as the non-root runtime user. An incompatible image fails the proof instead of substituting host storage. The runner records source revision/working-tree state, local lockfile hash, build selection, immutable image identity, runtime-module hash and hashes of the isolation modules mounted read-only. With `--image`, local source provenance describes the runner checkout, not a claim that the selected image was built from it.

The runner creates a fresh private PostgreSQL 16 instance with no published ports, a common encrypted fixture, and two private mutable sandboxes with identical local IDs. It exercises real protected SDK allow/deny behavior, private SQLite audit, the existing raw SQL parser, direct database hostile-SQL probes, scoped reset and raw-bytes comparison. Generated `report.json` and `report.md` are written below `test-results/sandbox-isolation-proof/`; `--output <directory>` selects another destination. The recorded run is preserved in `reports/sandbox-isolation-proof.json`.

The selected context is HMAC-signed by a separate trusted control role and bound to sandbox, backend PID, transaction ID and login role. Visitor SQL cannot read the signing key or invoke signing/reset/control functions. Role-specific non-owner/non-BYPASSRLS pools use one connection each to prove physical reuse across success, SQL/SDK rejection and transaction failure. Each executor pins its client through `BEGIN`, context installation and `COMMIT`/`ROLLBACK`, then runs `DISCARD ALL` before release; failed rollback or sanitation discards the client. Neither runtime owns these process pools.

RLS applies both `USING` and `WITH CHECK`; raw writes are column-granted without `sandbox_id`, and an immutable-owner trigger provides an additional boundary. A separate control-only, non-login/non-owner probe exercises a real rejected cross-sandbox INSERT and a successful own-sandbox INSERT without expanding visitor grants. Reset uses sandbox-scoped DELETE/reseed, never shared-table TRUNCATE. Raw-bytes reads private plaintext through the raw role and the common ciphertext through the protected role.

Limitations: the control role and server-side sandbox selection are trusted; this is not an authenticated HTTP path or a production multitenancy API. Ordinary PostgreSQL system metadata is not claimed hidden. Runtime lifecycle/audit limitations from the consumed runtime proof remain applicable, including serialized audit operations. Lease/generation fencing, routing, concurrent reset/janitor exclusion and capacity acceptance are not implemented or approved here; later fencing must compose within the pinned transaction, not rely on a pre-execution check. Any boundary bypass or failed mandatory check returns a failed gate.

Primary references: [PostgreSQL row security](https://www.postgresql.org/docs/16/ddl-rowsecurity.html) and [node-postgres transactions](https://node-postgres.com/features/transactions).

## Browser smoke tests

Start the Playground with the Docker Compose setup in Quick start and leave it running, then from `demo/playground`:

```bash
npm run test:e2e
```

## Local SQLite runtime feasibility proof

Requires Node.js 22 or newer on the host, Docker Engine, and access to the image/package registries during the build. From `demo/playground`:

```bash
npm run proof:sqlite-runtime
```

The command builds the canonical Playground image, starts a disposable PostgreSQL 16 instance on a private internal Docker network, initializes the canonical migrations and two encrypted sample rows, and runs the real SDK as the image's non-root Node 22 user. It publishes no ports and does not start the HTTP server. Its generated credentials are separate from the usual demo configuration. Normal completion, failure, SIGINT and SIGTERM remove its own containers, anonymous database volume and network; the built image remains available for inspection. A forcibly killed host organizer cannot execute cleanup.

Two visitors use independent SQLite `:memory:` stores while borrowing process-owned PostgreSQL pools (query maximum 2, raw maximum 1, connection timeout 3 seconds, statement timeout 5 seconds). The query role can read only the protected rows and encryption metadata, and the raw role only the plaintext control table. Visitor identity, signed audit and revocation operations cannot read or write the PostgreSQL control tables. The common encrypted fixture uses one generated master key with separately owned per-runtime buffers; this proves storage isolation, not distinct visitor cryptographic keys or SQL row tenancy.

The proof exercises real local DID owners, signed credentials and presentations, encrypted allowed reads, same-SQL denied/broad-credential controls, a wrong-visitor credential, revocation, independent audit storage, signature corruption and complete audit chains. It then drains and disposes A, checks that retained SQLite handles reject access, and executes another full query/audit operation through B. No external human-login flow is exercised.

The default workload is 20 warmup cycles and 200 measured cycles. Each cycle creates one fresh runtime, agent and two credentials, performs allow/deny/broad/revoke/reject operations, checks four audit signatures and the chain, and disposes the runtime using the same process pools. RSS, heap/external/ArrayBuffer memory, file descriptors, active-resource counts, pool counters and runtime accounting are sampled after warmup and every 25 measured cycles. Memory deltas and regression slopes are observations, not a capacity benchmark or a universal leak threshold.

A separate worker holds two live visitors and is terminated with SIGKILL. The host verifies exit 137 without OOM, observes PostgreSQL disconnection, and starts a new worker against the same database. The new stores must contain no previous agents, audit or revocations; fresh agents must still query successfully. Protected PostgreSQL data must remain unchanged and its identity/audit/revocation/session/context tables empty.

```bash
# Short diagnostic execution; it is not the default measured workload.
npm run proof:sqlite-runtime -- --cycles 5 --warmup 2

# Reuse an image already built by this command; rebuild after changing source.
npm run proof:sqlite-runtime -- --image <existing-image-reference> --cycles 200 --warmup 20
```

The output directory defaults to `test-results/sqlite-runtime-proof/<run-id>/`; override it with `--output <directory>`. `report.json` contains the image ID/digests, source revision/dirty state, lock checksum, actual runtime/driver versions, limits, checks, measurements, cleanup and per-criterion results. `report.md` is the readable summary. Failure, timeout, missing output, an incomplete restart or failed cleanup returns a nonzero status and cannot approve migration. Raw credential values and worker error messages are not exported. An existing-image run records the selected image separately from the host source state.

### Interpretation and required limitations

- The proof wrapper controls admission and drains tracked work. `AgentScope.close()` does not close caller-supplied storage/pools or itself guard its SQL query method; the proof explicitly characterizes retained SDK query/signer handles before closing SQLite.
- The observed caller-owned key buffers are overwritten. Opaque signers, imported-key caches, loaded column keys, immutable strings and all process-memory copies are not demonstrated erased. Hard worker termination does not run graceful cleanup or demonstrate zeroization.
- SDK `verifyRecord()` verifies the JWT signature and compares the signed payload with the supplied record's covered fields. The proof requires rejection of a record whose `rowCount` was changed without replacing its signature, also compares covered payload fields independently, and validates the complete chain. For the query/rejection records exercised here, some fields remain unsigned and chain validation cannot prove absence of deleted rows. Public DID signatures are intentionally verifiable by another visitor; store isolation is a different property.
- Queries within a runtime are serialized and their audit timestamps separated. Concurrent same-millisecond chain-head ordering is not validated by this workload.
- Session non-recovery means the restarted runtime has no old local state. It does not mean that every previously issued credential has become cryptographically invalid.

See [recorded local evidence](reports/sqlite-runtime-proof.md). The result is a feasibility assessment, not approval of migration, hostile-SQL isolation, multi-worker routing or 100/1000-user capacity.

## Worker ownership, draining and fencing proof

This bounded, non-serving proof is the initial gate for the scalability composition on top of the recorded SQLite runtime and SQL isolation proofs. It does not change the current serving path, SQL routes or migrations, and it does not claim production migration, capacity, high availability or durable-session behavior.

From `demo/playground`, with Node.js 22+ on the host and Docker available:

```bash
npm run proof:worker-routing-fencing
```

To reuse an already-built compatible image instead of rebuilding, run `npm run proof:worker-routing-fencing -- --image <image-reference>`. The command builds the canonical Playground image, starts a fresh private PostgreSQL 16 instance and a private internal Docker network with no published ports, runs the catalog fixture, and starts two workers plus one driver. Generated `report.json` and `report.md` are written below `test-results/worker-routing-fencing-proof/`; `--output <directory>` selects another destination.

The two workers each run the real in-memory SDK runtime for their own sessions and share one PostgreSQL data plane. A catalog enforces one live session per sandbox (partial unique index), with an owner, a generation, a lease deadline and a per-sandbox advisory lock. Fenced mutations open a transaction, verify the worker's cached ownership belief against the catalog at the transaction boundary, apply the change, re-verify and commit. The public port strips internal headers; the internal port requires a per-worker HMAC, hop-limit-1, a deadline window and a catalog re-resolve of the destination.

The driver injects the faults: a dead owner (retire + janitor reap), a catalog outage (PostgreSQL stop over the mounted Docker socket), stale-generation and in-flight mutations, a cross-worker transfer, and forged internal hops. It asserts the routing matrix, drain/retire admission, fencing and stale-owner safety, and emits exactly one result record. The in-proof HMAC is test scaffolding, not production workload identity: the recorded report states the mTLS/SPIFFE requirement and does not claim gateway-only header policy is sufficient.

See [recorded local evidence](reports/worker-routing-fencing-proof.md). The recorded run passes all 147 driver checks and both worker evidence contracts, and cites the merged 887 SQLite runtime and 888 SQL isolation reports as the prerequisite inputs to the combined initial gate.

## Frontend styles

Tailwind CSS 4 scans the utility classes in `public/index.html` and the JavaScript renderers to generate `public/styles.css`. The single CSS entry, `styles/tailwind.css`, contains the design tokens, the existing 520/800px breakpoints, and the minimal reset. Preflight is omitted to preserve browser defaults. The generated CSS is ignored by Git; `npm start` and `npm test` rebuild it automatically, and Docker compiles it before pruning development dependencies.

For CSS changes while the local server is running, use a second terminal in `demo/playground`:

```bash
npm run dev:css
```

Use `npm run build:css` for a one-off production CSS build.

## What to try in the UI

1. **Authenticate** as alice (head trader, unrestricted ceiling) or bob (junior, ceiling `[instrument, side, quantity, status]` assigned server-side, as it would come from IdP groups in production).
2. **Create agent**: it receives a `did:key:…` DID and a private key encrypted with the master key.
3. **Issue credential** checking columns. As **bob**, checking `price` returns `ScopeExceedsCeilingError`.
4. **Supervisor→worker delegation**: issue a credential as alice and delegate to the worker a subset that is equal to or more restricted than it. The UI selects only the plain columns by default; the chain cannot widen the scope.
5. **SQL console**: `SELECT *`, `DELETE` and hidden mutations in CTEs are rejected before execution.
6. **Audit record**: the access comparison shows whether the query or policy rejection has a saved audit record.

## Structure

```text
scripts/check-linked-agents-build.mjs  # linked package preflight
scripts/check-docker-context.mjs       # opt-in Docker context filtering check
scripts/setup-db.mjs                   # canonical migrations + seed + encryption
scripts/compose-smoke.mjs              # disposable Compose end-to-end check
scripts/load-harness.mjs               # 100-session concurrency harness
scripts/load-harness-report.mjs        # harness report assembly and Markdown rendering
scripts/load-harness-checks.mjs        # pure cap-probe, cap and audit verdict logic
scripts/smoke-dispatch.mjs             # test:compose entry; local Compose or deployed origin
scripts/remote-smoke.mjs               # HTTP-only smoke for a deployed origin
scripts/remote-smoke-client.mjs        # HTTP client shared by the remote smoke
scripts/sqlite-runtime-proof.mjs       # local real-image SQLite feasibility organizer
scripts/sqlite-runtime-proof/          # fixture, SDK scenarios, lifecycle and reporting
scripts/worker-routing-fencing-proof.mjs # local real-image routing/drain/fencing organizer
scripts/worker-routing-fencing-proof/    # catalog, fenced executor, router, driver
src/server.mjs                         # server bootstrap and lifecycle
src/visitor-http.mjs                   # node:http API, signed cookie resolution and route metrics
src/visitor-session-cookie.mjs         # HMAC cookie issue and verify policy
src/visitor-session-store.mjs          # global admission, expiry and per-origin rate limit
src/visitor-session-janitor.mjs        # bounded periodic expiration sweep
src/playground-metrics.mjs             # Prometheus text registry
src/visitor-session-registry.mjs       # per-replica SDK runtimes
src/visitor-local-capacity.mjs         # per-replica cap over runtimes and in-flight logins
src/routes-sim.mjs                     # simulator endpoints over the shared pools
public/                                # framework-free frontend
styles/tailwind.css                     # theme, breakpoints, and minimal reset
test/                                  # playground integration contracts
e2e/                                   # browser smoke tests (Playwright)
```
