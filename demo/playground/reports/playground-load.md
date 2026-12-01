# Playground load harness

Recorded local Docker Compose run: four replicas on one host, shared PostgreSQL, 25 sessions per replica.
It validates the harness, the request mix and the local cap. It is not a cluster capacity approval and does
not set production pod resources. CPU is the cgroup delta over the run, relative to one core. Memory is the
anonymous memory from memory.stat read before and after the run, taking the higher reading; it excludes page
cache. The probe verdict is partial because every replica was at its cap, so the
cross-replica admission claim could not be measured; every other claim passed.

- Sessions: 100
- Replicas: 4
- Run duration: 637 ms
- Wall clock: 976 ms
- Completed sessions: 100/100
- Errors: 0

## Latency (ms)

| Route | Count | p50 | p95 | p99 | Max |
|---|---|---|---|---|---|
| login | 100 | 258.4 | 276 | 300.9 | 305 |
| agent-create | 100 | 21.8 | 31.2 | 56 | 67.7 |
| credential | 100 | 20.3 | 52 | 77.7 | 78.9 |
| query | 100 | 116.8 | 202.5 | 208.5 | 210.1 |
| direct-sql | 100 | 114.4 | 176.2 | 185.9 | 186.2 |
| raw-bytes | 100 | 5.6 | 22.4 | 27.1 | 28.6 |
| audit | 100 | 3.5 | 15.5 | 30.1 | 30.1 |
| reset | 100 | 7.2 | 27.6 | 44.5 | 49 |
| audit-verify | 100 | 7.1 | 19.9 | 29.3 | 35.8 |

## Replicas

| Replica | Assigned | Local | Capacity | CPU % (run avg) | Memory peak anon (2 samples) | Memory limit | Connections (shared/direct/control) |
|---|---|---|---|---|---|---|---|
| http://127.0.0.1:3101 | 25 | 25 | 25 | 139.75 | 204505088 | n/a | 10/2/4 |
| http://127.0.0.1:3102 | 25 | 25 | 25 | 142.63 | 186351616 | n/a | 10/2/4 |
| http://127.0.0.1:3103 | 25 | 25 | 25 | 150.05 | 211288064 | n/a | 10/2/4 |
| http://127.0.0.1:3104 | 25 | 25 | 25 | 151.52 | 205303808 | n/a | 10/2/4 |

## Latency per replica (ms)

| Replica | Route | Count | p50 | p95 | p99 |
|---|---|---|---|---|---|
| http://127.0.0.1:3101 | login | 25 | 251.1 | 253.3 | 300.9 |
| http://127.0.0.1:3101 | agent-create | 25 | 23.6 | 31.2 | 38.1 |
| http://127.0.0.1:3101 | credential | 25 | 28.6 | 38.4 | 44.4 |
| http://127.0.0.1:3101 | query | 25 | 65 | 110.4 | 137.5 |
| http://127.0.0.1:3101 | direct-sql | 25 | 135.6 | 185.9 | 186.2 |
| http://127.0.0.1:3101 | raw-bytes | 25 | 14.3 | 22.4 | 28.6 |
| http://127.0.0.1:3101 | audit | 25 | 10.2 | 30.1 | 30.1 |
| http://127.0.0.1:3101 | reset | 25 | 14.8 | 44.5 | 49 |
| http://127.0.0.1:3101 | audit-verify | 25 | 9.8 | 29.3 | 35.8 |
| http://127.0.0.1:3102 | login | 25 | 250.9 | 253.3 | 284.6 |
| http://127.0.0.1:3102 | agent-create | 25 | 21 | 24.1 | 48.7 |
| http://127.0.0.1:3102 | credential | 25 | 19 | 26.2 | 52.1 |
| http://127.0.0.1:3102 | query | 25 | 116.2 | 204.9 | 210.1 |
| http://127.0.0.1:3102 | direct-sql | 25 | 138.5 | 161 | 164.3 |
| http://127.0.0.1:3102 | raw-bytes | 25 | 8 | 26 | 27.1 |
| http://127.0.0.1:3102 | audit | 25 | 3.6 | 12.1 | 15.5 |
| http://127.0.0.1:3102 | reset | 25 | 10.3 | 20.1 | 21.6 |
| http://127.0.0.1:3102 | audit-verify | 25 | 8.5 | 15.3 | 20.1 |
| http://127.0.0.1:3103 | login | 25 | 272.6 | 276 | 305 |
| http://127.0.0.1:3103 | agent-create | 25 | 21.7 | 24.8 | 67.7 |
| http://127.0.0.1:3103 | credential | 25 | 20.5 | 64.1 | 77.7 |
| http://127.0.0.1:3103 | query | 25 | 178.6 | 203.4 | 208.5 |
| http://127.0.0.1:3103 | direct-sql | 25 | 90 | 121.7 | 126 |
| http://127.0.0.1:3103 | raw-bytes | 25 | 3.8 | 8.6 | 9.6 |
| http://127.0.0.1:3103 | audit | 25 | 2.4 | 4.9 | 6.6 |
| http://127.0.0.1:3103 | reset | 25 | 6.1 | 9.9 | 11.1 |
| http://127.0.0.1:3103 | audit-verify | 25 | 5.9 | 10.6 | 11.3 |
| http://127.0.0.1:3104 | login | 25 | 261.9 | 266.1 | 296.2 |
| http://127.0.0.1:3104 | agent-create | 25 | 24.3 | 31.2 | 56 |
| http://127.0.0.1:3104 | credential | 25 | 25.1 | 54.2 | 78.9 |
| http://127.0.0.1:3104 | query | 25 | 142.7 | 196.5 | 197.3 |
| http://127.0.0.1:3104 | direct-sql | 25 | 101.7 | 144.2 | 147.8 |
| http://127.0.0.1:3104 | raw-bytes | 25 | 4.9 | 13.3 | 15.4 |
| http://127.0.0.1:3104 | audit | 25 | 3.5 | 5.4 | 5.8 |
| http://127.0.0.1:3104 | reset | 25 | 6.6 | 13.1 | 14.4 |
| http://127.0.0.1:3104 | audit-verify | 25 | 6.8 | 13 | 13.1 |

## Local cap

- Cap respected: true

## Local cap probe

- Replica: http://127.0.0.1:3101
- Capacity / local sessions after: 25 / 25
- Filled by probe: 0 (replica was already at its cap)
- Rejected: 503 VisitorSessionCapacityError
- Global rows before/after: 100/100
- Other replica admitted a login: not measured
- Claims:
  - rejectedWithCapacityError: pass
  - rejectionFromLocalCap: pass
  - noSessionRow: pass
  - replicaAtLocalCap: pass
  - fillCompleted: pass
  - otherReplicaAdmits: not-measured
- Verdict: partial
