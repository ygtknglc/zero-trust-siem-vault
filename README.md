# zerovault

Zero-Trust data vault with a tamper-evident audit log and an active SIEM, built on PostgreSQL 16 and FastAPI.
See [PROJECT_SPEC.md](PROJECT_SPEC.md) for the full design. **Current status: phase F2 (isolation & authentication).**

## Setup

Requirements: Docker (with Compose), Python 3.11+, make.

```bash
make up     # copies .env.example to .env if missing, starts PostgreSQL 16 (127.0.0.1:5432) and FastAPI (127.0.0.1:8000)
make test   # creates .venv, installs deps, runs the grant, RLS isolation, and auth test suites
make down   # stops services AND deletes the DB volume (init scripts run again on next `make up`)
```

Init scripts in `database/init/` run once, on the first start of an empty data volume.
Role passwords are development-only values hardcoded in `01_roles_and_extensions.sql`
(they must match `.env.example`).

## Implemented Phases

### F1 — Foundation
- Roles: `vault_owner` (owns all objects, `NOLOGIN`, `NOBYPASSRLS`), `vault_app_role`, `siem_worker_role`, `auditor_ro_role`
- Dedicated `extensions` schema for `pgcrypto` (usable only by `vault_owner`)
- Core schema, monthly-partitioned `audit_logs`, `SECURITY DEFINER` `create_audit_partitions()`, analytical/BRIN/partial indexes
- Least-privilege grants verified by `tests/test_grants.py`

### F2 — Tenant Isolation & API Key Authentication
- `ENABLE` + `FORCE ROW LEVEL SECURITY` on `organizations`, `users`, `api_keys`, `vault_secrets`, and `audit_logs`
- Default-deny tenant helper `app_current_tenant()` and `SECURITY DEFINER` pre-tenant key lookup `lookup_api_key(prefix)`
- Explicit SIEM policies (`SELECT` across tenants, `UPDATE` on `users`/`api_keys` for revocation, zero visibility into `vault_secrets`) and auditor read policy
- FastAPI skeleton (`backend/app/`) using `psycopg_pool.AsyncConnectionPool` as `vault_app_role` (no ORM)
- Parameterized `tenant_transaction(tenant_id)` (`set_config('app.current_tenant_id', %s, true)`) with transaction-scoped cleanup
- `zt_<prefix8>_<secret>` API key generation, constant-time SHA-256 verification (`hmac.compare_digest`), IP blocklist check (`403`), opaque `401` errors, `require_role()`, `GET /health`, and `GET /v1/whoami`
- Verified against real PostgreSQL 16 in `tests/test_rls_isolation.py`

Envelope encryption + Vault CRUD (F3), hash-chain triggers (F4), external anchoring (F5), and the SIEM worker (F6) come in subsequent phases.
