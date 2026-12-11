# zerovault

Zero-Trust data vault with a tamper-evident audit log and an active SIEM, built on PostgreSQL 16.
See [PROJECT_SPEC.md](PROJECT_SPEC.md) for the full design. **Current status: phase F1 (foundation).**

## Setup

Requirements: Docker (with Compose), Python 3.11+, make.

```bash
make up     # copies .env.example to .env if missing, starts PostgreSQL 16 on 127.0.0.1:5432
make test   # creates .venv, installs test deps, runs the role/privilege tests
make down   # stops the database AND deletes its volume (init scripts run again on next `make up`)
```

Init scripts in `database/init/` run once, on the first start of an empty data volume.
Role passwords are development-only values hardcoded in `01_roles_and_extensions.sql`
(they must match `.env.example`).

## What F1 contains

- Roles: `vault_owner` (owns all objects, no login), `vault_app_role`, `siem_worker_role`, `auditor_ro_role`
- Schema, monthly-partitioned `audit_logs`, `create_audit_partitions()`, indexes
- Least-privilege grants, verified by `tests/test_grants.py`

RLS, hash-chain triggers and the application come in later phases.
