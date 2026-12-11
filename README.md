# zerovault

Zero-Trust data vault with a tamper-evident audit log and an active SIEM, built on PostgreSQL 16 and FastAPI.
See [PROJECT_SPEC.md](PROJECT_SPEC.md) for the full design. **Current status: phase F3 (envelope encryption, KEK rotation & Vault CRUD).**

## Setup

Requirements: Docker (with Compose), Python 3.11+, make.

```bash
make up     # copies .env.example to .env if missing, starts PostgreSQL 16 (127.0.0.1:5432) and FastAPI (127.0.0.1:8000)
make test   # creates .venv, installs deps, runs grant, RLS isolation, auth, crypto, and CRUD test suites
make down   # stops services AND deletes the DB volume (init scripts run again on next `make up`)
```

Init scripts in `database/init/` run once, on the first start of an empty data volume.
Role passwords and `.env.example` KEKs are **development-only** values; never reuse them in production.

### Key Rotation (KEK v1 → v2)

```bash
PYTHONPATH=backend .venv/bin/python -m app.cli.rotate_kek --from 1 --to 2
```

Runs as `vault_kms_role` in single-transaction batches (`FOR UPDATE SKIP LOCKED`), re-wrapping only `wrapped_dek`, `dek_nonce`, and `key_version` without reading or re-encrypting `ciphertext`.

### Operational Note: Reverse Proxy & Client IP

By design, `authenticate_principal` reads the direct socket peer address (`request.client.host`) and **ignores** unverified `X-Forwarded-For` headers so attackers cannot spoof headers to bypass `blocked_ips`.
If you deploy the API behind a reverse proxy or load balancer, you **must** configure trusted-proxy forwarding (e.g. Uvicorn `--proxy-headers --forwarded-allow-ips=<proxy_ip>`); otherwise every request will appear to originate from the proxy's IP and a single IP block will affect all users behind that proxy.

## Implemented Phases

### F1 — Foundation
- Roles: `vault_owner` (`NOLOGIN`, `NOBYPASSRLS`), `vault_app_role`, `siem_worker_role`, `auditor_ro_role`, `vault_kms_role`
- Dedicated `extensions` schema for `pgcrypto` (usable only by `vault_owner`)
- Core schema, monthly-partitioned `audit_logs`, `SECURITY DEFINER` `create_audit_partitions()`, analytical/BRIN/partial indexes
- Least-privilege grants verified by `tests/test_grants.py`

### F2 — Tenant Isolation & API Key Authentication
- `ENABLE` + `FORCE ROW LEVEL SECURITY` on `organizations`, `users`, `api_keys`, `vault_secrets`, `audit_logs`, and `security_alerts`
- Default-deny tenant helper `app_current_tenant()` and `SECURITY DEFINER` pre-tenant key lookup `lookup_api_key(prefix)`
- Explicit SIEM, Auditor, and KMS RLS policies (`NOBYPASSRLS` across all roles)
- FastAPI service (`psycopg_pool.AsyncConnectionPool` as `vault_app_role`, no ORM), parameterized `tenant_transaction(tenant_id)`, `zt_<prefix8>_<secret>` API key auth (`hmac.compare_digest`), IP blocklist check (`403`), opaque `401` errors, `require_role()`, `GET /health`, `GET /v1/whoami`

### F3 — Envelope Encryption, KEK Rotation & Vault CRUD
- AES-256-GCM envelope encryption (`backend/app/core/crypto.py`): random 32-byte DEK + 12-byte nonces per write, 16-byte `auth_tag` split from `ciphertext`
- Domain-separated fixed binary AADs:
  - Data AAD: `tenant_id (16B) || secret_id (16B)`
  - DEK wrap AAD: `tenant_id (16B) || secret_id (16B) || uint32_be(kek_version)`
- `KeyProvider` / `LocalKeyProvider` with fail-fast startup validation (`VAULT_KEK_V<N>`, `VAULT_KEK_CURRENT_VERSION`)
- Dedicated `vault_kms_role` with column-level `SELECT`/`UPDATE` on DEK-wrapping columns only + `backend/app/cli/rotate_kek.py`
- Encrypted `/v1/secrets` CRUD (`POST`, `GET`, `GET /{id}`, `PUT /{id}`, `DELETE /{id}`) with strict Pydantic v2 validation (`extra="forbid"`, 64 KB cap, `limit <= 100`) and tamper-safe `500 "Integrity check failed"` responses, verified by `tests/test_crypto.py`

Hash-chain triggers (F4), external anchoring (F5), and the SIEM worker (F6) come in subsequent phases.
