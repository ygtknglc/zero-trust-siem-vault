# zerovault

Zero-Trust data vault with a tamper-evident audit log and an active SIEM, built on PostgreSQL 16 and FastAPI.
See [PROJECT_SPEC.md](PROJECT_SPEC.md) for the full design. **Current status: phase F4 (tamper-evident per-tenant SHA-256 audit hash chain).**

## Setup

Requirements: Docker (with Compose), Python 3.11+, make.

```bash
make up     # copies .env.example to .env if missing, starts PostgreSQL 16 (127.0.0.1:5432) and FastAPI (127.0.0.1:8000)
make test   # creates .venv, installs deps, runs grant, RLS, auth, crypto, hash-chain, and concurrency tests
make down   # stops services AND deletes the DB volume (init scripts run again on next `make up`)
```

Init scripts in `database/init/` run once, on the first start of an empty data volume.
Role passwords and `.env.example` KEKs are **development-only** values; never reuse them in production.

### Key Rotation Procedure (KEK v1 → v2)

Follow these 4 steps in order to rotate KEKs safely without downtime or data loss:

1. **Add the new KEK** (`VAULT_KEK_V2=<base64-32-bytes>`) to `.env` while keeping `VAULT_KEK_V1` present.
2. **Switch the active version** (`VAULT_KEK_CURRENT_VERSION=2`) and restart the API (`docker compose up -d api`) so all new writes use `v2` while existing `v1` rows remain readable.
3. **Run the batch rotation tool** as `vault_kms_role`:
   ```bash
   PYTHONPATH=backend .venv/bin/python -m app.cli.rotate_kek --from 1 --to 2
   ```
   The tool retries transiently locked rows (`SKIP LOCKED`), isolates any `InvalidTag` failures by ID, and returns a **non-zero exit code** if even a single row still uses `v1`.
4. **Retire the old KEK** (`VAULT_KEK_V1`) from `.env` and restart the API **only after** `rotate_kek` exits with code `0` (`0` remaining `v1` rows).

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
- Domain-separated fixed binary AADs (`tenant_id || secret_id` for data; `tenant_id || secret_id || uint32_be(kek_version)` for DEK wrapping)
- `KeyProvider` / `LocalKeyProvider` with fail-fast startup validation (`env_file: .env` in Docker Compose)
- Dedicated `vault_kms_role` with column-level `SELECT`/`UPDATE` on DEK-wrapping columns only + resilient `backend/app/cli/rotate_kek.py`
- Encrypted `/v1/secrets` CRUD with strict Pydantic v2 validation and tamper-safe `500 "Integrity check failed"` responses, verified by `tests/test_crypto.py`

### F4 — Per-Tenant SHA-256 Audit Hash Chain
- `04_hash_chain_triggers.sql`: `SECURITY DEFINER` `BEFORE INSERT` trigger locking `chain_head` (`SELECT ... FOR UPDATE`) per `chain_id` (`tenant_id` or `SYSTEM_CHAIN_ID`), preserving `created_at` for partition routing while unconditionally overwriting `chain_id`, `chain_seq`, `prev_hash`, and `curr_hash`
- Collision-free length-prefixed UTF-8 canonical serialization (`<byte_len>:<value>` / `-` for `NULL`) matched bit-for-bit in `backend/app/siem/chain_hash.py`
- Column-level `INSERT` grant on `audit_logs` for `vault_app_role` + `AFTER INSERT FOR EACH STATEMENT` `pg_notify('audit_events', '')`
- `SECURITY DEFINER` `log_auth_failure()` (scoped to `tenant_id IS NULL AND action_type = 'AUTH_FAIL'`) and `secret_exists()` for cross-tenant BOLA detection
- `X-Request-ID` correlation middleware, atomic in-transaction `READ`/`WRITE`/`DELETE` logging (at transaction end), and independent committed transactions for `AUTH_FAIL`, `POLICY_VIOLATION` (`403`/`404` BOLA), and `ADMIN` (`integrity:<secret_id>`) events
- Verified by `tests/test_hash_chain.py` and `tests/test_hash_chain_concurrency.py` (20 parallel connections / 1000 inserts)

External Ed25519 anchoring + 6-point verifier (F5) and the active SIEM worker (F6) come in subsequent phases.
