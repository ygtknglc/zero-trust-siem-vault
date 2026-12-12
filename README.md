# zerovault

Zero-Trust data vault with a tamper-evident audit log, external Ed25519 anchoring, and an active SIEM, built on PostgreSQL 16 and FastAPI.
See [PROJECT_SPEC.md](PROJECT_SPEC.md) for the full design. **Current status: phase F5 (external Ed25519 anchoring & 7-point chain verifier).**

## Setup

Requirements: Docker (with Compose), Python 3.11+, make.

```bash
make up     # copies .env.example to .env if missing, starts PostgreSQL 16, FastAPI, and SIEM runner
make test   # creates .venv, installs deps, runs all F1–F5 test suites
make down   # stops services AND deletes DB + anchor volumes (clean slate on next `make up`)
```

Init scripts in `database/init/` run once, on the first start of an empty data volume.
Role passwords, KEKs, and Ed25519 anchor keys in `.env.example` are **development-only** values; never reuse them in production.

### Anchoring & Verification CLI

```bash
# Snapshot & Ed25519-sign updated chain heads into anchors/anchors.jsonl
PYTHONPATH=backend .venv/bin/python -m app.siem.anchor --once

# Incremental verification (starts from latest verified external anchor per chain)
PYTHONPATH=backend .venv/bin/python -m app.siem.verifier

# Full verification from genesis (chain_seq = 1)
PYTHONPATH=backend .venv/bin/python -m app.siem.verifier --full
```

### Key Rotation Procedure (KEK v1 → v2)

1. **Add the new KEK** (`VAULT_KEK_V2=<base64-32-bytes>`) to `.env` while keeping `VAULT_KEK_V1` present.
2. **Switch the active version** (`VAULT_KEK_CURRENT_VERSION=2`) and restart the API (`docker compose up -d api`) so all new writes use `v2` while existing `v1` rows remain readable.
3. **Run the batch rotation tool** as `vault_kms_role`:
   ```bash
   PYTHONPATH=backend .venv/bin/python -m app.cli.rotate_kek --from 1 --to 2
   ```
   The tool retries transiently locked rows (`SKIP LOCKED`), isolates any `InvalidTag` failures by ID, and returns a **non-zero exit code** if even a single row still uses `v1`.
4. **Retire the old KEK** (`VAULT_KEK_V1`) from `.env` and restart the API **only after** `rotate_kek` exits with code `0` (`0` remaining `v1` rows).

## Why a Hash Chain Alone Is Not Enough (Neden hash zinciri tek başına yetmez?)

An in-database SHA-256 hash chain stops unprivileged roles (`vault_app_role`), which have neither `UPDATE`/`DELETE` grants nor access to `chain_head`. However, **a Rogue DBA or compromised PostgreSQL superuser controls the entire database**:

1. They can temporarily `ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_logs_hash_chain`,
2. Delete an incriminating row in the middle of a chain, renumber subsequent `chain_seq` values to close the gap, and **recompute every subsequent `prev_hash` and `curr_hash`** using the public SHA-256 formula, or simply delete the last `K` rows (tail truncation),
3. Update `chain_head` to match the forged tail and re-enable the trigger.

To an in-database verifier, the forged chain is **mathematically self-consistent**: `chain_seq` starts at `1` with no gaps, every `prev_hash` matches the prior row, and every `curr_hash` matches its row payload.

**External Ed25519 Anchoring closes this gap:**
- Every `ANCHOR_INTERVAL_SECONDS`, `siem` snapshots `(chain_id, chain_seq, curr_hash)` and signs it with `ANCHOR_SIGNING_KEY`, which exists **exclusively in the `siem` container** (never in `db` or `api`).
- Signed records are hash-chained to each other via `prev_anchor_hash` (SHA-256 of the previous JSONL line) and `fsync`-appended to `anchors.jsonl` on an isolated Docker volume that `db` and `api` do not mount.
- When the Rogue DBA recomputes the chain or truncates its tail, `verifier.py` compares the database against the verified external Ed25519 anchors (Checks 4 & 5) and raises a `CRITICAL` `CHAIN_INTEGRITY` alert. Because incremental verification starts from the latest **verified external anchor** rather than an in-DB checkpoint, the DBA cannot fast-forward a checkpoint table to skip tampered rows either.

## Operational Notes & Known Limitations (Bilinen sınırlamalar)

- **Reverse Proxy & Client IP:** `authenticate_principal` reads the direct socket peer address (`request.client.host`) and ignores unverified `X-Forwarded-For` headers so attackers cannot spoof headers to bypass `blocked_ips`. Behind a reverse proxy, configure trusted-proxy forwarding (e.g. Uvicorn `--proxy-headers --forwarded-allow-ips=<proxy_ip>`), otherwise an IP block would block the proxy address for all clients.
- **`SYSTEM` Chain Serialization on `AUTH_FAIL`:** Pre-authentication failures (`tenant_id IS NULL`) all hash into the single `SYSTEM_CHAIN_ID` (`00000000-0000-0000-0000-000000000000`) and therefore serialize through one `chain_head` row lock. Under heavy unauthenticated brute-force traffic, the `AUTH_FAIL` logging path contends on that single lock until SIEM inserts the offending IP into `blocked_ips` (which short-circuits requests before `log_auth_failure` is reached).
- **Threat Model Boundary:** Unanchored rows written *after* the most recent anchor snapshot and *before* the next anchor tick (`< ANCHOR_INTERVAL_SECONDS`) can still be rewritten by a superuser prior to anchoring, and simultaneous compromise of **both** PostgreSQL superuser and the `siem` host/signing key + anchor volume is explicitly out of scope (mitigated in production by shipping anchors to external WORM storage such as S3 Object Lock).

## Implemented Phases

- **F1 — Foundation:** Roles (`vault_owner`, `vault_app_role`, `siem_worker_role`, `auditor_ro_role`, `vault_kms_role`), isolated `extensions` schema (`pgcrypto`), schema + monthly `audit_logs` partitions, analytical/BRIN/partial indexes, least-privilege grants (`tests/test_grants.py`).
- **F2 — Tenant Isolation & Auth:** `ENABLE` + `FORCE ROW LEVEL SECURITY` across tenant tables and `security_alerts`, `SECURITY DEFINER` `lookup_api_key`, async connection pool + parameterized `tenant_transaction`, API key auth + IP blocklist + RBAC (`tests/test_rls_isolation.py`).
- **F3 — Envelope Encryption & Vault CRUD:** AES-256-GCM DEK/KEK envelope encryption with domain-separated binary AADs, `vault_kms_role` batch KEK rotation (`rotate_kek.py`), encrypted `/v1/secrets` CRUD (`tests/test_crypto.py`).
- **F4 — Per-Tenant SHA-256 Audit Hash Chain:** `04_hash_chain_triggers.sql` with `chain_head` `FOR UPDATE` locking, length-prefixed canonical serialization (`chain_hash.py`), column-level `audit_logs` `INSERT`, `LISTEN/NOTIFY`, `X-Request-ID`, atomic in-tx `READ`/`WRITE`/`DELETE` audits, independent committed `AUTH_FAIL` / `POLICY_VIOLATION` / `ADMIN` logs (`tests/test_hash_chain.py`, `tests/test_hash_chain_concurrency.py`).
- **F5 — External Ed25519 Anchoring & 7-Point Verifier:** `06_seed_detection_rules.sql`, hash-chained Ed25519 `anchor.py`, 7-check incremental/full `verifier.py` with `CHAIN_INTEGRITY` alert deduplication, isolated `siem` container + `anchors` volume (`tests/test_anchoring.py`).
