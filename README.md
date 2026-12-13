# zerovault

Zero-Trust data vault with a tamper-evident audit log, API-signed row authenticity, external Ed25519 anchoring, and an active SIEM, built on PostgreSQL 16 and FastAPI.
See [PROJECT_SPEC.md](PROJECT_SPEC.md) for the full design. **Current status: phase F7 (hardened SIEM engine + end-to-end attack & Rogue-DBA simulator).**

## Setup

Requirements: Docker (with Compose), Python 3.11+, make.

```bash
make up             # copies .env.example to .env if missing, starts PostgreSQL 16, FastAPI, and SIEM runner
make test           # creates .venv, installs deps, runs all F1–F7 test suites
make simulate       # runs full end-to-end attack & Rogue-DBA simulator (~30s baseline + 8 attack demos)
make simulate-short # runs CI-length simulator (~5s baseline + 8 attack demos)
make down           # stops services AND deletes DB + anchor volumes (clean slate on next `make up`)
```

### Attack & Rogue-DBA Simulator (`make simulate`)

The simulator runs inside an isolated multi-subnet Docker topology (`vault_net` `172.28.10.0/24` for legitimate user traffic, `sim_bf_net` `172.28.20.0/24` for brute-force traffic, and `sim_cs_net` `172.28.21.0/24` for credential-stuffing traffic—none of which are in `SIEM_IP_ALLOWLIST`). Repeated runs allocate fresh unblocked attacker IPs via Linux Netlink and randomize tenant names via `app.cli.bootstrap`, leaving all forensic evidence in PostgreSQL.

```bash
make simulate         # full mode (~30s normal baseline traffic)
make simulate-short   # short CI mode (~5s normal baseline traffic)
```

Sample output (`make simulate`):

```text
╭────────────────────────────────────────────────────────────────────────────────────────────────────────────╮
│  ZeroVault — Zero-Trust Vault & Active SIEM Attack Simulator                                               │
│  Mode: FULL (~30s traffic)   |   User IP: 172.28.10.2   |   Attacker IPs: 172.28.20.2, 172.28.21.2         │
╰────────────────────────────────────────────────────────────────────────────────────────────────────────────╯
...
───────────────────── 7c · Rogue DBA — Delete + Full Hash-Chain Recomputation [KEY DEMO] ─────────────────────
  Superuser deletes a row, renumbers chain_seq, and recomputes EVERY SHA-256 hash; internal links and Ed25519
app_sig all stay valid — ONLY external anchor catches it!
╭────────────────────────────────────────────────────────────────────────────────────────────────────────────╮
│  ★ WHY HASH CHAINS ALONE ARE NOT ENOUGH — PROVEN LIVE ★                                                    │
│    • Internal Checks 1–3 (seq, prev_hash, curr_hash): PASSED (recomputed by DBA)                           │
│    • Checks 8–9 (Ed25519 app_sig & uniqueness):       PASSED (remaining rows genuine)                      │
│    • Check 4 (External Ed25519 Anchor in anchors.jsonl): CAUGHT ANCHOR_MISMATCH!                           │
│      Expected anchor hash: 20a81aeda06c573dbadb918b…                                                       │
│      Found recomputed DB:  b6c072384ced10c1e7605efc…                                                       │
╰────────────────────────────────────────────────────────────────────────────────────────────────────────────╯
  ✅ PASS  Expected: ONLY ANCHOR_MISMATCH (Checks 1-3,8-9 clean)  →  Observed: ANCHOR_MISMATCH
(EXTERNAL_ANCHOR_HIT) (detected in 1.53s)
...
                        ZeroVault Attack Simulation Summary (Forensic Data Preserved)
╭────┬──────────────────────────────────┬─────────────────────────┬───────────────────────┬────────┬─────────╮
│ #  │ Scenario                         │ Expected                │ Observed              │ Detect │ Result  │
├────┼──────────────────────────────────┼─────────────────────────┼───────────────────────┼────────┼─────────┤
│ 1  │ Bootstrap (acme + globex + 7     │ 9 tenants + 3           │ acme-bba81bd6,        │  0.09s │  PASS   │
│    │ isolated labs)                   │ non-allowlisted IPs     │ globex-bba81bd6 (+7   │        │         │
│    │                                  │                         │ labs)                 │        │         │
│ 2  │ Normal Traffic (17 ops / 30s)    │ 0 alerts (no false      │ 0 alerts              │      — │  PASS   │
│    │                                  │ positives)              │                       │        │         │
│ 3  │ Brute-Force IP Flood             │ BRUTE_FORCE_IP +        │ BRUTE_FORCE_IP        │  1.51s │  PASS   │
│    │                                  │ attacker 403 / user 200 │ (atk=403, usr=200)    │        │         │
│ 4  │ Credential Stuffing              │ CRED_STUFFING +         │ CRED_STUFFING         │  1.01s │  PASS   │
│    │                                  │ IP_BLOCKED (403)        │ (atk=403)             │        │         │
│ 5  │ Cross-Tenant BOLA Probe          │ 5x 404 +                │ CROSS_TENANT_PROBE    │  1.51s │  PASS   │
│    │                                  │ CROSS_TENANT_PROBE +    │ (probes=404,          │        │         │
│    │                                  │ key 401                 │ next=401)             │        │         │
│ 6  │ Mass Exfiltration (14 secrets)   │ EXFIL_BURST +           │ EXFIL_BURST           │  1.51s │  PASS   │
│    │                                  │ API_KEY_REVOKED (next   │ (next=401)            │        │         │
│    │                                  │ 401)                    │                       │        │         │
│ 7a │ Rogue DBA: Middle Row DELETE     │ CHAIN_INTEGRITY         │ SEQ_GAP @ seq=5       │  1.52s │  PASS   │
│    │                                  │ (SEQ_GAP @ seq=5)       │                       │        │         │
│ 7b │ Rogue DBA: Column UPDATE         │ HASH_MISMATCH           │ HASH_MISMATCH         │  1.52s │  PASS   │
│    │                                  │ (log_id=2265)           │ (log_id=2265)         │        │         │
│ 7c │ Rogue DBA: Delete + Recompute    │ ONLY ANCHOR_MISMATCH    │ ANCHOR_MISMATCH       │  1.53s │  PASS   │
│    │ Chain                            │ (Checks 1-3,8-9 clean)  │                       │        │         │
│ 7d │ Rogue DBA: Tail Truncation       │ CHAIN_INTEGRITY         │ TRUNCATION            │  1.53s │  PASS   │
│    │                                  │ (TRUNCATION)            │                       │        │         │
│ 7e │ Rogue DBA: Replica Forged Row    │ CHAIN_INTEGRITY         │ FORGED_ROW            │ 30.74s │  PASS   │
│    │                                  │ (FORGED_ROW)            │                       │        │         │
│ 7f │ Rogue DBA: Replay Framing        │ EVIDENCE_TAMPERED +     │ EVIDENCE_TAMPERED+RE… │  1.51s │  PASS   │
│    │ Defense                          │ REPLAYED_ROW + key 200  │ (key=200)             │        │         │
│ 8  │ DBA Blindness & AAD Swap         │ No plaintext + HTTP 500 │ HTTP 500 +            │  1.51s │  PASS   │
│    │                                  │ + INTEGRITY_FAILURE     │ INTEGRITY_FAILURE     │        │         │
╰────┴──────────────────────────────────┴─────────────────────────┴───────────────────────┴────────┴─────────╯

ALL 13/13 SCENARIOS PASSED. Audit chains, anchors, and alerts left intact in PostgreSQL for inspection.
```

Init scripts in `database/init/` run once, on the first start of an empty data volume.
Role passwords, KEKs, and Ed25519 keys in `.env.example` are **development-only** values; never reuse them in production.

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

An unkeyed in-database SHA-256 hash chain stops unprivileged roles (`vault_app_role`), which have neither `UPDATE`/`DELETE` grants nor access to `chain_head`. Against a **Rogue DBA or compromised PostgreSQL superuser**, however, a plain hash chain fails on four distinct fronts:

1. **Delete + Full Recompute (Integrity vs. History Rewrite):**
   SHA-256 has no secret key. A superuser can disable triggers, delete a row in the middle of a chain, renumber subsequent `chain_seq` values, and recompute every subsequent `prev_hash` and `curr_hash`. Checks 1–3 (`SEQ_GAP`, `PREV_HASH_MISMATCH`, `HASH_MISMATCH`) all pass because the rewritten chain is mathematically self-consistent.
   - *Countermeasure (Checks 4 & 5):* `siem` periodically signs `(chain_id, chain_seq, curr_hash)` with `ANCHOR_SIGNING_KEY` (isolated to `siem`, never in `db` or `api`) into `anchors.jsonl` on a dedicated `anchors` volume. Rewriting history breaks Check 4 (`ANCHOR_MISMATCH`); cutting the tail breaks Check 5 (`TRUNCATION`).

2. **Forged Tail Rows via `SET session_replication_role = replica` (Integrity vs. Authenticity):**
   A hash chain proves structural consistency, **not origin authenticity**. Furthermore, `SET LOCAL session_replication_role = replica` bypasses normal `ORIGIN` triggers for that session **without modifying `pg_trigger.tgenabled`**, so catalog inspection (Check 7) cannot see it! A superuser can append a completely fabricated audit event at the tail of the chain with a valid SHA-256 hash, passing Checks 1–7.
   - *Countermeasure (Check 8 — `FORGED_ROW`):* Every genuine event is signed at the API layer (`app_sig` column, sealed inside `curr_hash`) using `AUDIT_ROW_SIGNING_KEY` (Ed25519 private key isolated **exclusively to `api`**, never in `db` or `siem`). `verifier.py` checks `app_sig` against `AUDIT_ROW_PUBLIC_KEY`; any DBA-fabricated row fails Check 8 (`FORGED_ROW`).

3. **Anchor File Deletion or Tail-Cutting:**
   Chaining lines inside `anchors.jsonl` via `prev_anchor_hash` detects deleting lines from the *beginning or middle* of the file, but cutting the *last N lines* or deleting the entire file leaves no broken internal link.
   - *Countermeasure (Check 6 Tripwires):* `verifier.py` uses PostgreSQL's `chain_anchors` copy strictly as a **one-way tripwire** (if `max(chain_anchors.chain_seq) > file_max_seq` → `ANCHOR_FILE_TRUNCATED`) and checks `audit_logs` row age when the file is missing/empty (`created_at < now() - ANCHOR_INTERVAL_SECONDS` → `ANCHOR_FILE_MISSING`). We never trust `chain_anchors` to validate hashes—only to catch file rollback when the DB wasn't wiped in lockstep.

4. **Pre-Anchor Single-Column Edits vs. Incremental Verification:**
   - **Incremental mode (`VERIFY_INTERVAL_SECONDS`, default 30s):** Starts from the latest **verified external anchor** per chain (never a DB checkpoint). Guarantees detection of tail truncation, full chain recomputation across the anchor, and any tampering at or after the anchored sequence, **but deliberately does not re-scan rows older than the latest anchor**, so an unpropagated single-column `UPDATE` on an old pre-anchor row is not seen by incremental scans.
   - **Periodic full mode (`FULL_VERIFY_INTERVAL_SECONDS`, default 300s / `--full`):** Scans every chain from genesis (`chain_seq = 1`) to head, guaranteeing detection of pre-anchor single-column edits as well.

## Operational Notes & Known Limitations (Bilinen sınırlamalar)

- **Reverse Proxy & Client IP:** `authenticate_principal` reads the direct socket peer address (`request.client.host`) and ignores unverified `X-Forwarded-For` headers. Behind a reverse proxy, configure trusted-proxy forwarding (e.g. Uvicorn `--proxy-headers --forwarded-allow-ips=<proxy_ip>`), otherwise an IP block would affect all users behind the proxy.
- **`SYSTEM` Chain Serialization on `AUTH_FAIL`:** Pre-authentication failures (`tenant_id IS NULL`) serialize through the single `SYSTEM_CHAIN_ID` lock in `chain_head` until SIEM blocks the offending IP in `blocked_ips`.
- **Threat Model Out-of-Scope Boundaries:**
  - **Compromise of `api`:** Exposes `VAULT_KEK_*` and `AUDIT_ROW_SIGNING_KEY`, allowing new forged audit rows to be validly signed (though already-anchored history still cannot be rewritten without `siem`).
  - **Simultaneous compromise of `db` AND `siem` (`ANCHOR_SIGNING_KEY` + `anchors` volume):** Allows wiping `chain_anchors` and deleting/re-signing `anchors.jsonl` together (mitigated in production by pushing anchors to external WORM / S3 Object Lock storage).
  - **Pre-anchor window (`< ANCHOR_INTERVAL_SECONDS`):** Rows written since the last anchor tick are not yet externally anchored.

## Implemented Phases

- **F1 — Foundation:** Roles (`vault_owner`, `vault_app_role`, `siem_worker_role`, `auditor_ro_role`, `vault_kms_role`), isolated `extensions` schema (`pgcrypto`), schema + monthly `audit_logs` partitions, analytical/BRIN/partial indexes, least-privilege grants (`tests/test_grants.py`).
- **F2 — Tenant Isolation & Auth:** `ENABLE` + `FORCE ROW LEVEL SECURITY` across tenant tables and `security_alerts`, `SECURITY DEFINER` `lookup_api_key`, async connection pool + parameterized `tenant_transaction`, API key auth + IP blocklist + RBAC (`tests/test_rls_isolation.py`).
- **F3 — Envelope Encryption & Vault CRUD:** AES-256-GCM DEK/KEK envelope encryption with domain-separated binary AADs, `vault_kms_role` batch KEK rotation (`rotate_kek.py`), encrypted `/v1/secrets` CRUD (`tests/test_crypto.py`).
- **F4 — Per-Tenant SHA-256 Audit Hash Chain:** `04_hash_chain_triggers.sql` with `chain_head` `FOR UPDATE` locking, 13-field length-prefixed canonical serialization (`chain_hash.py`), column-level `audit_logs` `INSERT`, `LISTEN/NOTIFY`, `X-Request-ID`, atomic in-tx `READ`/`WRITE`/`DELETE` audits, independent committed `AUTH_FAIL` / `POLICY_VIOLATION` / `ADMIN` logs (`tests/test_hash_chain.py`, `tests/test_hash_chain_concurrency.py`).
- **F5 — External Ed25519 Anchoring & 9-Point Verifier:** `06_seed_detection_rules.sql`, API/SIEM Ed25519 per-row `app_sig` authenticity (`AUDIT_ROW_SIGNING_KEY`, `SIEM_ROW_SIGNING_KEY`) with `event_id` uniqueness, hash-chained Ed25519 `anchor.py` (`ANCHOR_SIGNING_KEY`), 9-check incremental + periodic full `verifier.py` (including Check 9 `REPLAYED_ROW` duplicate `app_sig` detection) with anchor-file truncation/missing tripwires and alert deduplication (`tests/test_anchoring.py`).
- **F6 — SIEM Detection Engine & Active Response:** Deterministic SQL detection rules (`backend/app/siem/queries.py` with IPv4 `/32` and IPv6 `/64` `network(set_masklen(ip_address, 64))` aggregation), pre-action Ed25519 `app_sig` + `DISTINCT app_sig` evidence verification (`EVIDENCE_TAMPERED` / `SUPPRESSED_TAMPERED_EVIDENCE` framing defense), atomic alert deduplication and active response (`backend/app/siem/response.py`: `REVOKE_API_KEY`, `BLOCK_IP` with `client_ip <<= blocked_ips.ip_address` GiST `inet_ops`, CIDR `SIEM_IP_ALLOWLIST`, and `DRY_RUN`), bounded transaction lifetime (`MAX_TX_SECONDS = 30s` via `idle_in_transaction_session_timeout` + `statement_timeout` on `vault_app_role`) paired with time-based lookback in `rules.py`, `LISTEN audit_events` + periodic loop (`worker.py`), `docs/detection_rules.md`, and `tests/test_siem_detections.py`.
- **F7 — End-to-End Attack & Rogue-DBA Simulator:** Multi-subnet Docker topology (`vault_net`, `sim_bf_net`, `sim_cs_net` with non-allowlisted user vs. attacker IPs), randomized tenant/key provisioning (`backend/app/cli/bootstrap.py`), and `simulator/attack_scenarios.py` executing all 8 normal, external-attacker, BOLA, exfiltration, and Rogue-DBA scenarios with live latency polling and Rich summary table (`make simulate` / `make simulate-short`).

### SIEM Hardening Guarantees & Operational Notes
- **Pre-Action Evidence Verification (`EVIDENCE_TAMPERED`):** Before `REVOKE_API_KEY` or `BLOCK_IP` executes, SIEM verifies every candidate row's Ed25519 `app_sig` and rejects duplicate `app_sig` values across `audit_logs`. If a Rogue DBA replays or forges rows in `session_replication_role = replica` mode to frame an innocent key/IP, SIEM suppresses the destructive action and emits a `CRITICAL` `EVIDENCE_TAMPERED` alert (`action_taken = 'SUPPRESSED_TAMPERED_EVIDENCE'`).
- **Time-Bounded Late-Commit Lookback (`MAX_TX_SECONDS`):** `audit_logs.created_at` defaults to `clock_timestamp()` at `INSERT` time, whereas `log_id` rows become visible only at `COMMIT` time. Because `vault_app_role` enforces `idle_in_transaction_session_timeout = '30s'` and `statement_timeout = '30s'` (`MAX_TX_SECONDS = 30`), stepping `since` back on every cycle to `(min(log_id) WHERE created_at >= now() - (max_window + MAX_TX_SECONDS + safety_margin)) - 1` guarantees late-committing rows are never skipped regardless of how many newer rows committed ahead of them.
- **IPv6 `/64` Rotation Defense:** `BRUTE_FORCE_IP` and `CRED_STUFFING` aggregate `AUTH_FAIL` events by `/32` for IPv4 and `/64` (`network(set_masklen(ip_address, 64))`) for IPv6, blocking the entire `/64` via `client_ip <<= blocked_ips.ip_address`. Full 30-address `/64` rotation is verified in `tests/test_siem_detections.py::test_p2_ipv6_slash64_rotation_detected_and_entire_slash64_blocked` (while the Compose simulator uses distinct IPv4 `/24` networks so back-to-back `make simulate` runs can allocate fresh `/32` attacker IPs without locking out a shared `/64`).
- **Pre-anchor tail window (`ANCHOR_INTERVAL_SECONDS`):** Rows inserted after the latest anchor are not yet protected by an external anchor until the next anchor cycle runs. A rogue DBA could delete the unanchored tail within this window; `ANCHOR_INTERVAL_SECONDS` bounds the maximum undetected tail window.
- **Docker Gateway IP & `SIEM_IP_ALLOWLIST`:** In Docker bridge networking, requests from the host machine appear to originate from the Docker bridge gateway IP. If `BLOCK_IP` blocked that gateway IP, all host traffic would be locked out. `SIEM_IP_ALLOWLIST` (default `127.0.0.1/32,::1/128`) prevents blocking allowlisted CIDRs while still recording the `security_alerts` row (`action_taken = 'ALLOWLISTED'`).
