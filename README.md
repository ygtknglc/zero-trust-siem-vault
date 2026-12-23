<h1 align="center">Zero Trust SIEM Vault</h1>

<p align="center">
  <b>A digital safe that notices tampering.</b><br>
  It stores passwords and keys in encrypted form, logs every access,<br>
  and raises an alarm if someone changes the log, even a database administrator.
</p>

<p align="center"><b>English</b> · <a href="README.tr.md">Türkçe</a></p>

<p align="center">
  <a href="https://github.com/ygtknglc/zero-trust-siem-vault/actions/workflows/ci.yml"><img src="https://github.com/ygtknglc/zero-trust-siem-vault/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
</p>

<p align="center"><img src="docs/images/hero.jpg" width="850" alt="Four linked records; the third was edited, which breaks the chain and raises an alert"></p>

## What it does

<table>
  <tr>
    <td width="33%" valign="top"><img src="docs/images/lock.jpg" alt="A password becomes unreadable text"><br><b>Locks secrets</b><br>Passwords and keys are encrypted before they reach the database. Someone who opens the database sees only unreadable text.</td>
    <td width="33%" valign="top"><img src="docs/images/separate.jpg" alt="Company B cannot open the data of company A"><br><b>Keeps customers apart</b><br>Several companies can share one vault, but each can open only its own secrets.</td>
    <td width="33%" valign="top"><img src="docs/images/watch.jpg" alt="Odd behavior leads to blocked access"><br><b>Watches and reacts</b><br>If someone guesses keys or downloads too much at once, their access is cut off automatically.</td>
  </tr>
</table>

**What does the name mean?** *Zero trust* means nobody is trusted by default, not even the database administrator. A *SIEM* is a security monitor: it reads the log of events and reacts to suspicious ones.

## How does it notice tampering?

Think of a notebook where every page carries a fingerprint of the page before it. Change or tear out a page, and the fingerprints no longer match. A clever attacker could recalculate all of them, so the vault also keeps signed copies of the fingerprints outside the database. Those copies give the change away.

## Does it really work?

The project attacks itself to find out. One command runs 13 checks, including guessing keys, reaching for another company's secrets, bulk downloads and a dishonest administrator editing the log. All 13 pass in the recorded run below.

It is not unbeatable. For example, someone who takes over both the database and the monitor at the same time can hide their tracks, and the newest records are exposed for up to about a minute. See [Known Limitations](#known-limitations).

## Quick Start

Requires Docker (with Compose), Python 3.12+, and `make`.

```bash
make up        # copies .env.example -> .env if missing; starts PostgreSQL 16, API, and SIEM
make simulate  # provisions isolated tenants and runs all 13 live attack & Rogue-DBA demos
```

Other targets:

```bash
make test            # runs all 109 Pytest integration, concurrency, crypto, and SIEM tests
make simulate-short  # CI-length simulator (~5s baseline + all 13 checks)
make bench           # generates 5M synthetic rows and runs EXPLAIN (ANALYZE, BUFFERS)
make down            # stops containers and removes DB + anchor volumes
```

> **Note:** Init scripts in `database/init/` run once on an empty volume. All keys and passwords in `.env.example` are labeled **DEV-ONLY**; never reuse them in production.

---

## Technical details

Zero-Trust multi-tenant secrets vault with application-layer AES-256-GCM envelope encryption, a tamper-evident PostgreSQL SHA-256 audit hash chain backed by Ed25519 row signatures and external anchoring, and a deterministic `LISTEN/NOTIFY` active SIEM. Designed so that even a rogue PostgreSQL superuser cannot read secrets, silently rewrite history, or frame innocent users.

### Architecture

```mermaid
flowchart LR
    Client["Client / Simulator\n(distinct non-allowlisted IPs)"] --> API["api (FastAPI, vault_app_role)\nVAULT_KEK_V* + AUDIT_ROW_SIGNING_KEY"]
    API -->|"RLS + FORCE RLS\ncolumn-restricted INSERT"| DB[("db (PostgreSQL 16)\nvault_owner owns tables,\nchain_head FOR UPDATE + NOTIFY")]
    DB -->|"LISTEN audit_events"| SIEM["siem (siem_worker_role)\nSIEM_ROW_SIGNING_KEY + ANCHOR_SIGNING_KEY\n(zero access to vault_secrets)"]
    SIEM -->|"fsync append-only"| Anchors[("anchors volume\nanchors.jsonl")]
```

Full EER, role/key separation matrix, and sequence diagrams: [docs/architecture_and_eer.md](docs/architecture_and_eer.md).

### Live Attack Simulator Output

![Zero Trust SIEM Vault attack simulator demo](docs/demo.gif)

`make simulate` executes 13 live scenarios (normal traffic baseline, brute-force, credential stuffing, cross-tenant BOLA probe, mass exfiltration, 6 Rogue-DBA database tampering attacks, and DBA ciphertext blindness + AAD swap) and exits non-zero if any check fails:

The recording was made under the project's earlier name, ZeroVault.

```text
╭────────────────────────────────────────────────────────────────────────────────────────────────────────────╮
│  Zero Trust SIEM Vault — Attack Simulator                                                                  │
│  Mode: FULL (~30s traffic)   |   User IP: 172.28.10.2   |   Attacker IPs: 172.28.20.2, 172.28.21.2         │
╰────────────────────────────────────────────────────────────────────────────────────────────────────────────╯
...
                        Zero Trust SIEM Vault Attack Simulation Summary (Forensic Data Preserved)                         
╭────┬──────────────────────────────────┬─────────────────────────┬───────────────────────┬────────┬─────────╮
│ #  │ Scenario                         │ Expected                │ Observed              │ Detect │ Result  │
├────┼──────────────────────────────────┼─────────────────────────┼───────────────────────┼────────┼─────────┤
│ 1  │ Bootstrap (acme + globex + 7     │ 9 tenants + 3           │ acme-86fc9834,        │  0.07s │  PASS   │
│    │ isolated labs)                   │ non-allowlisted IPs     │ globex-86fc9834 (+7   │        │         │
│    │                                  │                         │ labs)                 │        │         │
│ 2  │ Normal Traffic (17 ops / 30s)    │ 0 alerts (no false      │ 0 alerts              │      — │  PASS   │
│    │                                  │ positives)              │                       │        │         │
│ 3  │ Brute-Force IP Flood             │ BRUTE_FORCE_IP +        │ BRUTE_FORCE_IP        │  1.51s │  PASS   │
│    │                                  │ attacker 403 / user 200 │ (atk=403, usr=200)    │        │         │
│ 4  │ Credential Stuffing              │ CRED_STUFFING +         │ CRED_STUFFING         │  1.00s │  PASS   │
│    │                                  │ IP_BLOCKED (403)        │ (atk=403)             │        │         │
│ 5  │ Cross-Tenant BOLA Probe          │ 5x 404 +                │ CROSS_TENANT_PROBE    │  1.02s │  PASS   │
│    │                                  │ CROSS_TENANT_PROBE +    │ (probes=404,          │        │         │
│    │                                  │ key 401                 │ next=401)             │        │         │
│ 6  │ Mass Exfiltration (14 secrets)   │ EXFIL_BURST +           │ EXFIL_BURST           │  1.00s │  PASS   │
│    │                                  │ API_KEY_REVOKED (next   │ (next=401)            │        │         │
│    │                                  │ 401)                    │                       │        │         │
│ 7a │ Rogue DBA: Middle Row DELETE     │ CHAIN_INTEGRITY         │ SEQ_GAP @ seq=5       │  1.52s │  PASS   │
│ 7b │ Rogue DBA: Column UPDATE         │ HASH_MISMATCH           │ HASH_MISMATCH         │  1.52s │  PASS   │
│ 7c │ Rogue DBA: Delete + Recompute    │ ONLY ANCHOR_MISMATCH    │ ANCHOR_MISMATCH       │  1.53s │  PASS   │
│ 7d │ Rogue DBA: Tail Truncation       │ CHAIN_INTEGRITY         │ TRUNCATION            │  1.53s │  PASS   │
│ 7e │ Rogue DBA: Replica Forged Row    │ CHAIN_INTEGRITY         │ FORGED_ROW            │  1.53s │  PASS   │
│ 7f │ Rogue DBA: Replay Framing        │ EVIDENCE_TAMPERED +     │ EVIDENCE_TAMPERED+RE… │  1.51s │  PASS   │
│    │ Defense                          │ REPLAYED_ROW + key 200  │ (key=200)             │        │         │
│ 8  │ DBA Blindness & AAD Swap         │ No plaintext + HTTP 500 │ HTTP 500 +            │  1.51s │  PASS   │
│    │                                  │ + INTEGRITY_FAILURE     │ INTEGRITY_FAILURE     │        │         │
╰────┴──────────────────────────────────┴─────────────────────────┴───────────────────────┴────────┴─────────╯

ALL 13/13 SCENARIOS PASSED.
```

### Why Hash Chains Alone Are Not Enough

An unkeyed SHA-256 chain inside PostgreSQL stops unprivileged roles (`vault_app_role`), which have no `UPDATE`/`DELETE` grants. Against a **Rogue DBA / compromised superuser**, internal hash chains fail without external cryptography:

1. **History Rewrite (`7c` Demo):** SHA-256 has no secret key. A superuser can delete a row, renumber `chain_seq`, and recompute every subsequent `prev_hash` and `curr_hash`—passing internal Checks 1–3 (`SEQ_GAP`, `PREV_HASH_MISMATCH`, `HASH_MISMATCH`) and row signature Checks 8–9. **Only** Check 4 (`ANCHOR_MISMATCH` against `anchors/anchors.jsonl`, signed by `siem` using `ANCHOR_SIGNING_KEY` which `db` never holds) catches it.
2. **Replica-Mode Forgery (`7e`):** `SET LOCAL session_replication_role = replica` bypasses triggers without changing `pg_trigger.tgenabled`. Check 8 verifies per-row Ed25519 `app_sig` signed exclusively by `api` (`AUDIT_ROW_SIGNING_KEY`) or `siem` (`SIEM_ROW_SIGNING_KEY`).
3. **Row Replay Framing (`7f`):** Replaying a genuine row preserves its valid `app_sig`. Per-row `event_id` makes every legitimate signature unique, so Check 9 (`REPLAYED_ROW`) and SIEM's pre-action evidence gate (`EVIDENCE_TAMPERED`) catch duplicates and suppress framing revocations. The signature also covers the writer's `signed_at`, so re-dating genuine rows (moving old reads into the current window) invalidates them.

### Key Features

- **Multi-Tenant Isolation:** `ENABLE` + `FORCE ROW LEVEL SECURITY` on all tenant tables, parameterized `set_config(..., true)` per transaction, `SECURITY DEFINER` `lookup_api_key()` and `secret_exists()`.
- **Envelope Encryption & KEK Rotation:** AES-256-GCM with per-secret 32-byte DEKs, binary AAD (`tenant_id || secret_id` for data; `tenant_id || secret_id || uint32_be(kek_version)` for DEK wrapping), and zero-reencryption batch rotation via `vault_kms_role` (`python -m app.cli.rotate_kek`).
- **Tamper-Evident Audit Chain:** Monthly declarative partitions, length-prefixed canonical serialization, per-tenant `chain_head` `FOR UPDATE` serialization, 9-point verifier (`--full` and incremental), and hash-chained external Ed25519 anchors.
- **Deterministic Active SIEM:** 9 seeded rules ([docs/detection_rules.md](docs/detection_rules.md)), `LISTEN/NOTIFY` + time-bounded lookback (`MAX_TX_SECONDS = 30s`), IPv4 `/32` + IPv6 `/64` GiST blocking, pre-action Ed25519 evidence verification, and `DRY_RUN` / `SIEM_IP_ALLOWLIST` controls.

### 5M-Row PostgreSQL Benchmark (`make bench`)

Measured on **Apple M3 (8 GB RAM)** running **PostgreSQL 16.16 (aarch64-linux)** against **5,000,000** synthetic rows across 6 monthly partitions (`bench.audit_logs`, trigger-free twin of `public.audit_logs`, ~85% `READ`, ~10% `WRITE`, ~4% `AUTH_FAIL`, ~1% `POLICY_VIOLATION`). Every measurement runs `VACUUM (ANALYZE)` beforehand, forces the target plan via `SET LOCAL`, warms caches once, and reports the **warm 5-run median**. Raw plans: [database/benchmarks/results/02_explain_analyze.txt](database/benchmarks/results/02_explain_analyze.txt).

| Scenario | Plan Comparison | Unindexed (Warm Median) | Indexed / Pruned (Warm Median) | Speedup | Root Buffers (Indexed) | Index Size |
|---|---|---|---|---|---|---|
| **Time range (1h)** | `Seq Scan` → `BRIN Bitmap Heap Scan` | 32.705 ms | **22.518 ms** | **1.45×** | 8,185 hit | **200 kB** *(BRIN)* |
| **Time range (1h)** | `Seq Scan` → `B-Tree Index Only Scan` | 32.705 ms | **0.280 ms** | **116.8×** | 6 hit | **34 MB** *(B-Tree)* |
| **Real `EXFIL_BURST`** | `Seq Scan` → `Composite` (`work_mem=default`) | 4,870.538 ms *(77,022 temp)* | **4,355.799 ms** *(77,026 temp)* | **1.12×** | 200,097 + 77,026 temp | **60 MB** *(composite)* |
| **Real `EXFIL_BURST` (`64MB`)** | `Composite` (`work_mem=64MB`) | 4,870.538 ms *(77,022 temp)* | **10,204.437 ms** *(38,456 temp)* | **0.48×** | 200,097 + **38,456 temp** | **60 MB** *(50% less spill)* |
| **Real `BRUTE_FORCE_IP`** | `Seq Scan` → `Partial Index (AUTH_FAIL)` | 2,923.557 ms | **0.215 ms** | **13,598×** | 154 hit | **6,280 kB** *(vs 151 MB full)* |
| **Real `CRED_STUFFING` (`LATERAL`)** | `Seq Scan` → `Partial Index (AUTH_FAIL)` | 2,941.933 ms | **0.274 ms** | **10,737×** | 154 hit | **6,280 kB** *(partial)* |
| **Partitioned vs Flat (1 mo)** | `Seq Scan` (flat) → `Seq Scan` (pruned) | 850.616 ms *(1,563 MB)* | **64.620 ms** | **13.2×** | 16,631 | — *(partition pruning)* |
| **Verifier single chain** | `Seq Scan` → `Index Scan (chain_id, seq)` | 252.768 ms | **0.109 ms** | **2,319×** | 187 hit | **194 MB** |

> **BRIN vs B-Tree & `EXFIL_BURST` Trade-offs:** BRIN's primary advantage is **storage footprint (`200 kB` vs `34 MB` B-Tree — 170× smaller)**, whereas B-Tree leads on narrow point/1-hour range query speed (`0.280 ms` vs `22.518 ms`). Increasing `work_mem` to `64MB` on `EXFIL_BURST` halves temporary disk spill (`77,026` → `38,456` temp blocks), though under constrained Docker memory it triggered host memory pressure (`10.20 s` vs `4.36 s`); total latency remains bounded by scanning/sorting `READ` rows across all partitions for the 1-minute `OVER (...)` window.

### Threat Model & Security Review

- **Threat Model ([docs/threat_model.md](docs/threat_model.md)):** Prevents unauthorized tenant access (`FORCE RLS`), DBA plaintext reads (`VAULT_KEK_*` never in DB), silent ciphertext swaps (AAD `InvalidTag`), and SIEM framing via replayed rows (`EVIDENCE_TAMPERED`). Detects 9 classes of Rogue-DBA tampering (see Known Limitations for the unanchored-tail window and joint `db`+`siem` compromise).
- **Security Review Log ([docs/security_review.md](docs/security_review.md)):** Documents 17 vulnerabilities discovered and fixed during development (schema-isolated `pgcrypto`, KEK AAD separation, length-prefixed hashing, independent failure-audit commits, `replica`-mode `app_sig`, replay detection, IPv6 `/64` rotation, bounded-tx lookback, signed event time, and value-free listing), each backed by a regression test.

### Design Decisions & Trade-Offs

- **Raw SQL (`psycopg 3`) over ORMs:** Explicit control over `set_config(..., true)`, `FOR UPDATE`, `LATERAL` queries, GiST `inet_ops` CIDR matching, and `LISTEN/NOTIFY`.
- **Per-tenant hash chains + `chain_head` `FOR UPDATE`:** Eliminates cross-tenant lock contention while strictly matching commit order to `chain_seq` order per chain.
- **SHA-256 + `hmac.compare_digest` for API keys (vs bcrypt):** API keys carry 192 bits of entropy, so fast constant-time SHA-256 lookup avoids CPU DoS on authenticated endpoints.
- **Application-layer `READ` auditing:** PostgreSQL has no `SELECT` trigger; `READ` audits commit inside the same transaction as secret retrieval (`pgaudit` is noted as a complementary production option).

### Known Limitations

- Compromising `api` exposes active KEKs and `AUDIT_ROW_SIGNING_KEY` (already-anchored history remains protected by `siem`).
- Compromising both `db` and `siem` (`anchors` volume + `ANCHOR_SIGNING_KEY`) simultaneously defeats external anchoring, unless the write-once copy is on: set `ANCHOR_S3_BUCKET` to a bucket created with S3 Object Lock and each signed line is also stored there in COMPLIANCE mode; `python -m app.siem.mirror` (in the `siem` container) reports any line that no longer matches, and the SIEM logs it as critical. Tested against an in-memory S3 (moto), not against a real S3 service.
- Unanchored tail rows written within `< ANCHOR_INTERVAL_SECONDS` (default `60s`) can be truncated before the next anchor tick.
- `vault_app_role` enforces `MAX_TX_SECONDS = 30s` (`idle_in_transaction_session_timeout` + `statement_timeout`) so time-based SIEM lookback never misses late commits.
- Behind a reverse proxy, Uvicorn must enable trusted-proxy headers (`--proxy-headers --forwarded-allow-ips=...`) so `BLOCK_IP` targets real client IPs rather than the proxy.
- A row is rejected if `created_at` differs from its signed `signed_at` by more than 5 seconds, so `api`, `siem` and `db` clocks must be in sync. A rogue DBA can still shift rows within that margin.
- Listing secrets returns names and metadata only and is not audited; reading a value (`GET /v1/secrets/{id}`) is.
- The database schema is created on first start only. A volume from an earlier version needs `make down` (deletes its data) before `make up`.

### Project Structure

```text
zero-trust-siem-vault/
├── .github/workflows/ci.yml        # ruff lint + pytest + make simulate-short
├── Makefile                        # up / down / test / simulate / simulate-short / bench
├── docker-compose.yml              # db, api, siem, and multi-subnet simulator
├── database/
│   ├── init/01..06_*.sql           # roles, schema/partitions, RLS, hash triggers, grants, rules
│   └── benchmarks/                 # 5M-row generator, EXPLAIN ANALYZE suite, real results/
├── backend/app/
│   ├── api/                        # FastAPI schemas & Vault CRUD endpoints
│   ├── cli/                        # rotate_kek.py & bootstrap.py
│   ├── core/                       # config, db pool, AES-GCM crypto, security, audit writer
│   └── siem/                       # worker, rules, queries, response, verifier, anchor, chain_hash
├── simulator/attack_scenarios.py   # 13-scenario live attack & Rogue-DBA simulator
├── docs/                           # architecture_and_eer, threat_model, security_review, detection_rules, PROJECT_SPEC
└── tests/                          # 109 Pytest tests across F1–F7
```

## License

[MIT](LICENSE)
