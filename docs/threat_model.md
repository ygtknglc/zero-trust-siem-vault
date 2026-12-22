# Zero Trust SIEM Vault Threat Model

## 1. Protected Assets
1. **Tenant secret plaintexts** (`vault_secrets`) — confidential even against PostgreSQL superusers/DBAs.
2. **Audit log integrity, completeness, and authenticity** (`audit_logs`) — append-only per-tenant SHA-256 chains, Ed25519 per-row signatures, and external Ed25519 anchors.
3. **Strict multi-tenant isolation** — enforced at PostgreSQL's row level (`ENABLE` + `FORCE ROW LEVEL SECURITY`) and via cryptographic AAD binding.

---

## 2. Attacker Profiles & Defense Matrix

| # | Attacker Profile | Capabilities | What Zero Trust SIEM Vault **Prevents** | What Zero Trust SIEM Vault **Detects** | Out of Scope / Cannot Stop |
|---|---|---|---|---|---|
| **A1** | **External Unauthenticated Attacker** | Sends invalid/guessed API keys or stuffed prefixes from IPv4 or IPv6 `/64` | Unauthorized data access (constant-time `hmac.compare_digest` + opaque `401`) | `BRUTE_FORCE_IP` (IPv4 `/32` & IPv6 `/64`), `CRED_STUFFING` (`CROSS JOIN LATERAL`), `BRUTE_FORCE_KEY` (`AUTH_FAIL` on `SYSTEM` chain) + automatic `/32` or `/64` `BLOCK_IP` (`403`) | Network-layer volumetric DDoS |
| **A2** | **Malicious Tenant User (Insider)** | Holds a valid API key for Tenant A; probes Tenant B UUIDs or exceeds RBAC | Reading/modifying Tenant B rows (`FORCE RLS` + `tenant_transaction` + identical `404` responses) | `secret_exists()` detects cross-tenant BOLA -> `POLICY_VIOLATION` -> `CROSS_TENANT_PROBE` -> `REVOKE_API_KEY` | Reading secrets their own valid role is authorized to access (until threshold) |
| **A3** | **Compromised Valid API Key** | Bulk-reads secrets using a legitimate key | Accessing other tenants' secrets | `EXFIL_BURST` window-function rule (per-tenant `exfil_threshold_per_min`) -> `REVOKE_API_KEY` | Reads below the configured per-minute threshold |
| **A4** | **Rogue DBA / Compromised PostgreSQL Superuser** | Full `postgres` superuser access: can `SELECT` any table, `DELETE`/`UPDATE` rows, `DISABLE TRIGGER`, use `session_replication_role = replica`, recompute SHA-256 chains, or replay genuine rows | **Reading secret plaintexts** (`VAULT_KEK_*` never enters DB); **silent row swapping** (`InvalidTag` via binary AAD `tenant_id \|\| secret_id`); **framing innocent users via SIEM** with forged, replayed or re-dated rows (`EVIDENCE_TAMPERED` suppresses automated revocation/blocking; a superuser can still revoke keys directly with SQL) | **9 classes of tampering (`verifier.py`):** `SEQ_GAP`, `PREV_HASH_MISMATCH`, `HASH_MISMATCH`, `ANCHOR_MISMATCH`, `TRUNCATION`, `ANCHOR_FILE_TAMPER` / `ANCHOR_FILE_TRUNCATED` / `ANCHOR_FILE_MISSING`, `TRIGGER_DISABLED`, `FORGED_ROW`, `REPLAYED_ROW` | **Preventing** physical DB deletes/writes; also out of scope: unanchored tail within `< ANCHOR_INTERVAL_SECONDS` and joint `db` + `siem` compromise |

---

## 3. Known Limitations & Explicit Trust Boundaries

1. **Application Server (`api`) Compromise (Out of Scope):**
   Compromising the `api` container exposes `VAULT_KEK_V*` (allowing plaintext decryption) and `AUDIT_ROW_SIGNING_KEY` (allowing new forged audit rows to be validly signed). Already-anchored history still cannot be rewritten without `siem`.
2. **Simultaneous Compromise of `db` AND `siem` / `anchors` Volume (Out of Scope):**
   If an attacker controls both PostgreSQL superuser and `ANCHOR_SIGNING_KEY` + `anchors.jsonl`, they can wipe `chain_anchors` and rewrite/re-sign `anchors.jsonl` together. Production deployments should ship anchors off-host to WORM / S3 Object Lock storage.
3. **Pre-Anchor Tail Window (`ANCHOR_INTERVAL_SECONDS`):**
   Rows written since the most recent anchor tick (default `60s`) are not yet pinned by an external Ed25519 signature; a rogue DBA could truncate that unanchored tail before the next anchor runs.
4. **Bounded Transaction Lifetime (`MAX_TX_SECONDS = 30s`):**
   SIEM's time-based lookback assumes no `vault_app_role` transaction stays open longer than `MAX_TX_SECONDS` between `INSERT` (`created_at = clock_timestamp()`) and `COMMIT`. This is enforced by `ALTER ROLE vault_app_role SET idle_in_transaction_session_timeout = '30s'` and `statement_timeout = '30s'`.
5. **`SYSTEM` Chain Serialization on `AUTH_FAIL`:**
   Pre-authentication failures (`tenant_id IS NULL`) serialize on the single `SYSTEM_CHAIN_ID` row in `chain_head` until SIEM blocks the offending `/32` or `/64` prefix.
6. **Reverse Proxy Client IP Extraction:**
   `authenticate_principal` reads `request.client.host` directly and ignores unverified `X-Forwarded-For` headers. Behind a reverse proxy, Uvicorn must be configured with trusted-proxy forwarding (`--proxy-headers --forwarded-allow-ips=...`), otherwise `BLOCK_IP` would block the proxy IP for all users.
7. **Signed Event Time (`MAX_SIGNING_SKEW = 5s`):**
   `app_sig` covers the writer's `signed_at`, and a row whose `created_at` differs by more than 5 seconds is rejected. This assumes `api`, `siem` and `db` clocks are synchronized; shifts inside the margin are not detected by this check.
8. **Listing Is Not Audited:**
   `GET /v1/secrets` returns names and metadata only, without decryption or a `READ` record. A compromised key can enumerate secret names unnoticed; every value read is still audited and counted.
