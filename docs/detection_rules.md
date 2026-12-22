# Zero Trust SIEM Vault Detection Rules

This document describes the deterministic detection rules implemented in the Zero Trust SIEM Vault engine (`backend/app/siem/queries.py` and `backend/app/siem/response.py`), seeded in `database/init/06_seed_detection_rules.sql`.

---

## 1. `EXFIL_BURST`
- **Severity:** `CRITICAL`
- **Default Threshold:** `20` `READ` events within `60` seconds (overridden per tenant via `organizations.exfil_threshold_per_min`).
- **Detection Logic:** Uses a PostgreSQL window function (`COUNT(*) OVER (PARTITION BY tenant_id, actor_id ORDER BY created_at RANGE BETWEEN INTERVAL '1 minute' PRECEDING AND CURRENT ROW)`) over `READ` events on `vault_secrets`.
- **MITRE ATT&CK / OWASP:**
  - MITRE: `T1530` (Data from Cloud Storage) / `T1020` (Automated Exfiltration)
  - OWASP API Security: `API3:2023` (Broken Object Property Level Authorization) / `API4:2023` (Unrestricted Resource Consumption)
- **Active Response:** `REVOKE_API_KEY` — sets `api_keys.is_revoked = true` for the offending `api_key_id` and records an `ADMIN` audit event signed with `SIEM_ROW_SIGNING_KEY`.
- **False Positive Scenarios:** Legitimate batch migration or backup jobs reading many secrets in a short window. Mitigation: tune `organizations.exfil_threshold_per_min` per tenant.
- **Auto-Action Risk:** Revoking a production service's API key can cause temporary service disruption until a new key is provisioned.

---

## 2. `BRUTE_FORCE_IP`
- **Severity:** `HIGH`
- **Default Threshold:** `10` `AUTH_FAIL` events from the same IPv4 `/32` or IPv6 `/64` prefix (`network(set_masklen(ip_address, 64))`) within `60` seconds.
- **Detection Logic:** Normalizes source IPs to `/32` (IPv4) or `/64` (IPv6) so rotating host addresses inside a single IPv6 `/64` allocation cannot evade detection, using the partial expression index `audit_logs_authfail_subnet_time`.
- **MITRE ATT&CK / OWASP:**
  - MITRE: `T1110.001` (Brute Force: Password Guessing / API Key Guessing)
  - OWASP API Security: `API2:2023` (Broken Authentication)
- **Active Response:** `BLOCK_IP` — inserts or extends the `/32` or `/64` CIDR in `blocked_ips` (enforced via `client_ip <<= blocked_ips.ip_address` backed by a GiST `inet_ops` index) with a `900`-second TTL, unless the CIDR overlaps `SIEM_IP_ALLOWLIST` (`action_taken = 'ALLOWLISTED'`).
- **False Positive Scenarios:** Multiple users/services behind a shared corporate NAT, IPv6 `/64` LAN, or reverse proxy failing authentication simultaneously.
- **Auto-Action Risk:** Blocking a shared NAT/gateway or `/64` locks out all legitimate clients behind it. `SIEM_IP_ALLOWLIST` mitigates this for known local/gateway CIDRs.

---

## 3. `CRED_STUFFING`
- **Severity:** `HIGH`
- **Default Threshold:** `5` distinct `key_prefix` values (`target_resource`) in `AUTH_FAIL` events from the same IPv4 `/32` or IPv6 `/64` prefix within `60` seconds.
- **Detection Logic:** Uses `CROSS JOIN LATERAL` to count `COUNT(DISTINCT target_resource)` per normalized `/32` or `/64` subnet over the sliding window (PostgreSQL does not support `COUNT(DISTINCT ...) OVER (...)` in window functions).
- **MITRE ATT&CK / OWASP:**
  - MITRE: `T1110.004` (Brute Force: Credential Stuffing)
  - OWASP API Security: `API2:2023` (Broken Authentication)
- **Active Response:** `BLOCK_IP` — inserts or extends the `/32` or `/64` CIDR in `blocked_ips` with an `1800`-second TTL (respecting `SIEM_IP_ALLOWLIST`).
- **False Positive Scenarios:** Automated integration tests or misconfigured multi-tenant clients rotating through invalid keys from one IP.
- **Auto-Action Risk:** Same as `BRUTE_FORCE_IP` (shared NAT/gateway lockout).

---

## 4. `BRUTE_FORCE_KEY`
- **Severity:** `HIGH`
- **Default Threshold:** `10` `AUTH_FAIL` events targeting the same `key_prefix` (`target_resource`) within `300` seconds.
- **Detection Logic:** Groups `AUTH_FAIL` events by `target_resource` (`key_prefix`) within the sliding window.
- **MITRE ATT&CK / OWASP:**
  - MITRE: `T1110.001` (Brute Force)
  - OWASP API Security: `API2:2023` (Broken Authentication)
- **Active Response:** **None (`ALERT_ONLY`)**.
- **Design Tradeoff (Why No Auto-Revoke):** An API key's 8-character prefix (`zt_<prefix8>_...`) is not a secret and may appear in logs or be guessed. If `BRUTE_FORCE_KEY` automatically revoked the key, an unauthenticated attacker could deliberately send failed requests with a victim's prefix to cause a Denial-of-Service (DoS) against that key.
- **False Positive Scenarios:** A misconfigured client retrying an expired/rotated key.

---

## 5. `CROSS_TENANT_PROBE`
- **Severity:** `CRITICAL`
- **Default Threshold:** `3` `POLICY_VIOLATION` events by the same `actor_id` within `300` seconds.
- **Detection Logic:** Groups `POLICY_VIOLATION` events by `(tenant_id, actor_id, api_key_id)` within the sliding window.
- **MITRE ATT&CK / OWASP:**
  - MITRE: `T1078` (Valid Accounts) / `T1087` (Account Discovery)
  - OWASP API Security: `API1:2023` (Broken Object Level Authorization - BOLA)
- **Active Response:** `REVOKE_API_KEY` — revokes the offending `api_key_id`.
- **False Positive Scenarios:** A buggy client passing stale or wrong `secret_id` UUIDs repeatedly, or a developer testing role permissions.
- **Auto-Action Risk:** Revoking the API key immediately blocks the actor; acceptable because repeated BOLA/403 probes indicate either compromise or severe misconfiguration.

---

## 6. `INTEGRITY_FAILURE`
- **Severity:** `CRITICAL`
- **Default Threshold:** `1` `ADMIN` event with `target_resource LIKE 'integrity:%'`.
- **Detection Logic:** Scans for `ADMIN` audit rows emitted by the API when AES-GCM decryption raises `InvalidTag` or `UnknownKeyVersionError`.
- **MITRE ATT&CK / OWASP:**
  - MITRE: `T1565.001` (Data Manipulation: Stored Data Manipulation)
  - OWASP API Security: `API8:2023` (Security Misconfiguration / Cryptographic Failure)
- **Active Response:** `ALERT_ONLY` — alerts operators immediately without mutating data.
- **False Positive Scenarios:** Key rotation misconfiguration (e.g., removing an old KEK before `rotate_kek.py` finishes).

---

## 7. `DEFAULT_PARTITION_HIT`
- **Severity:** `LOW`
- **Default Threshold:** `1` row in `audit_logs_default`.
- **Detection Logic:** Checks `audit_logs_default` for any rows that fell outside monthly partitions.
- **MITRE ATT&CK / OWASP:**
  - MITRE: `T1562.001` (Impair Defenses) — operational indicator of missing partition maintenance.
- **Active Response:** `ALERT_ONLY` — alerts operators to run `create_audit_partitions()`.
- **False Positive Scenarios:** Backdated test data or delayed partition creation at month boundaries.

---

## 8. `CHAIN_INTEGRITY`
- **Severity:** `CRITICAL`
- **Default Threshold:** `1` violation detected by `backend/app/siem/verifier.py`.
- **Detection Logic:** 9-point cryptographic and structural verification of `audit_logs` and `anchors/anchors.jsonl` (sequence continuity, `prev_hash`, `curr_hash`, anchor match, truncation, anchor signatures/chain, trigger enabled, `app_sig` authenticity, and `REPLAYED_ROW` duplicate `app_sig` detection).
- **MITRE ATT&CK / OWASP:**
  - MITRE: `T1070.002` (Indicator Removal: Clear Linux or Mac System Logs) / `T1565` (Data Manipulation)
- **Active Response:** `ALERT_ONLY` — raises a `CRITICAL` alert in `security_alerts`.

---

## 9. `EVIDENCE_TAMPERED`
- **Severity:** `CRITICAL`
- **Default Threshold:** `1` forged or replayed (`app_sig`) row inside a candidate SIEM detection window.
- **Detection Logic:** Before taking any automated response (`REVOKE_API_KEY` or `BLOCK_IP`), `backend/app/siem/response.py` verifies every candidate row's Ed25519 `app_sig` (`AUDIT_ROW_PUBLIC_KEY` / `SIEM_ROW_PUBLIC_KEY`), that `created_at` is within 5s of the signed `signed_at`, and checks `DISTINCT app_sig` uniqueness both within the window and against prior `audit_logs` rows.
- **MITRE ATT&CK / OWASP:**
  - MITRE: `T1565.001` (Stored Data Manipulation)
- **Active Response:** `SUPPRESSED_TAMPERED_EVIDENCE` — suppresses the destructive automated action so a rogue DBA cannot frame an innocent API key or IP via replica-mode replay/forgery, and emits a `CRITICAL` alert.
