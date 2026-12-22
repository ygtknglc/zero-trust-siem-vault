# Architecture & Entity-Relationship Design

## 1. Component Architecture & Key Isolation

Zero Trust SIEM Vault enforces strict **key and privilege separation** across containers and PostgreSQL roles so that compromising any single layer does not expose both secret plaintexts and audit integrity.

```mermaid
flowchart LR
    subgraph ClientSide["Client / Simulator Networks"]
        User["Legitimate Client\n(vault_net: 172.28.10.2)"]
        Attacker["Simulated Attackers\n(sim_bf_net / sim_cs_net)"]
    end

    subgraph APIContainer["api container (vault_app_role)"]
        FastAPI["FastAPI + Async Pool\n(tenant_transaction)"]
        Crypto["AES-256-GCM Envelope\nVAULT_KEK_V*"]
        ApiKey["AUDIT_ROW_SIGNING_KEY\n(Ed25519 private)"]
    end

    subgraph DBContainer["db container (PostgreSQL 16)"]
        Tables["RLS + FORCE RLS Tables\n(owned by vault_owner)"]
        Trigger["BEFORE INSERT Trigger\nchain_head FOR UPDATE + SHA-256"]
        Notify["AFTER INSERT NOTIFY\naudit_events"]
    end

    subgraph SIEMContainer["siem container (siem_worker_role)"]
        Rules["Rule Engine & Active Response\n(SIEM_ROW_SIGNING_KEY)"]
        Verifier["9-Point Verifier\n(AUDIT_ROW_PUBLIC_KEY,\nANCHOR_PUBLIC_KEY)"]
        Anchor["Anchor Writer\n(ANCHOR_SIGNING_KEY)"]
    end

    AnchorsVol[("anchors volume\nanchors.jsonl\n(mounted ONLY by siem)")]

    User --> FastAPI
    Attacker --> FastAPI
    FastAPI --> Crypto
    FastAPI --> ApiKey
    FastAPI -->|"vault_app_role\n(no UPDATE/DELETE on audit_logs)"| Tables
    Tables --> Trigger --> Notify
    Notify -->|"LISTEN audit_events"| Rules
    Rules -->|"log_siem_action()"| Tables
    Verifier -->|"SELECT audit_logs\n(zero access to vault_secrets)"| Tables
    Anchor -->|"fsync append-only"| AnchorsVol
    Verifier -->|"reads & verifies"| AnchorsVol
```

### Role & Secret Matrix

| Component / Role | PostgreSQL Privileges | Secrets / Keys Held | Explicitly Denied |
|---|---|---|---|
| `vault_owner` (`NOLOGIN`) | Owns all tables, partitions, triggers, `SECURITY DEFINER` functions | None | Cannot log in |
| `vault_app_role` (`api`) | `SELECT/INSERT/UPDATE/DELETE` on `vault_secrets` (RLS); column-restricted `INSERT` on `audit_logs`; `EXECUTE` on `lookup_api_key`, `log_auth_failure`, `secret_exists` | `VAULT_KEK_V*`, `AUDIT_ROW_SIGNING_KEY` | No `UPDATE`/`DELETE` on `audit_logs`; no `chain_head`; no `ANCHOR_*` or `SIEM_ROW_*` keys |
| `siem_worker_role` (`siem`) | `SELECT` on `audit_logs`, `users`, `api_keys`, `organizations`, `detection_rules`; `UPDATE (is_revoked, revoked_at, revoked_reason)` on `users`, `api_keys`; `INSERT/UPDATE` on `blocked_ips`, `security_alerts`, `siem_state`; `EXECUTE` on `log_siem_action` | `ANCHOR_SIGNING_KEY`, `ANCHOR_PUBLIC_KEY`, `AUDIT_ROW_PUBLIC_KEY`, `SIEM_ROW_SIGNING_KEY`, `SIEM_ROW_PUBLIC_KEY` | **Zero** RLS policies / access to `vault_secrets`; no `VAULT_KEK_*`; no `AUDIT_ROW_SIGNING_KEY` |
| `vault_kms_role` (CLI) | `SELECT (secret_id, tenant_id, wrapped_dek, dek_nonce, key_version)` & `UPDATE (wrapped_dek, dek_nonce, key_version)` on `vault_secrets` | `VAULT_KEK_V*` (during `rotate_kek.py`) | Cannot read `ciphertext`, `iv_nonce`, `auth_tag`, or `secret_name`; cannot `DELETE` |
| `auditor_ro_role` | Tenant-scoped `SELECT` on `audit_logs`, `security_alerts` (RLS) | None | Read-only; no access to `vault_secrets` |

---

## 2. Entity-Relationship Diagram (EER)

```mermaid
erDiagram
    organizations {
        uuid tenant_id PK
        text name UK
        int exfil_threshold_per_min
        int authfail_threshold
        timestamptz created_at
    }

    users {
        uuid user_id PK
        uuid tenant_id FK
        text email
        text role
        boolean is_revoked
        timestamptz revoked_at
        text revoked_reason
        timestamptz created_at
    }

    api_keys {
        uuid key_id PK
        uuid tenant_id FK
        uuid user_id FK
        text key_prefix UK
        text key_hash
        boolean is_revoked
        revoked_at timestamptz
        text revoked_reason
        timestamptz last_used_at
        timestamptz created_at
    }

    vault_secrets {
        uuid secret_id PK
        uuid tenant_id FK
        text secret_name
        bytea ciphertext
        bytea iv_nonce
        bytea auth_tag
        bytea wrapped_dek
        bytea dek_nonce
        int key_version
        uuid created_by FK
        timestamptz created_at
        timestamptz updated_at
    }

    audit_logs {
        bigint log_id PK
        timestamptz created_at PK
        uuid chain_id
        uuid tenant_id
        bigint chain_seq
        uuid actor_id
        uuid api_key_id
        text action_type
        text target_resource
        inet ip_address
        text user_agent
        uuid request_id
        uuid event_id
        text signer
        bytea app_sig
        timestamptz signed_at
        bytea prev_hash
        bytea curr_hash
    }

    chain_head {
        uuid chain_id PK
        bigint last_seq
        bytea last_hash
        timestamptz updated_at
    }

    chain_anchors {
        bigint anchor_id PK
        uuid chain_id
        bigint chain_seq
        bytea curr_hash
        bytea signature
        timestamptz anchored_at
    }

    detection_rules {
        text rule_id PK
        boolean enabled
        text severity
        int window_seconds
        int threshold
        jsonb params
        text mitre_id
        text description
    }

    security_alerts {
        uuid alert_id PK
        text rule_id FK
        uuid tenant_id
        text severity
        uuid actor_id
        inet ip_address
        jsonb evidence
        text action_taken
        text dedup_key UK
        text status
        timestamptz created_at
    }

    blocked_ips {
        inet ip_address PK
        text reason
        timestamptz blocked_until
        uuid created_by_alert FK
    }

    siem_state {
        text rule_id PK,FK
        bigint last_processed_log_id
        timestamptz updated_at
    }

    organizations ||--o{ users : "has"
    organizations ||--o{ api_keys : "owns"
    organizations ||--o{ vault_secrets : "isolates"
    users ||--o{ api_keys : "authenticates_with"
    users ||--o{ vault_secrets : "created_by"
    detection_rules ||--o{ security_alerts : "triggers"
    detection_rules ||--|| siem_state : "tracks_cursor"
    security_alerts ||--o{ blocked_ips : "enforces"
```

---

## 3. Sequence Diagrams

### 3.1 Secret Read & Atomic In-Transaction Audit

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant API as FastAPI (vault_app_role)
    participant DB as PostgreSQL 16 (RLS + Trigger)

    C->>API: GET /v1/secrets/{id} (X-API-Key)
    API->>DB: SELECT 1 FROM blocked_ips WHERE client_ip <<= ip_address
    API->>DB: SELECT * FROM lookup_api_key(prefix)
    API->>API: hmac.compare_digest(sha256(key), key_hash)
    API->>DB: BEGIN + set_config('app.current_tenant_id', tenant_id, true)
    API->>DB: SELECT secret_id, ciphertext, iv_nonce, auth_tag, wrapped_dek, dek_nonce, key_version
    alt Secret not found (missing or belongs to another tenant)
        API->>DB: ROLLBACK
        API->>DB: SELECT secret_exists(id)
        opt Secret exists in another tenant (BOLA)
            API->>DB: Separate TX: INSERT POLICY_VIOLATION (signed app_sig) + COMMIT
        end
        API-->>C: 404 Not Found
    else Secret found
        API->>API: Unwrap DEK (KEK_vN, wrap_aad) + Decrypt (DEK, data_aad)
        alt InvalidTag / UnknownKeyVersionError
            API->>DB: ROLLBACK
            API->>DB: Separate TX: INSERT ADMIN 'integrity:{id}' + COMMIT
            API-->>C: 500 Integrity check failed
        else Decryption OK
            API->>API: Sign audit row (event_id, signer='api', AUDIT_ROW_SIGNING_KEY)
            API->>DB: INSERT INTO audit_logs (action='READ', app_sig, ...)
            DB->>DB: BEFORE INSERT: lock chain_head FOR UPDATE -> compute prev_hash/curr_hash
            DB->>DB: AFTER INSERT: NOTIFY audit_events
            API->>DB: COMMIT
            API-->>C: 200 OK (plaintext)
        end
    end
```

### 3.2 SIEM Detection -> Evidence Verification -> Active Response

```mermaid
sequenceDiagram
    autonumber
    participant DB as PostgreSQL 16
    participant W as SIEM Worker (siem_worker_role)
    participant Q as queries.py / response.py

    DB-->>W: NOTIFY audit_events (1s debounce) + 10s safety poll
    W->>DB: Compute time-bounded lookback `since` (window + MAX_TX_SECONDS + margin)
    W->>Q: Run parameterized rule SQL (EXFIL_BURST, BRUTE_FORCE_IP, CRED_STUFFING, ...)
    Q-->>W: Candidate detections
    W->>Q: Fetch window evidence rows & verify Ed25519 app_sig + DISTINCT app_sig
    alt Forged or replayed row detected in window
        W->>DB: INSERT security_alerts (EVIDENCE_TAMPERED, SUPPRESSED_TAMPERED_EVIDENCE)
        Note right of W: Destructive action is SUPPRESSED!
    else All candidate evidence genuine & unique
        W->>DB: BEGIN TX
        W->>DB: INSERT INTO security_alerts ... ON CONFLICT (dedup_key) DO NOTHING
        opt New alert inserted (not duplicate)
            W->>DB: REVOKE_API_KEY (api_keys.is_revoked=true) or BLOCK_IP (blocked_ips /32 or /64)
            W->>DB: SELECT log_siem_action(..., signer='siem', app_sig)
        end
        W->>DB: COMMIT TX
    end
    W->>DB: UPDATE siem_state SET last_processed_log_id = upper
```

### 3.3 External Ed25519 Anchoring & 9-Point Verification

```mermaid
sequenceDiagram
    autonumber
    participant DB as PostgreSQL 16
    participant A as anchor.py
    participant F as anchors.jsonl (anchors volume)
    participant V as verifier.py

    loop Every ANCHOR_INTERVAL_SECONDS (60s)
        A->>F: Read latest (chain_seq, curr_hash) & last line SHA-256
        A->>DB: SELECT DISTINCT ON (chain_id) chain_id, chain_seq, curr_hash ORDER BY chain_seq DESC
        opt chain_seq strictly greater than prior anchored seq
            A->>A: Sign canonical JSON + prev_anchor_hash with ANCHOR_SIGNING_KEY
            A->>F: Append JSONL + flush + fsync
            A->>DB: Mirror to chain_anchors (tripwire only)
        end
    end

    loop Every 30s (incremental) / 300s (full from seq=1)
        V->>F: Verify Check 6 (Ed25519 signatures + prev_anchor_hash chain)
        V->>DB: Check 6 tripwires (chain_anchors mirror + file age), Check 7 (pg_trigger.tgenabled)
        V->>DB: Stream rows -> Checks 1-5 (seq, prev_hash, curr_hash, anchor, truncation)
        V->>V: Check 8 (Ed25519 app_sig by signer='api'|'siem')
        V->>DB: Check 9 (REPLAYED_ROW duplicate app_sig scan)
        opt Any violation found
            V->>DB: INSERT security_alerts (CHAIN_INTEGRITY, CRITICAL, dedup_key)
        end
    end
```
