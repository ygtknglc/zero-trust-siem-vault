-- 02_schema_and_partitions.sql
-- Tables, monthly partitions for audit_logs, and indexes.
-- Everything is created as vault_owner so no application role ever owns a table.

GRANT USAGE, CREATE ON SCHEMA public TO vault_owner;
SET ROLE vault_owner;

-- ---------------------------------------------------------------- tenants
CREATE TABLE organizations (
    tenant_id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name                     text NOT NULL UNIQUE,
    exfil_threshold_per_min  int  NOT NULL DEFAULT 50,
    authfail_threshold       int  NOT NULL DEFAULT 10,
    created_at               timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
    user_id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       uuid NOT NULL REFERENCES organizations (tenant_id),
    email           text NOT NULL,
    role            text NOT NULL CHECK (role IN ('tenant_admin', 'developer', 'auditor')),
    is_revoked      boolean NOT NULL DEFAULT false,
    revoked_at      timestamptz,
    revoked_reason  text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, email)
);

CREATE TABLE api_keys (
    key_id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       uuid NOT NULL REFERENCES organizations (tenant_id),
    user_id         uuid NOT NULL REFERENCES users (user_id),
    key_prefix      text NOT NULL UNIQUE,   -- first 8 chars, used for lookup
    key_hash        text NOT NULL,          -- SHA-256 of the full key
    is_revoked      boolean NOT NULL DEFAULT false,
    revoked_at      timestamptz,
    revoked_reason  text,
    last_used_at    timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------------ vault
CREATE TABLE vault_secrets (
    secret_id    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    uuid NOT NULL REFERENCES organizations (tenant_id),
    secret_name  text NOT NULL,
    ciphertext   bytea NOT NULL,
    iv_nonce     bytea NOT NULL,   -- 12 bytes
    auth_tag     bytea NOT NULL,   -- 16 bytes
    wrapped_dek  bytea NOT NULL,
    dek_nonce    bytea NOT NULL,
    key_version  int   NOT NULL,
    created_by   uuid REFERENCES users (user_id),
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, secret_name)
);

-- ------------------------------------------------------------ audit chain
-- chain_seq / prev_hash / curr_hash are filled by a BEFORE INSERT trigger (phase F4).
CREATE TABLE audit_logs (
    log_id           bigint GENERATED ALWAYS AS IDENTITY,
    chain_id         uuid   NOT NULL,   -- tenant id, or the all-zero SYSTEM chain id
    tenant_id        uuid,              -- NULL when tenant unknown (e.g. AUTH_FAIL)
    chain_seq        bigint NOT NULL,
    actor_id         uuid,
    api_key_id       uuid,
    action_type      text NOT NULL CHECK (action_type IN
                        ('READ', 'WRITE', 'DELETE', 'AUTH_FAIL', 'POLICY_VIOLATION', 'ADMIN')),
    target_resource  text,
    ip_address       inet NOT NULL,
    user_agent       text,
    request_id       uuid,
    event_id         uuid,             -- per-row UUID guaranteeing unique deterministic Ed25519 app_sig
    signer           text CHECK (signer IN ('api', 'siem')),
    app_sig          bytea,            -- Ed25519 signature by `api` or `siem`
    signed_at        timestamptz,      -- writer's clock, covered by app_sig; must match created_at
    prev_hash        bytea NOT NULL,
    curr_hash        bytea NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- the partition key must be part of the primary key
    PRIMARY KEY (log_id, created_at)
) PARTITION BY RANGE (created_at);

-- Chain heads: concurrency lock + latest hash. No application role gets any privilege.
CREATE TABLE chain_head (
    chain_id    uuid PRIMARY KEY,
    last_seq    bigint NOT NULL,
    last_hash   bytea  NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE chain_anchors (
    anchor_id   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    chain_id    uuid   NOT NULL,
    chain_seq   bigint NOT NULL,
    curr_hash   bytea  NOT NULL,
    signature   bytea  NOT NULL,
    anchored_at timestamptz NOT NULL DEFAULT now()
);

-- -------------------------------------------------------------------- SIEM
CREATE TABLE detection_rules (
    rule_id         text PRIMARY KEY,
    enabled         boolean NOT NULL DEFAULT true,
    severity        text NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    window_seconds  int,
    threshold       int,
    params          jsonb NOT NULL DEFAULT '{}'::jsonb,
    mitre_id        text,
    description     text
);

CREATE TABLE security_alerts (
    alert_id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id       text NOT NULL REFERENCES detection_rules (rule_id),
    tenant_id     uuid,
    severity      text NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    actor_id      uuid,
    ip_address    inet,
    evidence      jsonb NOT NULL DEFAULT '{}'::jsonb,
    action_taken  text NOT NULL DEFAULT 'NONE',
    dedup_key     text NOT NULL UNIQUE,
    status        text NOT NULL DEFAULT 'OPEN',
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE blocked_ips (
    ip_address        inet PRIMARY KEY,
    reason            text,
    blocked_until     timestamptz,
    created_by_alert  uuid REFERENCES security_alerts (alert_id)
);

CREATE TABLE siem_state (
    rule_id               text PRIMARY KEY REFERENCES detection_rules (rule_id),
    last_processed_log_id bigint NOT NULL DEFAULT 0,
    updated_at            timestamptz NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------- partitions
-- Safety net for unexpected timestamps (SIEM raises a LOW alert on rows here).
CREATE TABLE audit_logs_default PARTITION OF audit_logs DEFAULT;

-- Idempotent: creates partitions for the current month and `months_ahead` months ahead.
CREATE FUNCTION create_audit_partitions(months_ahead int)
RETURNS int
LANGUAGE plpgsql
SECURITY DEFINER  -- runs as vault_owner, so every partition is owned by vault_owner
SET search_path = pg_catalog, public
AS $$
DECLARE
    first_month date := date_trunc('month', now())::date;
    m           date;
    created     int := 0;
    part_name   text;
BEGIN
    FOR i IN 0..months_ahead LOOP
        m := (first_month + make_interval(months => i))::date;
        part_name := format('audit_logs_%s', to_char(m, 'YYYY_MM'));
        IF to_regclass(format('public.%I', part_name)) IS NULL THEN
            EXECUTE format(
                'CREATE TABLE public.%I PARTITION OF public.audit_logs FOR VALUES FROM (%L) TO (%L)',
                part_name, m, (m + interval '1 month')::date);
            created := created + 1;
        END IF;
    END LOOP;
    RETURN created;
END;
$$;

-- Past 3 months (explicit, same naming scheme) + current + next 3 months.
DO $$
DECLARE
    m date;
BEGIN
    FOR i IN 1..3 LOOP
        m := (date_trunc('month', now()) - make_interval(months => i))::date;
        EXECUTE format(
            'CREATE TABLE IF NOT EXISTS public.%I PARTITION OF public.audit_logs FOR VALUES FROM (%L) TO (%L)',
            format('audit_logs_%s', to_char(m, 'YYYY_MM')), m, (m + interval '1 month')::date);
    END LOOP;
END;
$$;
SELECT create_audit_partitions(3);

-- ---------------------------------------------------------------- indexes
CREATE INDEX audit_logs_created_at_brin
    ON audit_logs USING brin (created_at);
CREATE INDEX audit_logs_tenant_ip_time
    ON audit_logs (tenant_id, ip_address, created_at);
CREATE INDEX audit_logs_tenant_actor_action_time
    ON audit_logs (tenant_id, actor_id, action_type, created_at);
CREATE INDEX audit_logs_chain_seq
    ON audit_logs (chain_id, chain_seq);
CREATE INDEX audit_logs_authfail_ip_time
    ON audit_logs (ip_address, created_at) WHERE action_type = 'AUTH_FAIL';
CREATE INDEX audit_logs_authfail_subnet_time
    ON audit_logs (
        (CASE WHEN pg_catalog.family(ip_address) = 6
              THEN pg_catalog.network(pg_catalog.set_masklen(ip_address, 64))
              ELSE pg_catalog.network(pg_catalog.set_masklen(ip_address, 32))
         END),
        created_at
    ) WHERE action_type = 'AUTH_FAIL';
CREATE INDEX audit_logs_app_sig
    ON audit_logs (app_sig) WHERE app_sig IS NOT NULL;
CREATE INDEX blocked_ips_ip_gist
    ON blocked_ips USING gist (ip_address inet_ops);

RESET ROLE;
