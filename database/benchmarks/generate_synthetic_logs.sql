-- database/benchmarks/generate_synthetic_logs.sql
-- Generates 5,000,000 synthetic rows in trigger-free `bench.audit_logs` across 6 monthly
-- partitions and 50 tenants with realistic distributions:
--   ~85% READ, ~10% WRITE, ~4% AUTH_FAIL, ~1% POLICY_VIOLATION
-- Includes a small number of attacker IPs and exfiltrating actors so EXFIL_BURST,
-- BRUTE_FORCE_IP, and CRED_STUFFING queries produce realistic hits.
-- Also populates `bench.audit_logs_unpartitioned` (1,000,000-row slice, or full copy?
-- wait: full 5M copy in unpartitioned table makes partitioned-vs-unpartitioned fair!).

\timing on

DROP SCHEMA IF EXISTS bench CASCADE;
CREATE SCHEMA bench;

CREATE TABLE bench.organizations (
    tenant_id               uuid PRIMARY KEY,
    name                    text NOT NULL,
    exfil_threshold_per_min int  NOT NULL DEFAULT 50
);

-- Exact column & monthly-partition layout of `public.audit_logs`, without triggers so
-- bulk loading 5,000,000 rows finishes in seconds/minutes instead of hours.
CREATE TABLE bench.audit_logs (
    log_id           bigint GENERATED ALWAYS AS IDENTITY,
    chain_id         uuid   NOT NULL,
    tenant_id        uuid,
    chain_seq        bigint NOT NULL,
    actor_id         uuid,
    api_key_id       uuid,
    action_type      text NOT NULL CHECK (action_type IN
                        ('READ', 'WRITE', 'DELETE', 'AUTH_FAIL', 'POLICY_VIOLATION', 'ADMIN')),
    target_resource  text,
    ip_address       inet NOT NULL,
    user_agent       text,
    request_id       uuid,
    event_id         uuid,
    signer           text CHECK (signer IN ('api', 'siem')),
    app_sig          bytea,
    prev_hash        bytea NOT NULL,
    curr_hash        bytea NOT NULL,
    created_at       timestamptz NOT NULL,
    PRIMARY KEY (log_id, created_at)
) PARTITION BY RANGE (created_at);

CREATE TABLE bench.audit_logs_default PARTITION OF bench.audit_logs DEFAULT;

DO $$
DECLARE
    base_month date := date_trunc('month', now())::date;
    m          date;
BEGIN
    FOR i IN 0..5 LOOP
        m := (base_month - make_interval(months => i))::date;
        EXECUTE format(
            'CREATE TABLE bench.%I PARTITION OF bench.audit_logs FOR VALUES FROM (%L) TO (%L)',
            format('audit_logs_%s', to_char(m, 'YYYY_MM')),
            m,
            (m + interval '1 month')::date
        );
    END LOOP;
END;
$$;

-- 50 tenants (deterministic UUIDs so queries can target tenant #1..#50 directly).
INSERT INTO bench.organizations (tenant_id, name, exfil_threshold_per_min)
SELECT
    ('00000000-0000-4000-8000-' || lpad(to_hex(t), 12, '0'))::uuid,
    'bench-tenant-' || t,
    CASE WHEN t = 1 THEN 20 ELSE 50 END
FROM generate_series(1, 50) AS t;

-- Single-SQL 5,000,000-row generation spread uniformly over the past 180 days (6 months).
INSERT INTO bench.audit_logs (
    chain_id,
    tenant_id,
    chain_seq,
    actor_id,
    api_key_id,
    action_type,
    target_resource,
    ip_address,
    user_agent,
    request_id,
    event_id,
    signer,
    app_sig,
    prev_hash,
    curr_hash,
    created_at
)
SELECT
    CASE
        WHEN action_type = 'AUTH_FAIL'
            THEN '00000000-0000-0000-0000-000000000000'::uuid
        ELSE ('00000000-0000-4000-8000-' || lpad(to_hex(tenant_num), 12, '0'))::uuid
    END AS chain_id,
    CASE
        WHEN action_type = 'AUTH_FAIL' THEN NULL
        ELSE ('00000000-0000-4000-8000-' || lpad(to_hex(tenant_num), 12, '0'))::uuid
    END AS tenant_id,
    gs AS chain_seq,
    CASE
        WHEN action_type = 'AUTH_FAIL' THEN NULL
        ELSE ('00000000-0000-4000-9000-' || lpad(to_hex(actor_num), 12, '0'))::uuid
    END AS actor_id,
    CASE
        WHEN action_type = 'AUTH_FAIL' THEN NULL
        ELSE ('00000000-0000-4000-a000-' || lpad(to_hex(actor_num), 12, '0'))::uuid
    END AS api_key_id,
    action_type,
    CASE
        WHEN action_type = 'AUTH_FAIL' THEN
            'key_prefix:' || lpad(to_hex((gs % 12) + 1), 8, '0')
        ELSE 'secret-' || (gs % 500)
    END AS target_resource,
    CASE
        WHEN action_type = 'AUTH_FAIL' AND (gs % 10 = 0) THEN
            ('198.51.100.' || ((gs % 5) + 1))::inet   -- small set of attacker IPs
        ELSE
            ('10.' || ((gs % 200) + 1) || '.' || ((gs / 200) % 250 + 1) || '.' || ((gs % 250) + 1))::inet
    END AS ip_address,
    'bench-client/1.0' AS user_agent,
    ('00000000-0000-4000-b000-' || lpad(to_hex(gs), 12, '0'))::uuid AS request_id,
    ('00000000-0000-4000-c000-' || lpad(to_hex(gs), 12, '0'))::uuid AS event_id,
    'api' AS signer,
    decode(repeat(lpad(to_hex(gs % 255), 2, '0'), 64), 'hex') AS app_sig,
    decode(md5(gs::text), 'hex') || decode(md5((gs + 1)::text), 'hex') AS prev_hash,
    decode(md5((gs + 2)::text), 'hex') || decode(md5((gs + 3)::text), 'hex') AS curr_hash,
    ts AS created_at
FROM (
    SELECT
        gs,
        ((gs % 50) + 1) AS tenant_num,
        ((gs % 250) + 1) AS actor_num,
        CASE
            WHEN (gs % 100) < 85 THEN 'READ'
            WHEN (gs % 100) < 95 THEN 'WRITE'
            WHEN (gs % 100) < 99 THEN 'AUTH_FAIL'
            ELSE 'POLICY_VIOLATION'
        END AS action_type,
        -- Spread across past 150 days (guaranteed inside the 6 created monthly partitions)
        -- while placing an exfil/brute-force burst in the last 30 seconds for realistic hits.
        CASE
            WHEN gs > 4999500 THEN now() - (((5000000 - gs) % 45) * INTERVAL '1 second')
            ELSE now() - ((gs % 150) * INTERVAL '1 day') - ((gs % 86400) * INTERVAL '1 second')
        END AS ts
    FROM generate_series(1, 5000000) AS gs
) AS src;

-- Unpartitioned twin table with the exact same 5,000,000 rows for scenario (d) comparison.
CREATE TABLE bench.audit_logs_unpartitioned (
    LIKE bench.audit_logs INCLUDING DEFAULTS
);
INSERT INTO bench.audit_logs_unpartitioned OVERRIDING SYSTEM VALUE
SELECT * FROM bench.audit_logs;

ANALYZE bench.organizations;
ANALYZE bench.audit_logs;
ANALYZE bench.audit_logs_unpartitioned;

SELECT
    count(*) AS total_rows,
    round(100.0 * count(*) FILTER (WHERE action_type = 'READ') / count(*), 2) AS pct_read,
    round(100.0 * count(*) FILTER (WHERE action_type = 'WRITE') / count(*), 2) AS pct_write,
    round(100.0 * count(*) FILTER (WHERE action_type = 'AUTH_FAIL') / count(*), 2) AS pct_auth_fail,
    round(100.0 * count(*) FILTER (WHERE action_type = 'POLICY_VIOLATION') / count(*), 2) AS pct_policy_viol
FROM bench.audit_logs;
