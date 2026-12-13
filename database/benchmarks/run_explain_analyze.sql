-- database/benchmarks/run_explain_analyze.sql
-- Fair, warmed-up benchmark suite (1 warmup + 5 measured runs -> median) with
-- explicit plan forcing (`SET LOCAL`) and `VACUUM (ANALYZE)` so hint-bit writes
-- and unintended PK/composite index choices never skew comparisons.

\pset pager off
\timing on

SELECT version() AS postgres_version;
SELECT pg_size_pretty(pg_total_relation_size('bench.audit_logs')) AS partitioned_table_size_before_indexes,
       pg_size_pretty(pg_total_relation_size('bench.audit_logs_unpartitioned')) AS unpartitioned_table_size;

-- Clean up any secondary indexes from an earlier run so Phase 1 is truly unindexed.
DROP INDEX IF EXISTS bench.bench_created_at_brin;
DROP INDEX IF EXISTS bench.bench_created_at_btree;
DROP INDEX IF EXISTS bench.bench_tenant_actor_action_time;
DROP INDEX IF EXISTS bench.bench_chain_seq;
DROP INDEX IF EXISTS bench.bench_authfail_full_ip_time;
DROP INDEX IF EXISTS bench.bench_authfail_partial_subnet_time;

-- Set all hint bits and refresh planner statistics on both tables before measuring.
VACUUM (ANALYZE) bench.audit_logs;
VACUUM (ANALYZE) bench.audit_logs_unpartitioned;

CREATE TABLE IF NOT EXISTS bench.bench_summary (
    seq_no         int GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scenario       text NOT NULL,
    plan_mode      text NOT NULL,
    median_ms      numeric(10,3) NOT NULL,
    min_ms         numeric(10,3) NOT NULL,
    max_ms         numeric(10,3) NOT NULL,
    shared_hit     bigint NOT NULL,
    shared_read    bigint NOT NULL,
    temp_written   bigint NOT NULL,
    root_node      text NOT NULL
);
TRUNCATE bench.bench_summary RESTART IDENTITY;

CREATE OR REPLACE FUNCTION bench.run_5x_warm(
    p_scenario   text,
    p_plan_mode  text,
    p_setup_sql  text,
    p_query_sql  text
) RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    v_json      jsonb;
    v_times     numeric[] := ARRAY[]::numeric[];
    v_exec_ms   numeric;
    v_hit       bigint;
    v_read      bigint;
    v_temp_w    bigint;
    v_root      text;
    v_median    numeric;
    v_min       numeric;
    v_max       numeric;
    v_line      text;
BEGIN
    IF p_setup_sql IS NOT NULL AND p_setup_sql <> '' THEN
        EXECUTE p_setup_sql;
    END IF;

    -- 1 warmup execution (not recorded)
    EXECUTE 'EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ' || p_query_sql INTO v_json;

    -- 5 warm executions
    FOR i IN 1..5 LOOP
        EXECUTE 'EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ' || p_query_sql INTO v_json;
        v_exec_ms := (v_json->0->>'Execution Time')::numeric;
        v_times := array_append(v_times, v_exec_ms);
        IF i = 5 THEN
            v_hit    := coalesce((v_json->0->'Plan'->>'Shared Hit Blocks')::bigint, 0);
            v_read   := coalesce((v_json->0->'Plan'->>'Shared Read Blocks')::bigint, 0);
            v_temp_w := coalesce((v_json->0->'Plan'->>'Temp Written Blocks')::bigint, 0);
            v_root   := v_json->0->'Plan'->>'Node Type';
        END IF;
    END LOOP;

    SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY t), min(t), max(t)
    INTO v_median, v_min, v_max
    FROM unnest(v_times) AS t;

    INSERT INTO bench.bench_summary (
        scenario, plan_mode, median_ms, min_ms, max_ms, shared_hit, shared_read, temp_written, root_node
    ) VALUES (
        p_scenario, p_plan_mode, round(v_median, 3), round(v_min, 3), round(v_max, 3),
        v_hit, v_read, v_temp_w, v_root
    );

    RAISE NOTICE '=== [%] (%) | median=% ms (min=% max=%) | root=% | hit=% read=% temp_w=% ===',
        p_scenario, p_plan_mode, round(v_median, 3), round(v_min, 3), round(v_max, 3),
        v_root, v_hit, v_read, v_temp_w;

    -- Emit one full TEXT EXPLAIN (ANALYZE, BUFFERS, SETTINGS) plan for auditability.
    FOR v_line IN EXECUTE 'EXPLAIN (ANALYZE, BUFFERS, SETTINGS) ' || p_query_sql LOOP
        RAISE NOTICE '  %', v_line;
    END LOOP;
END;
$$;

-- ============================================================================
-- PHASE 1: FORCED SEQ SCAN BASELINES (all index scans disabled via SET LOCAL)
-- ============================================================================
BEGIN;
SELECT bench.run_5x_warm(
    'A1_time_range_1h',
    'Forced Seq Scan',
    'SET LOCAL enable_indexscan = off; SET LOCAL enable_indexonlyscan = off; SET LOCAL enable_bitmapscan = off;',
    $$SELECT count(*) FROM bench.audit_logs WHERE created_at >= now() - INTERVAL '1 hour' AND created_at <= now()$$
);
COMMIT;

BEGIN;
SELECT bench.run_5x_warm(
    'B1_exfil_burst',
    'Forced Seq Scan (work_mem=default)',
    'SET LOCAL enable_indexscan = off; SET LOCAL enable_indexonlyscan = off; SET LOCAL enable_bitmapscan = off;',
    $$WITH new_reads AS (
        SELECT min(created_at) AS t0 FROM bench.audit_logs
        WHERE action_type = 'READ' AND log_id > 4999000 AND log_id <= 5000000
      ),
      reads AS (
        SELECT log_id, tenant_id, actor_id, api_key_id, created_at,
               COUNT(*) OVER (
                   PARTITION BY tenant_id, actor_id ORDER BY created_at
                   RANGE BETWEEN (60::float8 * INTERVAL '1 second') PRECEDING AND CURRENT ROW
               ) AS reads_in_window
        FROM bench.audit_logs
        WHERE action_type = 'READ' AND log_id <= 5000000
          AND created_at >= (SELECT t0 FROM new_reads) - (60::float8 * INTERVAL '1 second')
      )
      SELECT DISTINCT ON (r.tenant_id, r.actor_id)
             r.tenant_id, r.actor_id, r.api_key_id, r.reads_in_window,
             r.created_at, r.log_id, o.exfil_threshold_per_min
      FROM reads r JOIN bench.organizations o USING (tenant_id)
      WHERE r.log_id > 4999000 AND r.reads_in_window > o.exfil_threshold_per_min
      ORDER BY r.tenant_id, r.actor_id, r.reads_in_window DESC, r.created_at DESC, r.log_id DESC$$
);
COMMIT;

BEGIN;
SELECT bench.run_5x_warm(
    'C1_brute_force_ip',
    'Forced Seq Scan',
    'SET LOCAL enable_indexscan = off; SET LOCAL enable_indexonlyscan = off; SET LOCAL enable_bitmapscan = off;',
    $$SELECT DISTINCT ON ((CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END))
             pg_catalog.text((CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END)) AS ip_subnet,
             n.created_at, n.log_id, c.cnt
      FROM bench.audit_logs n
      CROSS JOIN LATERAL (
          SELECT count(*) AS cnt FROM bench.audit_logs h
          WHERE h.action_type = 'AUTH_FAIL'
            AND (CASE WHEN pg_catalog.family(h.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(h.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(h.ip_address, 32)) END)
              = (CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END)
            AND h.log_id <= 5000000
            AND h.created_at BETWEEN n.created_at - (60::float8 * INTERVAL '1 second') AND n.created_at
      ) c
      WHERE n.action_type = 'AUTH_FAIL' AND n.log_id > 4999000 AND n.log_id <= 5000000 AND c.cnt >= 10
      ORDER BY (CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END), c.cnt DESC, n.created_at DESC, n.log_id DESC$$
);
COMMIT;

BEGIN;
SELECT bench.run_5x_warm(
    'C1b_cred_stuffing',
    'Forced Seq Scan',
    'SET LOCAL enable_indexscan = off; SET LOCAL enable_indexonlyscan = off; SET LOCAL enable_bitmapscan = off;',
    $$SELECT DISTINCT ON ((CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END))
             pg_catalog.text((CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END)) AS ip_subnet,
             n.created_at, n.log_id, c.distinct_prefixes
      FROM bench.audit_logs n
      CROSS JOIN LATERAL (
          SELECT count(DISTINCT h.target_resource) AS distinct_prefixes FROM bench.audit_logs h
          WHERE h.action_type = 'AUTH_FAIL'
            AND (CASE WHEN pg_catalog.family(h.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(h.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(h.ip_address, 32)) END)
              = (CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END)
            AND h.target_resource LIKE 'key_prefix:%%' AND h.log_id <= 5000000
            AND h.created_at BETWEEN n.created_at - (60::float8 * INTERVAL '1 second') AND n.created_at
      ) c
      WHERE n.action_type = 'AUTH_FAIL' AND n.target_resource LIKE 'key_prefix:%%'
        AND n.log_id > 4999000 AND n.log_id <= 5000000 AND c.distinct_prefixes >= 5
      ORDER BY (CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END), c.distinct_prefixes DESC, n.created_at DESC, n.log_id DESC$$
);
COMMIT;

BEGIN;
SELECT bench.run_5x_warm(
    'D1_unpartitioned_1mo',
    'Forced Seq Scan (no pruning)',
    'SET LOCAL enable_indexscan = off; SET LOCAL enable_indexonlyscan = off; SET LOCAL enable_bitmapscan = off;',
    $$SELECT count(*) FROM bench.audit_logs_unpartitioned WHERE created_at >= date_trunc('month', now()) AND created_at < date_trunc('month', now()) + INTERVAL '1 month'$$
);
COMMIT;

BEGIN;
SELECT bench.run_5x_warm(
    'D2_partitioned_1mo',
    'Forced Seq Scan (partition pruning)',
    'SET LOCAL enable_indexscan = off; SET LOCAL enable_indexonlyscan = off; SET LOCAL enable_bitmapscan = off;',
    $$SELECT count(*) FROM bench.audit_logs WHERE created_at >= date_trunc('month', now()) AND created_at < date_trunc('month', now()) + INTERVAL '1 month'$$
);
COMMIT;

BEGIN;
SELECT bench.run_5x_warm(
    'E1_verifier_chain',
    'Forced Seq Scan',
    'SET LOCAL enable_indexscan = off; SET LOCAL enable_indexonlyscan = off; SET LOCAL enable_bitmapscan = off;',
    $$SELECT log_id, chain_seq, curr_hash FROM bench.audit_logs WHERE chain_id = '00000000-0000-4000-8000-000000000001'::uuid AND chain_seq >= 4990000 ORDER BY chain_seq ASC, log_id ASC$$
);
COMMIT;

-- ============================================================================
-- PHASE 2: BRIN ONLY (isolated before B-Tree or composite indexes exist)
-- ============================================================================
CREATE INDEX bench_created_at_brin ON bench.audit_logs USING brin (created_at);
VACUUM (ANALYZE) bench.audit_logs;

BEGIN;
SELECT bench.run_5x_warm(
    'A2_time_range_1h',
    'BRIN Bitmap Heap Scan',
    'SET LOCAL enable_seqscan = off; SET LOCAL enable_indexscan = off; SET LOCAL enable_indexonlyscan = off; SET LOCAL enable_bitmapscan = on;',
    $$SELECT count(*) FROM bench.audit_logs WHERE created_at >= now() - INTERVAL '1 hour' AND created_at <= now()$$
);
COMMIT;

-- ============================================================================
-- PHASE 3: B-TREE + COMPOSITE + PARTIAL + CHAIN_SEQ INDEXES
-- ============================================================================
CREATE INDEX bench_created_at_btree ON bench.audit_logs (created_at);
VACUUM (ANALYZE) bench.audit_logs;

BEGIN;
SELECT bench.run_5x_warm(
    'A3_time_range_1h',
    'B-Tree Index Only Scan',
    'SET LOCAL enable_seqscan = off; SET LOCAL enable_bitmapscan = off; SET LOCAL enable_indexscan = on; SET LOCAL enable_indexonlyscan = on;',
    $$SELECT count(*) FROM bench.audit_logs WHERE created_at >= now() - INTERVAL '1 hour' AND created_at <= now()$$
);
COMMIT;

CREATE INDEX bench_tenant_actor_action_time
    ON bench.audit_logs (tenant_id, actor_id, action_type, created_at);
CREATE INDEX bench_chain_seq
    ON bench.audit_logs (chain_id, chain_seq);
CREATE INDEX bench_authfail_full_ip_time
    ON bench.audit_logs (
        (CASE WHEN pg_catalog.family(ip_address) = 6
              THEN pg_catalog.network(pg_catalog.set_masklen(ip_address, 64))
              ELSE pg_catalog.network(pg_catalog.set_masklen(ip_address, 32))
         END),
        created_at
    );
CREATE INDEX bench_authfail_partial_subnet_time
    ON bench.audit_logs (
        (CASE WHEN pg_catalog.family(ip_address) = 6
              THEN pg_catalog.network(pg_catalog.set_masklen(ip_address, 64))
              ELSE pg_catalog.network(pg_catalog.set_masklen(ip_address, 32))
         END),
        created_at
    ) WHERE action_type = 'AUTH_FAIL';

VACUUM (ANALYZE) bench.audit_logs;

BEGIN;
SELECT bench.run_5x_warm(
    'B2_exfil_burst',
    'Composite Index (work_mem=default)',
    '',
    $$WITH new_reads AS (
        SELECT min(created_at) AS t0 FROM bench.audit_logs
        WHERE action_type = 'READ' AND log_id > 4999000 AND log_id <= 5000000
      ),
      reads AS (
        SELECT log_id, tenant_id, actor_id, api_key_id, created_at,
               COUNT(*) OVER (
                   PARTITION BY tenant_id, actor_id ORDER BY created_at
                   RANGE BETWEEN (60::float8 * INTERVAL '1 second') PRECEDING AND CURRENT ROW
               ) AS reads_in_window
        FROM bench.audit_logs
        WHERE action_type = 'READ' AND log_id <= 5000000
          AND created_at >= (SELECT t0 FROM new_reads) - (60::float8 * INTERVAL '1 second')
      )
      SELECT DISTINCT ON (r.tenant_id, r.actor_id)
             r.tenant_id, r.actor_id, r.api_key_id, r.reads_in_window,
             r.created_at, r.log_id, o.exfil_threshold_per_min
      FROM reads r JOIN bench.organizations o USING (tenant_id)
      WHERE r.log_id > 4999000 AND r.reads_in_window > o.exfil_threshold_per_min
      ORDER BY r.tenant_id, r.actor_id, r.reads_in_window DESC, r.created_at DESC, r.log_id DESC$$
);
COMMIT;

BEGIN;
SELECT bench.run_5x_warm(
    'B3_exfil_burst_64mb',
    'Composite Index (work_mem=64MB)',
    'SET LOCAL work_mem = ''64MB'';',
    $$WITH new_reads AS (
        SELECT min(created_at) AS t0 FROM bench.audit_logs
        WHERE action_type = 'READ' AND log_id > 4999000 AND log_id <= 5000000
      ),
      reads AS (
        SELECT log_id, tenant_id, actor_id, api_key_id, created_at,
               COUNT(*) OVER (
                   PARTITION BY tenant_id, actor_id ORDER BY created_at
                   RANGE BETWEEN (60::float8 * INTERVAL '1 second') PRECEDING AND CURRENT ROW
               ) AS reads_in_window
        FROM bench.audit_logs
        WHERE action_type = 'READ' AND log_id <= 5000000
          AND created_at >= (SELECT t0 FROM new_reads) - (60::float8 * INTERVAL '1 second')
      )
      SELECT DISTINCT ON (r.tenant_id, r.actor_id)
             r.tenant_id, r.actor_id, r.api_key_id, r.reads_in_window,
             r.created_at, r.log_id, o.exfil_threshold_per_min
      FROM reads r JOIN bench.organizations o USING (tenant_id)
      WHERE r.log_id > 4999000 AND r.reads_in_window > o.exfil_threshold_per_min
      ORDER BY r.tenant_id, r.actor_id, r.reads_in_window DESC, r.created_at DESC, r.log_id DESC$$
);
COMMIT;

BEGIN;
SELECT bench.run_5x_warm(
    'C2_brute_force_ip',
    'Partial Index (AUTH_FAIL)',
    '',
    $$SELECT DISTINCT ON ((CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END))
             pg_catalog.text((CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END)) AS ip_subnet,
             n.created_at, n.log_id, c.cnt
      FROM bench.audit_logs n
      CROSS JOIN LATERAL (
          SELECT count(*) AS cnt FROM bench.audit_logs h
          WHERE h.action_type = 'AUTH_FAIL'
            AND (CASE WHEN pg_catalog.family(h.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(h.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(h.ip_address, 32)) END)
              = (CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END)
            AND h.log_id <= 5000000
            AND h.created_at BETWEEN n.created_at - (60::float8 * INTERVAL '1 second') AND n.created_at
      ) c
      WHERE n.action_type = 'AUTH_FAIL' AND n.log_id > 4999000 AND n.log_id <= 5000000 AND c.cnt >= 10
      ORDER BY (CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END), c.cnt DESC, n.created_at DESC, n.log_id DESC$$
);
COMMIT;

BEGIN;
SELECT bench.run_5x_warm(
    'C2b_cred_stuffing',
    'Partial Index (AUTH_FAIL, LATERAL)',
    '',
    $$SELECT DISTINCT ON ((CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END))
             pg_catalog.text((CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END)) AS ip_subnet,
             n.created_at, n.log_id, c.distinct_prefixes
      FROM bench.audit_logs n
      CROSS JOIN LATERAL (
          SELECT count(DISTINCT h.target_resource) AS distinct_prefixes FROM bench.audit_logs h
          WHERE h.action_type = 'AUTH_FAIL'
            AND (CASE WHEN pg_catalog.family(h.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(h.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(h.ip_address, 32)) END)
              = (CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END)
            AND h.target_resource LIKE 'key_prefix:%%' AND h.log_id <= 5000000
            AND h.created_at BETWEEN n.created_at - (60::float8 * INTERVAL '1 second') AND n.created_at
      ) c
      WHERE n.action_type = 'AUTH_FAIL' AND n.target_resource LIKE 'key_prefix:%%'
        AND n.log_id > 4999000 AND n.log_id <= 5000000 AND c.distinct_prefixes >= 5
      ORDER BY (CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END), c.distinct_prefixes DESC, n.created_at DESC, n.log_id DESC$$
);
COMMIT;

BEGIN;
SELECT bench.run_5x_warm(
    'E2_verifier_chain',
    'Composite Index (chain_id, chain_seq)',
    '',
    $$SELECT log_id, chain_seq, curr_hash FROM bench.audit_logs WHERE chain_id = '00000000-0000-4000-8000-000000000001'::uuid AND chain_seq >= 4990000 ORDER BY chain_seq ASC, log_id ASC$$
);
COMMIT;

\echo '=== Warm 5-Run Median Summary ==='
SELECT seq_no, scenario, plan_mode, median_ms, min_ms, max_ms, shared_hit, shared_read, temp_written, root_node
FROM bench.bench_summary
ORDER BY seq_no;

\echo '=== Index Sizes across all partitions ==='
SELECT
    CASE
        WHEN pg_get_indexdef(indexrelid) LIKE '%USING brin (created_at)%' THEN 'bench_created_at_brin'
        WHEN pg_get_indexdef(indexrelid) LIKE '%USING btree (created_at)%' THEN 'bench_created_at_btree'
        WHEN pg_get_indexdef(indexrelid) LIKE '%(tenant_id, actor_id, action_type, created_at)%' THEN 'bench_tenant_actor_action_time'
        WHEN pg_get_indexdef(indexrelid) LIKE '%(chain_id, chain_seq)%' THEN 'bench_chain_seq'
        WHEN pg_get_indexdef(indexrelid) LIKE '%WHERE (action_type = ''AUTH_FAIL''::text)%' THEN 'bench_authfail_partial_subnet_time'
        WHEN pg_get_indexdef(indexrelid) LIKE '%set_masklen%' THEN 'bench_authfail_full_ip_time'
        ELSE 'pkey'
    END AS logical_index,
    pg_size_pretty(sum(pg_relation_size(indexrelid))) AS total_index_size
FROM pg_stat_user_indexes
WHERE schemaname = 'bench'
GROUP BY 1
ORDER BY sum(pg_relation_size(indexrelid)) DESC;
