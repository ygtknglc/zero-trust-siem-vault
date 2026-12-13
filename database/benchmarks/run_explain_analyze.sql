-- database/benchmarks/run_explain_analyze.sql
-- Runs EXPLAIN (ANALYZE, BUFFERS, SETTINGS) across scenarios (a)-(e):
--   Phase 1: Unindexed baseline (ANALYZE beforehand, cold/1st + warm/2nd pass)
--   Phase 2: Indexed (BRIN, composite, partial, chain_seq) with ANALYZE beforehand
-- Also reports index sizes (`pg_relation_size` / `pg_total_relation_size`) and PG version.

\pset pager off
\timing on

SELECT version() AS postgres_version;
SELECT pg_size_pretty(pg_total_relation_size('bench.audit_logs')) AS partitioned_table_size_before_indexes,
       pg_size_pretty(pg_total_relation_size('bench.audit_logs_unpartitioned')) AS unpartitioned_table_size;

-- ============================================================================
-- PHASE 1: UNINDEXED BASELINE (after ANALYZE)
-- ============================================================================
ANALYZE bench.audit_logs;
ANALYZE bench.audit_logs_unpartitioned;

\echo '=== [A1] Time-range query (1-hour slice) - UNINDEXED (Seq Scan) - Pass 1 ==='
EXPLAIN (ANALYZE, BUFFERS, SETTINGS)
SELECT count(*)
FROM bench.audit_logs
WHERE created_at >= now() - INTERVAL '1 hour'
  AND created_at <= now();

\echo '=== [A1b] Time-range query (1-hour slice) - UNINDEXED (Seq Scan) - Pass 2 (warm cache) ==='
EXPLAIN (ANALYZE, BUFFERS, SETTINGS)
SELECT count(*)
FROM bench.audit_logs
WHERE created_at >= now() - INTERVAL '1 hour'
  AND created_at <= now();

\echo '=== [B1] Real EXFIL_BURST (queries.py) - UNINDEXED ==='
EXPLAIN (ANALYZE, BUFFERS, SETTINGS)
WITH new_reads AS (
    SELECT min(created_at) AS t0
    FROM bench.audit_logs
    WHERE action_type = 'READ'
      AND log_id > 4999000 AND log_id <= 5000000
),
reads AS (
    SELECT log_id, tenant_id, actor_id, api_key_id, created_at,
           COUNT(*) OVER (
               PARTITION BY tenant_id, actor_id
               ORDER BY created_at
               RANGE BETWEEN (60::float8 * INTERVAL '1 second') PRECEDING AND CURRENT ROW
           ) AS reads_in_window
    FROM bench.audit_logs
    WHERE action_type = 'READ'
      AND log_id <= 5000000
      AND created_at >= (SELECT t0 FROM new_reads) - (60::float8 * INTERVAL '1 second')
)
SELECT DISTINCT ON (r.tenant_id, r.actor_id)
       r.tenant_id, r.actor_id, r.api_key_id, r.reads_in_window,
       r.created_at, r.log_id, o.exfil_threshold_per_min
FROM reads r
JOIN bench.organizations o USING (tenant_id)
WHERE r.log_id > 4999000
  AND r.reads_in_window > o.exfil_threshold_per_min
ORDER BY r.tenant_id, r.actor_id, r.reads_in_window DESC, r.created_at DESC, r.log_id DESC;

\echo '=== [C1] Real BRUTE_FORCE_IP (queries.py) - FULL INDEX vs PARTIAL baseline (UNINDEXED) ==='
EXPLAIN (ANALYZE, BUFFERS, SETTINGS)
SELECT DISTINCT ON ((CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END))
       pg_catalog.text((CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END)) AS ip_subnet,
       n.created_at, n.log_id, c.cnt
FROM bench.audit_logs n
CROSS JOIN LATERAL (
    SELECT count(*) AS cnt
    FROM bench.audit_logs h
    WHERE h.action_type = 'AUTH_FAIL'
      AND (CASE WHEN pg_catalog.family(h.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(h.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(h.ip_address, 32)) END)
        = (CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END)
      AND h.log_id <= 5000000
      AND h.created_at BETWEEN n.created_at - (60::float8 * INTERVAL '1 second') AND n.created_at
) c
WHERE n.action_type = 'AUTH_FAIL'
  AND n.log_id > 4999000 AND n.log_id <= 5000000
  AND c.cnt >= 10
ORDER BY (CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END), c.cnt DESC, n.created_at DESC, n.log_id DESC;

\echo '=== [C1b] Real CRED_STUFFING (LATERAL COUNT DISTINCT) - UNINDEXED ==='
EXPLAIN (ANALYZE, BUFFERS, SETTINGS)
SELECT DISTINCT ON ((CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END))
       pg_catalog.text((CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END)) AS ip_subnet,
       n.created_at, n.log_id, c.distinct_prefixes
FROM bench.audit_logs n
CROSS JOIN LATERAL (
    SELECT count(DISTINCT h.target_resource) AS distinct_prefixes
    FROM bench.audit_logs h
    WHERE h.action_type = 'AUTH_FAIL'
      AND (CASE WHEN pg_catalog.family(h.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(h.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(h.ip_address, 32)) END)
        = (CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END)
      AND h.target_resource LIKE 'key_prefix:%%'
      AND h.log_id <= 5000000
      AND h.created_at BETWEEN n.created_at - (60::float8 * INTERVAL '1 second') AND n.created_at
) c
WHERE n.action_type = 'AUTH_FAIL'
  AND n.target_resource LIKE 'key_prefix:%%'
  AND n.log_id > 4999000 AND n.log_id <= 5000000
  AND c.distinct_prefixes >= 5
ORDER BY (CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END), c.distinct_prefixes DESC, n.created_at DESC, n.log_id DESC;

\echo '=== [D1] Unpartitioned 5M table time-range query (no partition pruning) ==='
EXPLAIN (ANALYZE, BUFFERS, SETTINGS)
SELECT count(*)
FROM bench.audit_logs_unpartitioned
WHERE created_at >= date_trunc('month', now())
  AND created_at < date_trunc('month', now()) + INTERVAL '1 month';

\echo '=== [D2] Partitioned 5M table time-range query (partition pruning to 1 month) ==='
EXPLAIN (ANALYZE, BUFFERS, SETTINGS)
SELECT count(*)
FROM bench.audit_logs
WHERE created_at >= date_trunc('month', now())
  AND created_at < date_trunc('month', now()) + INTERVAL '1 month';

\echo '=== [E1] Verifier single-chain scan (chain_id, chain_seq) - UNINDEXED ==='
EXPLAIN (ANALYZE, BUFFERS, SETTINGS)
SELECT log_id, chain_seq, curr_hash
FROM bench.audit_logs
WHERE chain_id = '00000000-0000-4000-8000-000000000001'::uuid
  AND chain_seq >= 4990000
ORDER BY chain_seq ASC, log_id ASC;

-- ============================================================================
-- PHASE 2: CREATE INDEXES & MEASURE SIZES
-- ============================================================================
CREATE INDEX bench_created_at_brin
    ON bench.audit_logs USING brin (created_at);
CREATE INDEX bench_created_at_btree
    ON bench.audit_logs (created_at);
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

ANALYZE bench.audit_logs;

\echo '=== Index Sizes across all partitions ==='
SELECT
    CASE
        WHEN pg_get_indexdef(indexrelid) LIKE '%USING brin (created_at)%' THEN 'bench_created_at_brin'
        WHEN pg_get_indexdef(indexrelid) LIKE '%USING btree (created_at)%' THEN 'bench_created_at_btree'
        WHEN pg_get_indexdef(indexrelid) LIKE '%(tenant_id, actor_id, action_type, created_at)%' THEN 'bench_tenant_actor_action_time'
        WHEN pg_get_indexdef(indexrelid) LIKE '%(chain_id, chain_seq)%' THEN 'bench_chain_seq'
        WHEN pg_get_indexdef(indexrelid) LIKE '%WHERE (action_type = ''AUTH_FAIL''::text)%' THEN 'bench_authfail_partial_subnet_time'
        WHEN pg_get_indexdef(indexrelid) LIKE '%set_masklen%' THEN 'bench_authfail_full_ip_time'
        ELSE 'other'
    END AS logical_index,
    pg_size_pretty(sum(pg_relation_size(indexrelid))) AS total_index_size
FROM pg_stat_user_indexes
WHERE schemaname = 'bench'
GROUP BY 1
ORDER BY sum(pg_relation_size(indexrelid)) DESC;

-- ============================================================================
-- PHASE 3: INDEXED QUERIES (EXPLAIN ANALYZE)
-- ============================================================================
\echo '=== [A2] Time-range query (1-hour slice) - BRIN INDEX (drop B-tree temporarily to isolate BRIN) ==='
DROP INDEX bench.bench_created_at_btree;
ANALYZE bench.audit_logs;
EXPLAIN (ANALYZE, BUFFERS, SETTINGS)
SELECT count(*)
FROM bench.audit_logs
WHERE created_at >= now() - INTERVAL '1 hour'
  AND created_at <= now();

\echo '=== [A3] Time-range query (1-hour slice) - B-TREE INDEX ==='
CREATE INDEX bench_created_at_btree ON bench.audit_logs (created_at);
ANALYZE bench.audit_logs;
EXPLAIN (ANALYZE, BUFFERS, SETTINGS)
SELECT count(*)
FROM bench.audit_logs
WHERE created_at >= now() - INTERVAL '1 hour'
  AND created_at <= now();

\echo '=== [B2] Real EXFIL_BURST (queries.py) - COMPOSITE INDEX ==='
EXPLAIN (ANALYZE, BUFFERS, SETTINGS)
WITH new_reads AS (
    SELECT min(created_at) AS t0
    FROM bench.audit_logs
    WHERE action_type = 'READ'
      AND log_id > 4999000 AND log_id <= 5000000
),
reads AS (
    SELECT log_id, tenant_id, actor_id, api_key_id, created_at,
           COUNT(*) OVER (
               PARTITION BY tenant_id, actor_id
               ORDER BY created_at
               RANGE BETWEEN (60::float8 * INTERVAL '1 second') PRECEDING AND CURRENT ROW
           ) AS reads_in_window
    FROM bench.audit_logs
    WHERE action_type = 'READ'
      AND log_id <= 5000000
      AND created_at >= (SELECT t0 FROM new_reads) - (60::float8 * INTERVAL '1 second')
)
SELECT DISTINCT ON (r.tenant_id, r.actor_id)
       r.tenant_id, r.actor_id, r.api_key_id, r.reads_in_window,
       r.created_at, r.log_id, o.exfil_threshold_per_min
FROM reads r
JOIN bench.organizations o USING (tenant_id)
WHERE r.log_id > 4999000
  AND r.reads_in_window > o.exfil_threshold_per_min
ORDER BY r.tenant_id, r.actor_id, r.reads_in_window DESC, r.created_at DESC, r.log_id DESC;

\echo '=== [C2] Real BRUTE_FORCE_IP - PARTIAL INDEX ==='
EXPLAIN (ANALYZE, BUFFERS, SETTINGS)
SELECT DISTINCT ON ((CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END))
       pg_catalog.text((CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END)) AS ip_subnet,
       n.created_at, n.log_id, c.cnt
FROM bench.audit_logs n
CROSS JOIN LATERAL (
    SELECT count(*) AS cnt
    FROM bench.audit_logs h
    WHERE h.action_type = 'AUTH_FAIL'
      AND (CASE WHEN pg_catalog.family(h.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(h.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(h.ip_address, 32)) END)
        = (CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END)
      AND h.log_id <= 5000000
      AND h.created_at BETWEEN n.created_at - (60::float8 * INTERVAL '1 second') AND n.created_at
) c
WHERE n.action_type = 'AUTH_FAIL'
  AND n.log_id > 4999000 AND n.log_id <= 5000000
  AND c.cnt >= 10
ORDER BY (CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END), c.cnt DESC, n.created_at DESC, n.log_id DESC;

\echo '=== [C2b] Real CRED_STUFFING (LATERAL) - PARTIAL INDEX ==='
EXPLAIN (ANALYZE, BUFFERS, SETTINGS)
SELECT DISTINCT ON ((CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END))
       pg_catalog.text((CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END)) AS ip_subnet,
       n.created_at, n.log_id, c.distinct_prefixes
FROM bench.audit_logs n
CROSS JOIN LATERAL (
    SELECT count(DISTINCT h.target_resource) AS distinct_prefixes
    FROM bench.audit_logs h
    WHERE h.action_type = 'AUTH_FAIL'
      AND (CASE WHEN pg_catalog.family(h.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(h.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(h.ip_address, 32)) END)
        = (CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END)
      AND h.target_resource LIKE 'key_prefix:%%'
      AND h.log_id <= 5000000
      AND h.created_at BETWEEN n.created_at - (60::float8 * INTERVAL '1 second') AND n.created_at
) c
WHERE n.action_type = 'AUTH_FAIL'
  AND n.target_resource LIKE 'key_prefix:%%'
  AND n.log_id > 4999000 AND n.log_id <= 5000000
  AND c.distinct_prefixes >= 5
ORDER BY (CASE WHEN pg_catalog.family(n.ip_address) = 6 THEN pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 64)) ELSE pg_catalog.network(pg_catalog.set_masklen(n.ip_address, 32)) END), c.distinct_prefixes DESC, n.created_at DESC, n.log_id DESC;

\echo '=== [E2] Verifier single-chain scan (chain_id, chain_seq) - INDEXED ==='
EXPLAIN (ANALYZE, BUFFERS, SETTINGS)
SELECT log_id, chain_seq, curr_hash
FROM bench.audit_logs
WHERE chain_id = '00000000-0000-4000-8000-000000000001'::uuid
  AND chain_seq >= 4990000
ORDER BY chain_seq ASC, log_id ASC;
