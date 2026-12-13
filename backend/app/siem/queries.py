"""Deterministic, parameterized SIEM detection queries (no ML; PROJECT_SPEC §8).

Every query inspects candidate rows with `since < log_id <= upper` ("new" rows) and looks
back at most one rule window (`window_seconds`) before each of them. Thresholds come from
`detection_rules` (and `organizations.exfil_threshold_per_min` for EXFIL_BURST).

IP-based rules normalize subjects to `/32` for IPv4 and `/64` for IPv6
(`network(set_masklen(ip_address, 64))`) so rotating addresses inside an IPv6 `/64`
allocation cannot evade `BRUTE_FORCE_IP` or `CRED_STUFFING`.

Before any automated response is executed, `app.siem.response` cryptographically verifies
every candidate evidence row's Ed25519 `app_sig` and checks for replay (`DISTINCT app_sig`).

NOTE: PostgreSQL does not support `COUNT(DISTINCT ...) OVER (...)`, so rules that need
distinct counts (`CRED_STUFFING`) use a `CROSS JOIN LATERAL` sub-query per new row.
"""
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from uuid import UUID

import psycopg

# ``(conn, rule_row, since_log_id, upper_log_id) -> detections``
RuleRunner = Callable[[psycopg.Connection, dict[str, Any], int, int], list["Detection"]]


@dataclass(frozen=True)
class Detection:
    rule_id: str
    subject: str
    event_time: datetime
    target: str
    tenant_id: UUID | None = None
    actor_id: UUID | None = None
    api_key_id: UUID | None = None
    ip_address: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)


def _window(rule: dict[str, Any], default: int = 60) -> int:
    value = rule.get("window_seconds")
    return int(value) if value else default


def _threshold(rule: dict[str, Any], default: int = 1) -> int:
    value = rule.get("threshold")
    return int(value) if value else default


def _uuid(value: Any) -> UUID | None:
    return UUID(str(value)) if value is not None else None


def _ip_subnet_sql(col: str) -> str:
    return (
        f"(CASE WHEN pg_catalog.family({col}) = 6 "
        f"THEN pg_catalog.network(pg_catalog.set_masklen({col}, 64)) "
        f"ELSE pg_catalog.network(pg_catalog.set_masklen({col}, 32)) END)"
    )


# ---------------------------------------------------------------- EXFIL_BURST
EXFIL_BURST_SQL = """
WITH new_reads AS (
    SELECT min(created_at) AS t0
    FROM audit_logs
    WHERE action_type = 'READ'
      AND log_id > %(since)s AND log_id <= %(upper)s
),
reads AS (
    SELECT log_id, tenant_id, actor_id, api_key_id, created_at,
           COUNT(*) OVER (
               PARTITION BY tenant_id, actor_id
               ORDER BY created_at
               RANGE BETWEEN (%(win)s::float8 * INTERVAL '1 second') PRECEDING AND CURRENT ROW
           ) AS reads_in_window
    FROM audit_logs
    WHERE action_type = 'READ'
      AND log_id <= %(upper)s
      AND created_at >= (SELECT t0 FROM new_reads) - (%(win)s::float8 * INTERVAL '1 second')
)
SELECT DISTINCT ON (r.tenant_id, r.actor_id)
       r.tenant_id, r.actor_id, r.api_key_id, r.reads_in_window,
       r.created_at, r.log_id, o.exfil_threshold_per_min
FROM reads r
JOIN organizations o USING (tenant_id)
WHERE r.log_id > %(since)s
  AND r.reads_in_window > o.exfil_threshold_per_min
ORDER BY r.tenant_id, r.actor_id, r.reads_in_window DESC, r.created_at DESC, r.log_id DESC
"""


def detect_exfil_burst(conn, rule, since, upper) -> list[Detection]:
    win = _window(rule)
    rows = conn.execute(EXFIL_BURST_SQL, {"since": since, "upper": upper, "win": win}).fetchall()
    return [
        Detection(
            rule_id="EXFIL_BURST",
            subject=f"{tenant_id}:{actor_id}",
            event_time=created_at,
            target=f"api_key:{api_key_id}",
            tenant_id=_uuid(tenant_id),
            actor_id=_uuid(actor_id),
            api_key_id=_uuid(api_key_id),
            evidence={
                "reads_in_window": int(reads),
                "tenant_threshold_per_min": int(thr),
                "window_seconds": win,
                "trigger_log_id": int(log_id),
            },
        )
        for tenant_id, actor_id, api_key_id, reads, created_at, log_id, thr in rows
    ]


# ------------------------------------------------------------ BRUTE_FORCE_IP
BRUTE_FORCE_IP_SQL = f"""
SELECT DISTINCT ON ({_ip_subnet_sql("n.ip_address")})
       pg_catalog.text({_ip_subnet_sql("n.ip_address")}) AS ip_subnet,
       n.created_at, n.log_id, c.cnt
FROM audit_logs n
CROSS JOIN LATERAL (
    SELECT count(*) AS cnt
    FROM audit_logs h
    WHERE h.action_type = 'AUTH_FAIL'
      AND {_ip_subnet_sql("h.ip_address")} = {_ip_subnet_sql("n.ip_address")}
      AND h.log_id <= %(upper)s
      AND h.created_at BETWEEN n.created_at - (%(win)s::float8 * INTERVAL '1 second')
                           AND n.created_at
) c
WHERE n.action_type = 'AUTH_FAIL'
  AND n.log_id > %(since)s AND n.log_id <= %(upper)s
  AND c.cnt >= %(thr)s
ORDER BY {_ip_subnet_sql("n.ip_address")}, c.cnt DESC, n.created_at DESC, n.log_id DESC
"""


def detect_brute_force_ip(conn, rule, since, upper) -> list[Detection]:
    win, thr = _window(rule), _threshold(rule, 10)
    rows = conn.execute(
        BRUTE_FORCE_IP_SQL, {"since": since, "upper": upper, "win": win, "thr": thr}
    ).fetchall()
    return [
        Detection(
            rule_id="BRUTE_FORCE_IP",
            subject=ip_subnet,
            event_time=created_at,
            target=f"ip:{ip_subnet}",
            ip_address=ip_subnet,
            evidence={
                "auth_failures_in_window": int(cnt),
                "threshold": thr,
                "window_seconds": win,
                "trigger_log_id": int(log_id),
            },
        )
        for ip_subnet, created_at, log_id, cnt in rows
    ]


# ------------------------------------------------------------- CRED_STUFFING
CRED_STUFFING_SQL = f"""
SELECT DISTINCT ON ({_ip_subnet_sql("n.ip_address")})
       pg_catalog.text({_ip_subnet_sql("n.ip_address")}) AS ip_subnet,
       n.created_at, n.log_id, c.distinct_prefixes
FROM audit_logs n
CROSS JOIN LATERAL (
    SELECT count(DISTINCT h.target_resource) AS distinct_prefixes
    FROM audit_logs h
    WHERE h.action_type = 'AUTH_FAIL'
      AND {_ip_subnet_sql("h.ip_address")} = {_ip_subnet_sql("n.ip_address")}
      AND h.target_resource LIKE 'key_prefix:%%'
      AND h.log_id <= %(upper)s
      AND h.created_at BETWEEN n.created_at - (%(win)s::float8 * INTERVAL '1 second')
                           AND n.created_at
) c
WHERE n.action_type = 'AUTH_FAIL'
  AND n.target_resource LIKE 'key_prefix:%%'
  AND n.log_id > %(since)s AND n.log_id <= %(upper)s
  AND c.distinct_prefixes >= %(thr)s
ORDER BY {_ip_subnet_sql("n.ip_address")}, c.distinct_prefixes DESC, n.created_at DESC, n.log_id DESC
"""


def detect_cred_stuffing(conn, rule, since, upper) -> list[Detection]:
    win, thr = _window(rule), _threshold(rule, 5)
    rows = conn.execute(
        CRED_STUFFING_SQL, {"since": since, "upper": upper, "win": win, "thr": thr}
    ).fetchall()
    return [
        Detection(
            rule_id="CRED_STUFFING",
            subject=ip_subnet,
            event_time=created_at,
            target=f"ip:{ip_subnet}",
            ip_address=ip_subnet,
            evidence={
                "distinct_key_prefixes": int(cnt),
                "threshold": thr,
                "window_seconds": win,
                "trigger_log_id": int(log_id),
            },
        )
        for ip_subnet, created_at, log_id, cnt in rows
    ]


# ----------------------------------------------------------- BRUTE_FORCE_KEY
BRUTE_FORCE_KEY_SQL = """
SELECT DISTINCT ON (n.target_resource)
       n.target_resource, n.created_at, n.log_id, c.cnt
FROM audit_logs n
CROSS JOIN LATERAL (
    SELECT count(*) AS cnt
    FROM audit_logs h
    WHERE h.action_type = 'AUTH_FAIL'
      AND h.target_resource = n.target_resource
      AND h.log_id <= %(upper)s
      AND h.created_at BETWEEN n.created_at - (%(win)s::float8 * INTERVAL '1 second')
                           AND n.created_at
) c
WHERE n.action_type = 'AUTH_FAIL'
  AND n.target_resource LIKE 'key_prefix:%%'
  AND n.log_id > %(since)s AND n.log_id <= %(upper)s
  AND c.cnt >= %(thr)s
ORDER BY n.target_resource, c.cnt DESC, n.created_at DESC, n.log_id DESC
"""


def detect_brute_force_key(conn, rule, since, upper) -> list[Detection]:
    win, thr = _window(rule), _threshold(rule, 10)
    rows = conn.execute(
        BRUTE_FORCE_KEY_SQL, {"since": since, "upper": upper, "win": win, "thr": thr}
    ).fetchall()
    return [
        Detection(
            rule_id="BRUTE_FORCE_KEY",
            subject=target_resource,
            event_time=created_at,
            target=target_resource,
            evidence={
                "auth_failures_in_window": int(cnt),
                "threshold": thr,
                "window_seconds": win,
                "trigger_log_id": int(log_id),
            },
        )
        for target_resource, created_at, log_id, cnt in rows
    ]


# ------------------------------------------------------- CROSS_TENANT_PROBE
CROSS_TENANT_PROBE_SQL = """
SELECT DISTINCT ON (n.tenant_id, n.actor_id)
       n.tenant_id, n.actor_id, n.api_key_id, n.created_at, n.log_id, c.cnt
FROM audit_logs n
CROSS JOIN LATERAL (
    SELECT count(*) AS cnt
    FROM audit_logs h
    WHERE h.action_type = 'POLICY_VIOLATION'
      AND h.tenant_id = n.tenant_id
      AND h.actor_id = n.actor_id
      AND h.log_id <= %(upper)s
      AND h.created_at BETWEEN n.created_at - (%(win)s::float8 * INTERVAL '1 second')
                           AND n.created_at
) c
WHERE n.action_type = 'POLICY_VIOLATION'
  AND n.tenant_id IS NOT NULL AND n.actor_id IS NOT NULL
  AND n.log_id > %(since)s AND n.log_id <= %(upper)s
  AND c.cnt >= %(thr)s
ORDER BY n.tenant_id, n.actor_id, c.cnt DESC, n.created_at DESC, n.log_id DESC
"""


def detect_cross_tenant_probe(conn, rule, since, upper) -> list[Detection]:
    win, thr = _window(rule), _threshold(rule, 5)
    rows = conn.execute(
        CROSS_TENANT_PROBE_SQL, {"since": since, "upper": upper, "win": win, "thr": thr}
    ).fetchall()
    return [
        Detection(
            rule_id="CROSS_TENANT_PROBE",
            subject=f"{tenant_id}:{actor_id}",
            event_time=created_at,
            target=f"api_key:{api_key_id}",
            tenant_id=_uuid(tenant_id),
            actor_id=_uuid(actor_id),
            api_key_id=_uuid(api_key_id),
            evidence={
                "policy_violations_in_window": int(cnt),
                "threshold": thr,
                "window_seconds": win,
                "trigger_log_id": int(log_id),
            },
        )
        for tenant_id, actor_id, api_key_id, created_at, log_id, cnt in rows
    ]


# --------------------------------------------------------- INTEGRITY_FAILURE
INTEGRITY_FAILURE_SQL = """
SELECT tenant_id, actor_id, api_key_id, target_resource, created_at, log_id
FROM audit_logs
WHERE action_type = 'ADMIN'
  AND target_resource LIKE 'integrity:%%'
  AND log_id > %(since)s AND log_id <= %(upper)s
ORDER BY log_id ASC
"""


def detect_integrity_failure(conn, rule, since, upper) -> list[Detection]:
    rows = conn.execute(INTEGRITY_FAILURE_SQL, {"since": since, "upper": upper}).fetchall()
    return [
        Detection(
            rule_id="INTEGRITY_FAILURE",
            subject=f"{tenant_id}:{target}",
            event_time=created_at,
            target=target,
            tenant_id=_uuid(tenant_id),
            actor_id=_uuid(actor_id),
            api_key_id=_uuid(api_key_id),
            evidence={"target_resource": target, "trigger_log_id": int(log_id)},
        )
        for tenant_id, actor_id, api_key_id, target, created_at, log_id in rows
    ]


# ------------------------------------------------------ DEFAULT_PARTITION_HIT
DEFAULT_PARTITION_SQL = """
SELECT tenant_id, created_at, log_id
FROM audit_logs
WHERE tableoid = 'public.audit_logs_default'::regclass
  AND log_id > %(since)s AND log_id <= %(upper)s
ORDER BY log_id ASC
"""


def detect_default_partition_hit(conn, rule, since, upper) -> list[Detection]:
    rows = conn.execute(DEFAULT_PARTITION_SQL, {"since": since, "upper": upper}).fetchall()
    return [
        Detection(
            rule_id="DEFAULT_PARTITION_HIT",
            subject=f"log{log_id}",
            event_time=created_at,
            target=f"log_id:{log_id}",
            tenant_id=_uuid(tenant_id),
            evidence={"log_id": int(log_id), "created_at": created_at.isoformat()},
        )
        for tenant_id, created_at, log_id in rows
    ]


RULE_RUNNERS: dict[str, RuleRunner] = {
    "EXFIL_BURST": detect_exfil_burst,
    "BRUTE_FORCE_IP": detect_brute_force_ip,
    "CRED_STUFFING": detect_cred_stuffing,
    "BRUTE_FORCE_KEY": detect_brute_force_key,
    "CROSS_TENANT_PROBE": detect_cross_tenant_probe,
    "INTEGRITY_FAILURE": detect_integrity_failure,
    "DEFAULT_PARTITION_HIT": detect_default_partition_hit,
}
