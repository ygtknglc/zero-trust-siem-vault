"""Active response: evidence-verified, deduplicated alert + action in ONE transaction.

Before executing any automated action (`REVOKE_API_KEY` or `BLOCK_IP`), every candidate
evidence row in the rule's window is verified:
  1. Ed25519 `app_sig` authenticity (`AUDIT_ROW_PUBLIC_KEY` for `'api'`, `SIEM_ROW_PUBLIC_KEY` for `'siem'`)
  2. Uniqueness (`DISTINCT app_sig` both inside the window and across prior `audit_logs` rows)

If ANY forged or replayed row is found in the candidate evidence:
  - The destructive automated action is SUPPRESSED (preventing a rogue DBA from framing an
    innocent user/IP via replica-mode replay or forgery).
  - A `CRITICAL` `EVIDENCE_TAMPERED` alert is recorded with
    `action_taken = 'SUPPRESSED_TAMPERED_EVIDENCE'`.

Otherwise, counts are re-checked strictly over verified unique rows, and within ONE transaction:
  1. `INSERT INTO security_alerts ... ON CONFLICT (dedup_key) DO NOTHING RETURNING alert_id`
  2. apply the rule's action (`REVOKE_API_KEY` / `BLOCK_IP` / none), honouring `DRY_RUN`
     and CIDR-aware `SIEM_IP_ALLOWLIST`
  3. update `security_alerts.action_taken`
  4. append a SIEM-signed ADMIN record via `log_siem_action()` (`signer = 'siem'`)
"""
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import IPv4Network, IPv6Network, ip_network
import json
import logging
from typing import Any
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
import psycopg
from psycopg.rows import dict_row

from app.siem.chain_hash import (
    load_row_public_key,
    load_siem_row_public_key,
    sign_audit_row_fields,
    verify_audit_row_signature,
)
from app.siem.queries import Detection

logger = logging.getLogger("zerovault.siem.response")

DEFAULT_BUCKET_SECONDS = 3600
SIEM_USER_AGENT = "zerovault-siem"
SIEM_ACTION_IP = "127.0.0.1"
RULE_EVIDENCE_TAMPERED = "EVIDENCE_TAMPERED"
ACTION_SUPPRESSED_TAMPERED = "SUPPRESSED_TAMPERED_EVIDENCE"

# `DEFAULT_PARTITION_HIT` intentionally alerts on any row landing in `audit_logs_default`,
# including raw superuser inserts that carry no application signature.
_RULES_WITHOUT_SIG_GATE = frozenset({"DEFAULT_PARTITION_HIT"})


@dataclass(frozen=True)
class AlertOutcome:
    rule_id: str
    dedup_key: str
    created: bool
    action_taken: str | None
    alert_id: UUID | None = None


@dataclass(frozen=True)
class EvidenceVerification:
    raw_count: int
    verified_unique_count: int
    forged_log_ids: tuple[int, ...]
    replayed_log_ids: tuple[int, ...]

    @property
    def tampered(self) -> bool:
        return bool(self.forged_log_ids or self.replayed_log_ids)


def parse_allowlist(raw: str | list[str] | None) -> list[IPv4Network | IPv6Network]:
    """Parse a comma-separated CIDR list (e.g. `127.0.0.1/32, ::1/128`)."""
    if raw is None:
        return []
    items = raw.split(",") if isinstance(raw, str) else list(raw)
    return [ip_network(item.strip(), strict=False) for item in items if item.strip()]


def is_allowlisted(ip_or_cidr: str | None, allowlist: list[IPv4Network | IPv6Network]) -> bool:
    """Return True if `ip_or_cidr` (host or `/32` / `/64` CIDR) overlaps any allowlisted CIDR.

    Checking `subject_net.overlaps(net)` covers both directions:
      - `198.19.7.7/32` inside allowlisted `198.19.7.0/24` -> allowlisted
      - `2001:db8:1:2::/64` inside allowlisted `2001:db8:1::/48` -> allowlisted
      - `::/64` covering allowlisted `::1/128` -> allowlisted (never locks out IPv6 loopback)
    """
    if not ip_or_cidr:
        return False
    subject_net = ip_network(ip_or_cidr.strip(), strict=False)
    return any(
        subject_net.version == net.version and subject_net.overlaps(net)
        for net in allowlist
    )


def _time_bucket(rule: dict[str, Any], det: Detection) -> int:
    bucket_seconds = int(rule.get("window_seconds") or DEFAULT_BUCKET_SECONDS)
    return int(det.event_time.timestamp() // bucket_seconds)


def build_dedup_key(rule: dict[str, Any], det: Detection) -> str:
    return f"{det.rule_id}|{det.subject}|{_time_bucket(rule, det)}"


def _fetch_evidence_rows(
    conn: psycopg.Connection,
    det: Detection,
    rule: dict[str, Any],
    upper_log_id: int,
) -> list[dict[str, Any]]:
    win = float(int(rule.get("window_seconds") or det.evidence.get("window_seconds") or 60))
    select_prefix = """
        SELECT log_id,
               tenant_id,
               actor_id,
               api_key_id,
               action_type,
               target_resource,
               pg_catalog.host(ip_address) AS ip_host,
               user_agent,
               request_id,
               created_at,
               signer,
               event_id,
               app_sig,
               signed_at
        FROM audit_logs
    """
    with conn.cursor(row_factory=dict_row) as cur:
        if det.rule_id == "EXFIL_BURST":
            return cur.execute(
                select_prefix
                + """
                WHERE action_type = 'READ'
                  AND tenant_id = %s
                  AND actor_id = %s
                  AND log_id <= %s
                  AND created_at BETWEEN %s - make_interval(secs => %s) AND %s
                ORDER BY created_at ASC, log_id ASC
                """,
                (det.tenant_id, det.actor_id, upper_log_id, det.event_time, win, det.event_time),
            ).fetchall()
        if det.rule_id == "CROSS_TENANT_PROBE":
            return cur.execute(
                select_prefix
                + """
                WHERE action_type = 'POLICY_VIOLATION'
                  AND tenant_id = %s
                  AND actor_id = %s
                  AND log_id <= %s
                  AND created_at BETWEEN %s - make_interval(secs => %s) AND %s
                ORDER BY created_at ASC, log_id ASC
                """,
                (det.tenant_id, det.actor_id, upper_log_id, det.event_time, win, det.event_time),
            ).fetchall()
        if det.rule_id == "BRUTE_FORCE_IP":
            return cur.execute(
                select_prefix
                + """
                WHERE action_type = 'AUTH_FAIL'
                  AND ip_address <<= %s::cidr
                  AND log_id <= %s
                  AND created_at BETWEEN %s - make_interval(secs => %s) AND %s
                ORDER BY created_at ASC, log_id ASC
                """,
                (det.ip_address, upper_log_id, det.event_time, win, det.event_time),
            ).fetchall()
        if det.rule_id == "CRED_STUFFING":
            return cur.execute(
                select_prefix
                + """
                WHERE action_type = 'AUTH_FAIL'
                  AND ip_address <<= %s::cidr
                  AND target_resource LIKE 'key_prefix:%%'
                  AND log_id <= %s
                  AND created_at BETWEEN %s - make_interval(secs => %s) AND %s
                ORDER BY created_at ASC, log_id ASC
                """,
                (det.ip_address, upper_log_id, det.event_time, win, det.event_time),
            ).fetchall()
        if det.rule_id == "BRUTE_FORCE_KEY":
            return cur.execute(
                select_prefix
                + """
                WHERE action_type = 'AUTH_FAIL'
                  AND target_resource = %s
                  AND log_id <= %s
                  AND created_at BETWEEN %s - make_interval(secs => %s) AND %s
                ORDER BY created_at ASC, log_id ASC
                """,
                (det.target, upper_log_id, det.event_time, win, det.event_time),
            ).fetchall()
        if det.rule_id == "INTEGRITY_FAILURE":
            trig_id = int(det.evidence["trigger_log_id"])
            return cur.execute(
                select_prefix + " WHERE log_id = %s ORDER BY log_id ASC",
                (trig_id,),
            ).fetchall()
    return []


def verify_detection_evidence(
    conn: psycopg.Connection,
    det: Detection,
    rule: dict[str, Any],
    *,
    upper_log_id: int,
    api_public_key: Ed25519PublicKey,
    siem_public_key: Ed25519PublicKey,
) -> EvidenceVerification:
    """Verify `app_sig` authenticity and `DISTINCT app_sig` uniqueness for `det`'s window."""
    rows = _fetch_evidence_rows(conn, det, rule, upper_log_id)
    forged_ids: list[int] = []
    replayed_ids: list[int] = []
    seen_sigs: set[bytes] = set()
    valid_candidates: list[tuple[int, bytes, str | None]] = []

    for r in rows:
        lid = int(r["log_id"])
        raw_sig = r["app_sig"]
        sig_bytes = bytes(raw_sig) if raw_sig is not None else None
        sig_ok = verify_audit_row_signature(
            app_sig=sig_bytes,
            signer=r["signer"],
            event_id=r["event_id"],
            api_public_key=api_public_key,
            siem_public_key=siem_public_key,
            tenant_id=r["tenant_id"],
            actor_id=r["actor_id"],
            api_key_id=r["api_key_id"],
            action_type=r["action_type"],
            target_resource=r["target_resource"],
            ip_host=r["ip_host"],
            user_agent=r["user_agent"],
            request_id=r["request_id"],
            signed_at=r["signed_at"],
            created_at=r["created_at"],
        )
        if not sig_ok or sig_bytes is None:
            forged_ids.append(lid)
            continue
        if sig_bytes in seen_sigs:
            replayed_ids.append(lid)
            continue
        seen_sigs.add(sig_bytes)
        valid_candidates.append((lid, sig_bytes, r["target_resource"]))

    # Cross-window replay check against earlier audit_logs rows via `audit_logs_app_sig`.
    surviving: list[tuple[int, bytes, str | None]] = []
    if valid_candidates:
        sig_list = [sig for _, sig, _ in valid_candidates]
        with conn.cursor(row_factory=dict_row) as cur:
            first_rows = cur.execute(
                """
                SELECT DISTINCT ON (app_sig) app_sig, log_id AS first_log_id
                FROM audit_logs
                WHERE app_sig = ANY(%s)
                ORDER BY app_sig, created_at ASC, log_id ASC
                """,
                (sig_list,),
            ).fetchall()
        earliest_by_sig = {bytes(fr["app_sig"]): int(fr["first_log_id"]) for fr in first_rows}
        for lid, sig, target_res in valid_candidates:
            first_id = earliest_by_sig.get(sig, lid)
            if first_id != lid:
                replayed_ids.append(lid)
            else:
                surviving.append((lid, sig, target_res))

    if det.rule_id == "CRED_STUFFING":
        verified_count = len({tr for _, _, tr in surviving if tr is not None})
    else:
        verified_count = len(surviving)

    return EvidenceVerification(
        raw_count=len(rows),
        verified_unique_count=verified_count,
        forged_log_ids=tuple(forged_ids),
        replayed_log_ids=tuple(sorted(replayed_ids)),
    )


def _meets_verified_threshold(det: Detection, rule: dict[str, Any], verified_count: int) -> bool:
    if det.rule_id == "EXFIL_BURST":
        thr = int(det.evidence.get("tenant_threshold_per_min", rule.get("threshold") or 50))
        return verified_count > thr
    if det.rule_id in ("BRUTE_FORCE_IP", "CRED_STUFFING", "BRUTE_FORCE_KEY", "CROSS_TENANT_PROBE"):
        thr = int(det.evidence.get("threshold", rule.get("threshold") or 1))
        return verified_count >= thr
    return verified_count >= 1


def _write_siem_admin_row(
    conn: psycopg.Connection,
    *,
    tenant_id: UUID | None,
    action: str,
    target: str,
    evidence_ref: UUID,
    signing_key: Ed25519PrivateKey,
) -> None:
    event_id = uuid4()
    signed_at = datetime.now(timezone.utc)
    app_sig = sign_audit_row_fields(
        signer="siem",
        event_id=event_id,
        tenant_id=tenant_id,
        actor_id=None,
        api_key_id=None,
        action_type="ADMIN",
        target_resource=f"{action}:{target}",
        ip_host=SIEM_ACTION_IP,
        user_agent=SIEM_USER_AGENT,
        request_id=evidence_ref,
        signed_at=signed_at,
        signing_key=signing_key,
    )
    conn.execute(
        "SELECT log_siem_action(%s, %s, %s, %s, %s, %s, %s)",
        (tenant_id, action, target, evidence_ref, app_sig, event_id, signed_at),
    )


def handle_detection(
    conn: psycopg.Connection,
    det: Detection,
    rule: dict[str, Any],
    *,
    dry_run: bool,
    allowlist: list[IPv4Network | IPv6Network],
    signing_key: Ed25519PrivateKey,
    upper_log_id: int | None = None,
    api_public_key: Ed25519PublicKey | None = None,
    siem_public_key: Ed25519PublicKey | None = None,
) -> AlertOutcome:
    effective_upper = (
        upper_log_id
        if upper_log_id is not None
        else int(det.evidence.get("trigger_log_id") or det.evidence.get("log_id") or 2**62)
    )
    evidence_payload = dict(det.evidence)

    if det.rule_id not in _RULES_WITHOUT_SIG_GATE:
        api_pub = api_public_key if api_public_key is not None else load_row_public_key()
        siem_pub = siem_public_key if siem_public_key is not None else load_siem_row_public_key()
        ev_check = verify_detection_evidence(
            conn,
            det,
            rule,
            upper_log_id=effective_upper,
            api_public_key=api_pub,
            siem_public_key=siem_pub,
        )
        if ev_check.tampered:
            tampered_dedup = (
                f"{RULE_EVIDENCE_TAMPERED}|{det.rule_id}|{det.subject}|{_time_bucket(rule, det)}"
            )
            tampered_evidence = {
                "suppressed_rule": det.rule_id,
                "subject": det.subject,
                "target": det.target,
                "raw_candidate_rows": ev_check.raw_count,
                "verified_unique_count": ev_check.verified_unique_count,
                "forged_log_ids": list(ev_check.forged_log_ids),
                "replayed_log_ids": list(ev_check.replayed_log_ids),
                "original_evidence": det.evidence,
            }
            with conn.transaction():
                with conn.cursor(row_factory=dict_row) as cur:
                    t_row = cur.execute(
                        """
                        INSERT INTO security_alerts (
                            rule_id, tenant_id, severity, actor_id, ip_address,
                            evidence, action_taken, dedup_key
                        )
                        VALUES (%s, %s, 'CRITICAL', %s, %s, %s::jsonb, %s, %s)
                        ON CONFLICT (dedup_key) DO NOTHING
                        RETURNING alert_id
                        """,
                        (
                            RULE_EVIDENCE_TAMPERED,
                            det.tenant_id,
                            det.actor_id,
                            det.ip_address,
                            json.dumps(tampered_evidence, sort_keys=True, default=str),
                            ACTION_SUPPRESSED_TAMPERED,
                            tampered_dedup,
                        ),
                    ).fetchone()
                if t_row is None:
                    return AlertOutcome(
                        RULE_EVIDENCE_TAMPERED, tampered_dedup, created=False, action_taken=None
                    )
                t_alert_id = UUID(str(t_row["alert_id"]))
            logger.critical(
                "ALERT %s suppressed %s (forged=%s replayed=%s) dedup=%s",
                RULE_EVIDENCE_TAMPERED,
                det.rule_id,
                list(ev_check.forged_log_ids),
                list(ev_check.replayed_log_ids),
                tampered_dedup,
            )
            return AlertOutcome(
                RULE_EVIDENCE_TAMPERED,
                tampered_dedup,
                created=True,
                action_taken=ACTION_SUPPRESSED_TAMPERED,
                alert_id=t_alert_id,
            )

        if not _meets_verified_threshold(det, rule, ev_check.verified_unique_count):
            return AlertOutcome(
                det.rule_id, build_dedup_key(rule, det), created=False, action_taken=None
            )
        evidence_payload["verified_unique_count"] = ev_check.verified_unique_count

    dedup_key = build_dedup_key(rule, det)
    params = rule.get("params") or {}
    action = str(params.get("action", "NONE"))

    with conn.transaction():
        with conn.cursor(row_factory=dict_row) as cur:
            row = cur.execute(
                """
                INSERT INTO security_alerts (
                    rule_id, tenant_id, severity, actor_id, ip_address,
                    evidence, action_taken, dedup_key
                )
                VALUES (%s, %s, %s, %s, %s, %s::jsonb, 'NONE', %s)
                ON CONFLICT (dedup_key) DO NOTHING
                RETURNING alert_id
                """,
                (
                    det.rule_id,
                    det.tenant_id,
                    rule["severity"],
                    det.actor_id,
                    det.ip_address,
                    json.dumps(evidence_payload, sort_keys=True, default=str),
                    dedup_key,
                ),
            ).fetchone()
        if row is None:
            return AlertOutcome(det.rule_id, dedup_key, created=False, action_taken=None)

        alert_id = UUID(str(row["alert_id"]))
        action_taken = "NONE"
        admin_action: str | None = None
        admin_target = det.target

        if action in ("REVOKE_API_KEY", "BLOCK_IP"):
            if dry_run:
                action_taken = "DRY_RUN"
            elif action == "REVOKE_API_KEY":
                if det.api_key_id is not None:
                    cur = conn.execute(
                        """
                        UPDATE api_keys
                        SET is_revoked = true, revoked_at = now(), revoked_reason = %s
                        WHERE key_id = %s AND NOT is_revoked
                        """,
                        (f"SIEM:{det.rule_id}", det.api_key_id),
                    )
                    if cur.rowcount:
                        action_taken = "API_KEY_REVOKED"
                        admin_action = "API_KEY_REVOKED"
            elif action == "BLOCK_IP" and det.ip_address:
                if is_allowlisted(det.ip_address, allowlist):
                    action_taken = "ALLOWLISTED"
                else:
                    ttl = int(params.get("block_ttl_seconds", 900))
                    conn.execute(
                        """
                        INSERT INTO blocked_ips (ip_address, reason, blocked_until, created_by_alert)
                        VALUES (%s, %s, now() + make_interval(secs => %s), %s)
                        ON CONFLICT (ip_address) DO UPDATE
                           SET blocked_until = greatest(
                                   coalesce(blocked_ips.blocked_until, EXCLUDED.blocked_until),
                                   EXCLUDED.blocked_until),
                               reason = EXCLUDED.reason,
                               created_by_alert = EXCLUDED.created_by_alert
                        """,
                        (det.ip_address, f"SIEM:{det.rule_id}", float(ttl), alert_id),
                    )
                    action_taken = "IP_BLOCKED"
                    admin_action = "IP_BLOCKED"

        conn.execute(
            "UPDATE security_alerts SET action_taken = %s WHERE alert_id = %s",
            (action_taken, alert_id),
        )

        if admin_action is not None:
            _write_siem_admin_row(
                conn,
                tenant_id=det.tenant_id,
                action=admin_action,
                target=admin_target,
                evidence_ref=alert_id,
                signing_key=signing_key,
            )

    logger.warning(
        "ALERT %s severity=%s action=%s dedup=%s", det.rule_id, rule["severity"], action_taken, dedup_key
    )
    return AlertOutcome(det.rule_id, dedup_key, created=True, action_taken=action_taken, alert_id=alert_id)
