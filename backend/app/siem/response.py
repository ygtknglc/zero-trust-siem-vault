"""Active response: deduplicated alert + action in ONE transaction, chained as signed ADMIN rows.

Flow per detection (all inside a single transaction):
  1. `INSERT INTO security_alerts ... ON CONFLICT (dedup_key) DO NOTHING RETURNING alert_id`
     (nothing returned -> duplicate event, no action is repeated)
  2. apply the rule's action (`REVOKE_API_KEY` / `BLOCK_IP` / none), honouring
     `DRY_RUN` and `SIEM_IP_ALLOWLIST`
  3. update `security_alerts.action_taken`
  4. append a SIEM-signed ADMIN record via `log_siem_action()` (verifier Check 8, signer = 'siem')

`dedup_key = rule|subject|time_bucket` is deterministic, so a restarted worker that rescans
the same events produces the same key and therefore no duplicate alerts or actions.
"""
from dataclasses import dataclass
from datetime import datetime
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
import json
import logging
from typing import Any
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg

from app.siem.chain_hash import sign_audit_row_fields
from app.siem.queries import Detection

logger = logging.getLogger("zerovault.siem.response")

DEFAULT_BUCKET_SECONDS = 3600
SIEM_USER_AGENT = "zerovault-siem"
SIEM_ACTION_IP = "127.0.0.1"


@dataclass(frozen=True)
class AlertOutcome:
    rule_id: str
    dedup_key: str
    created: bool
    action_taken: str | None
    alert_id: UUID | None = None


def parse_allowlist(raw: str | list[str] | None) -> list[IPv4Network | IPv6Network]:
    """Parse a comma-separated CIDR list (e.g. `127.0.0.1/32, ::1/128`)."""
    if raw is None:
        return []
    items = raw.split(",") if isinstance(raw, str) else list(raw)
    return [ip_network(item.strip(), strict=False) for item in items if item.strip()]


def is_allowlisted(ip_text: str | None, allowlist: list[IPv4Network | IPv6Network]) -> bool:
    if not ip_text:
        return False
    addr = ip_address(ip_text)
    return any(addr in net for net in allowlist if net.version == addr.version)


def build_dedup_key(rule: dict[str, Any], det: Detection) -> str:
    bucket_seconds = int(rule.get("window_seconds") or DEFAULT_BUCKET_SECONDS)
    bucket = int(det.event_time.timestamp() // bucket_seconds)
    return f"{det.rule_id}|{det.subject}|{bucket}"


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
        signing_key=signing_key,
    )
    conn.execute(
        "SELECT log_siem_action(%s, %s, %s, %s, %s, %s)",
        (tenant_id, action, target, evidence_ref, app_sig, event_id),
    )


def handle_detection(
    conn: psycopg.Connection,
    det: Detection,
    rule: dict[str, Any],
    *,
    dry_run: bool,
    allowlist: list[IPv4Network | IPv6Network],
    signing_key: Ed25519PrivateKey,
) -> AlertOutcome:
    dedup_key = build_dedup_key(rule, det)
    params = rule.get("params") or {}
    action = str(params.get("action", "NONE"))

    with conn.transaction():
        row = conn.execute(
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
                json.dumps(det.evidence, sort_keys=True, default=str),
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
