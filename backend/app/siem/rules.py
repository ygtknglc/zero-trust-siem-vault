"""Rule engine: runs every enabled detection rule in isolation and applies active response."""
from dataclasses import dataclass, field
import logging
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
import psycopg
from psycopg.rows import dict_row

from app.core.config import get_settings
from app.siem.chain_hash import (
    load_row_public_key,
    load_siem_row_public_key,
    load_siem_row_signing_key,
)
from app.siem.queries import RULE_RUNNERS, RuleRunner
from app.siem.response import AlertOutcome, handle_detection, parse_allowlist

logger = logging.getLogger("zerovault.siem.rules")

# Late-commit guarantee:
#   1. `vault_app_role` enforces `idle_in_transaction_session_timeout = '30s'` and
#      `statement_timeout = '30s'` (`database/init/01_roles_and_extensions.sql`), so no
#      normal application statement or idle transaction can stay open past `MAX_TX_SECONDS`.
#   2. `audit_logs.created_at` defaults to `clock_timestamp()` at INSERT time, NOT COMMIT time.
#      Therefore, if tx A inserts `log_id = 100` at `T0`, thousands of newer rows commit
#      (`log_id = 101..5000`), a rule cycle advances `siem_state` to `5000`, and tx A finally
#      commits within `MAX_TX_SECONDS`, row `100` still carries `created_at = T0`.
#   3. On EVERY cycle we step `since` back to:
#        `min(stored, (SELECT min(log_id) FROM audit_logs
#                      WHERE created_at >= now() - (max_window + MAX_TX_SECONDS + LOOKBACK_SAFETY_SECONDS)) - 1)`
#      so row `100` is guaranteed to be included once it commits, regardless of how many rows
#      committed ahead of it. Deterministic `dedup_key`s make re-scanning already-alerted rows
#      completely idempotent.
MAX_TX_SECONDS = 30
LOOKBACK_SAFETY_SECONDS = 15


@dataclass
class CycleResult:
    outcomes: list[AlertOutcome] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    rules_run: list[str] = field(default_factory=list)

    @property
    def created(self) -> list[AlertOutcome]:
        return [o for o in self.outcomes if o.created]


def _time_bounded_since(conn: psycopg.Connection, stored: int, max_window: int) -> int:
    """Compute `since` via bounded-transaction time lookback so late-committing rows are never missed."""
    lookback_seconds = float(max_window + MAX_TX_SECONDS + LOOKBACK_SAFETY_SECONDS)
    row = conn.execute(
        """
        SELECT min(log_id) AS first_recent
        FROM audit_logs
        WHERE created_at >= now() - make_interval(secs => %s)
        """,
        (lookback_seconds,),
    ).fetchone()
    first_recent = row["first_recent"]
    if first_recent is None:
        return stored
    return max(0, min(stored, int(first_recent) - 1))


def run_rules_cycle(
    *,
    conninfo: str | None = None,
    since_log_id: int | None = None,
    rule_ids: list[str] | None = None,
    dry_run: bool | None = None,
    allowlist: str | list[str] | None = None,
    signing_key: Ed25519PrivateKey | None = None,
    api_public_key: Ed25519PublicKey | None = None,
    siem_public_key: Ed25519PublicKey | None = None,
    runners: dict[str, RuleRunner] | None = None,
    first_cycle: bool = False,
) -> CycleResult:
    """Run one detection pass.

    With `since_log_id` set the cursor is explicit and `siem_state` is not touched (unit tests).
    Otherwise the per-rule cursor from `siem_state` is combined with `_time_bounded_since()`
    on every cycle (`first_cycle` kept for backwards-compatible caller signature) and advanced
    on success. A failing rule is logged and skipped; the remaining rules still run.
    """
    _ = first_cycle
    settings = get_settings()
    dsn = conninfo if conninfo is not None else settings.siem_conninfo
    effective_dry_run = settings.dry_run if dry_run is None else dry_run
    nets = parse_allowlist(settings.siem_ip_allowlist if allowlist is None else allowlist)
    key = signing_key if signing_key is not None else load_siem_row_signing_key()
    api_pub = api_public_key if api_public_key is not None else load_row_public_key()
    siem_pub = siem_public_key if siem_public_key is not None else load_siem_row_public_key()
    active_runners = runners if runners is not None else RULE_RUNNERS

    result = CycleResult()
    with psycopg.connect(dsn, autocommit=True, row_factory=dict_row) as conn:
        rules = {
            r["rule_id"]: r
            for r in conn.execute(
                "SELECT * FROM detection_rules WHERE enabled ORDER BY rule_id"
            ).fetchall()
        }
        upper = int(conn.execute("SELECT coalesce(max(log_id), 0) AS m FROM audit_logs").fetchone()["m"])
        max_window = max([int(r["window_seconds"] or 0) for r in rules.values()] + [60])

        for rule_id, runner in active_runners.items():
            if rule_id not in rules or (rule_ids is not None and rule_id not in rule_ids):
                continue
            rule = rules[rule_id]
            try:
                if since_log_id is not None:
                    since = since_log_id
                else:
                    conn.execute(
                        "INSERT INTO siem_state (rule_id) VALUES (%s) ON CONFLICT DO NOTHING",
                        (rule_id,),
                    )
                    stored = int(
                        conn.execute(
                            "SELECT last_processed_log_id AS v FROM siem_state WHERE rule_id = %s",
                            (rule_id,),
                        ).fetchone()["v"]
                    )
                    since = _time_bounded_since(conn, stored, max_window)

                tuple_conn = _TupleAdapter(conn)
                detections = runner(tuple_conn, rule, since, upper)
                for det in detections:
                    result.outcomes.append(
                        handle_detection(
                            conn,
                            det,
                            rule,
                            dry_run=effective_dry_run,
                            allowlist=nets,
                            signing_key=key,
                            upper_log_id=upper,
                            api_public_key=api_pub,
                            siem_public_key=siem_pub,
                        )
                    )

                if since_log_id is None:
                    conn.execute(
                        """
                        UPDATE siem_state
                        SET last_processed_log_id = greatest(last_processed_log_id, %s),
                            updated_at = now()
                        WHERE rule_id = %s
                        """,
                        (upper, rule_id),
                    )
                result.rules_run.append(rule_id)
            except Exception as exc:  # noqa: BLE001 - one broken rule must not stop the others
                logger.exception("Detection rule %s failed; continuing with remaining rules", rule_id)
                result.errors[rule_id] = repr(exc)
    return result


class _TupleAdapter:
    """Lets query helpers use tuple rows while the engine connection uses dict rows."""

    def __init__(self, conn: psycopg.Connection) -> None:
        self._conn = conn

    def execute(self, query: str, params: Any = None):
        cur = self._conn.cursor(row_factory=psycopg.rows.tuple_row)
        return cur.execute(query, params)
