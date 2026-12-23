"""SIEM background loop (F5 anchoring/verification + F6 detection rules).

Runs as `siem_worker_role` inside the `siem` container:
- `LISTEN audit_events` (dedicated autocommit connection, 1s debounce) wakes the rule engine
- every `RULE_POLL_INTERVAL_SECONDS` (default 10s) a periodic rule pass is the safety net
- every `VERIFY_INTERVAL_SECONDS` (default 30s): incremental 9-point chain verification
- every `FULL_VERIFY_INTERVAL_SECONDS` (default 300s): full genesis-to-head verification
- every `ANCHOR_INTERVAL_SECONDS` (default 60s): signs & appends new chain heads
Each job is wrapped in its own try/except so one failing job never stops the others.
"""
import argparse
from collections.abc import Callable, Sequence
import logging
from pathlib import Path
import signal
import time

import psycopg

from app.core.config import get_settings
from app.siem import mirror
from app.siem.anchor import anchor_once, load_public_key, load_signing_key
from app.siem.chain_hash import (
    load_row_public_key,
    load_siem_row_public_key,
    load_siem_row_signing_key,
)
from app.siem.rules import run_rules_cycle
from app.siem.verifier import verify_all_chains

logger = logging.getLogger("zerovault.siem")


def check_health() -> None:
    """Container healthcheck: verify keys load and DB is reachable as `siem_worker_role`."""
    settings = get_settings()
    load_signing_key()
    load_public_key()
    load_row_public_key()
    load_siem_row_public_key()
    load_siem_row_signing_key()
    with psycopg.connect(settings.siem_conninfo) as conn:
        conn.execute("SELECT 1")


def run_loop(
    *,
    anchor_interval_override: float | None = None,
    verify_interval_override: float | None = None,
    full_verify_interval_override: float | None = None,
    rule_interval_override: float | None = None,
    debounce_override: float | None = None,
    anchor_file: Path | str | None = None,
    tick_sleep: float = 0.5,
    stop_when: Callable[[], bool] | None = None,
    register_signals: bool = True,
    rules_enabled: bool = True,
    anchoring_enabled: bool = True,
    verification_enabled: bool = True,
    dry_run: bool | None = None,
    allowlist: str | None = None,
) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    settings = get_settings()

    def _pick(override: float | None, configured: float, floor: float = 0.01) -> float:
        return float(override) if override is not None else float(max(floor, configured))

    anchor_interval = _pick(anchor_interval_override, settings.anchor_interval_seconds, 1)
    verify_interval = _pick(verify_interval_override, settings.verify_interval_seconds, 1)
    full_verify_interval = _pick(
        full_verify_interval_override, settings.full_verify_interval_seconds, 1
    )
    rule_interval = _pick(rule_interval_override, settings.rule_poll_interval_seconds, 1)
    debounce = _pick(debounce_override, settings.rule_debounce_seconds, 0)
    target_anchor_file = (
        Path(anchor_file) if anchor_file is not None else Path(settings.anchor_file_path)
    )

    # Validate every key immediately at startup (fail fast).
    signing_key = load_signing_key()
    public_key = load_public_key()
    row_public_key = load_row_public_key()
    siem_row_public_key = load_siem_row_public_key()
    siem_row_signing_key = load_siem_row_signing_key()

    stop_requested = False
    if register_signals:

        def _handle_signal(signum: int, _frame) -> None:
            nonlocal stop_requested
            logger.info("Received signal %d; shutting down SIEM loop", signum)
            stop_requested = True

        signal.signal(signal.SIGTERM, _handle_signal)
        signal.signal(signal.SIGINT, _handle_signal)

    logger.info(
        "Starting SIEM loop (anchor=%.2fs verify=%.2fs full=%.2fs rules=%.2fs debounce=%.2fs)",
        anchor_interval,
        verify_interval,
        full_verify_interval,
        rule_interval,
        debounce,
    )

    listen_conn: psycopg.Connection | None = None
    if rules_enabled:
        listen_conn = psycopg.connect(settings.siem_conninfo, autocommit=True)
        listen_conn.execute("LISTEN audit_events")

    first_rule_cycle = True
    notify_pending = False
    last_rule_run = 0.0
    start_mono = time.monotonic()
    next_verify = start_mono
    next_full_verify = start_mono + full_verify_interval
    next_anchor = start_mono
    next_rules = start_mono

    def _run_rules() -> None:
        nonlocal first_rule_cycle
        try:
            result = run_rules_cycle(
                dry_run=dry_run,
                allowlist=allowlist,
                signing_key=siem_row_signing_key,
                first_cycle=first_rule_cycle,
            )
            first_rule_cycle = False
            for rule_id, err in result.errors.items():
                logger.error("Rule %s error: %s", rule_id, err)
        except Exception:
            logger.exception("Rule engine cycle failed")

    try:
        while not stop_requested:
            if stop_when is not None and stop_when():
                break

            now = time.monotonic()

            if rules_enabled:
                due_periodic = now >= next_rules
                due_notify = notify_pending and now >= last_rule_run + debounce
                if due_periodic or due_notify:
                    notify_pending = False
                    _run_rules()
                    last_rule_run = time.monotonic()
                    next_rules = last_rule_run + rule_interval

            if verification_enabled and now >= next_full_verify:
                try:
                    report = verify_all_chains(
                        full=True,
                        anchor_file=target_anchor_file,
                        public_key=public_key,
                        row_public_key=row_public_key,
                        siem_row_public_key=siem_row_public_key,
                        anchor_interval_seconds=anchor_interval,
                    )
                    if not report.ok:
                        logger.critical(
                            "Full chain verification found %d violation(s) (%d new alerts)",
                            len(report.violations),
                            report.alerts_inserted,
                        )
                except Exception:
                    logger.exception("Error during full chain verification")
                finished = time.monotonic()
                next_full_verify = finished + full_verify_interval
                next_verify = finished + verify_interval
            elif verification_enabled and now >= next_verify:
                try:
                    report = verify_all_chains(
                        full=False,
                        anchor_file=target_anchor_file,
                        public_key=public_key,
                        row_public_key=row_public_key,
                        siem_row_public_key=siem_row_public_key,
                        anchor_interval_seconds=anchor_interval,
                    )
                    if not report.ok:
                        logger.critical(
                            "Incremental chain verification found %d violation(s) (%d new alerts)",
                            len(report.violations),
                            report.alerts_inserted,
                        )
                except Exception:
                    logger.exception("Error during incremental chain verification")
                next_verify = time.monotonic() + verify_interval

            if anchoring_enabled and time.monotonic() >= next_anchor:
                try:
                    written = anchor_once(anchor_file=target_anchor_file, signing_key=signing_key)
                    if written:
                        logger.info("Anchored %d updated chain(s)", len(written))
                except Exception:
                    logger.exception("Error during chain anchoring")
                # Separate from anchoring: an unreachable copy must not stop it, and the next pass catches up.
                try:
                    if target := mirror.configured():
                        mirror.sync(target_anchor_file, *target)
                        for problem in mirror.check(target_anchor_file, target[0], target[1]):
                            logger.critical("Anchor mirror mismatch: %s", problem)
                except Exception:
                    logger.exception("Error while copying anchors to the write-once store")
                next_anchor = time.monotonic() + anchor_interval

            if stop_when is not None and stop_when():
                break

            if listen_conn is not None:
                # Waiting on NOTIFY doubles as the loop's sleep.
                for _notice in listen_conn.notifies(timeout=tick_sleep):
                    notify_pending = True
                    break
            else:
                time.sleep(tick_sleep)
    finally:
        if listen_conn is not None:
            listen_conn.close()

    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ZeroVault SIEM background loop (F5 + F6).")
    parser.add_argument("--healthcheck", action="store_true", help="Verify keys + DB and exit.")
    parser.add_argument("--once", action="store_true", help="Run one rules + verify + anchor pass.")
    args = parser.parse_args(argv)

    if args.healthcheck:
        check_health()
        return 0
    if args.once:
        run_rules_cycle(first_cycle=True)
        verify_all_chains(full=False)
        anchor_once()
        return 0
    return run_loop()


if __name__ == "__main__":
    raise SystemExit(main())
