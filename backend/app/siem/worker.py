"""Phase F5 periodic SIEM anchor + incremental verification runner.

Runs as `siem_worker_role` inside the `siem` container:
- Every `ANCHOR_INTERVAL_SECONDS` (default 60s): signs & appends new chain heads
- Every `VERIFY_INTERVAL_SECONDS` (default 30s): runs incremental 7-point verification

Phase F6 will extend this loop with `LISTEN audit_events` and behavioral detection rules.
"""
import argparse
from collections.abc import Sequence
import logging
import signal
import time

import psycopg

from app.core.config import get_settings
from app.siem.anchor import anchor_once, load_public_key, load_signing_key
from app.siem.verifier import verify_all_chains

logger = logging.getLogger("zerovault.siem")


def check_health() -> None:
    """Container healthcheck: verify Ed25519 keys load and DB is reachable as `siem_worker_role`."""
    settings = get_settings()
    load_signing_key()
    load_public_key()
    with psycopg.connect(settings.siem_conninfo) as conn:
        conn.execute("SELECT 1")


def run_loop() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    settings = get_settings()
    anchor_interval = max(1, settings.anchor_interval_seconds)
    verify_interval = max(1, settings.verify_interval_seconds)

    # Validate keys immediately at startup (fail fast).
    signing_key = load_signing_key()
    public_key = load_public_key()

    stop_requested = False

    def _handle_signal(signum: int, _frame) -> None:
        nonlocal stop_requested
        logger.info("Received signal %d; shutting down SIEM loop", signum)
        stop_requested = True

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    logger.info(
        "Starting SIEM anchoring/verifier loop (anchor=%ds, verify=%ds, file=%s)",
        anchor_interval,
        verify_interval,
        settings.anchor_file_path,
    )

    next_verify = time.monotonic()
    next_anchor = time.monotonic()

    while not stop_requested:
        now = time.monotonic()
        if now >= next_verify:
            try:
                report = verify_all_chains(full=False, public_key=public_key)
                if not report.ok:
                    logger.critical(
                        "Chain integrity check found %d violation(s) (%d new alerts)",
                        len(report.violations),
                        report.alerts_inserted,
                    )
            except Exception:
                logger.exception("Error during incremental chain verification")
            next_verify = time.monotonic() + verify_interval

        if now >= next_anchor:
            try:
                written = anchor_once(signing_key=signing_key)
                if written:
                    logger.info("Anchored %d updated chain(s)", len(written))
            except Exception:
                logger.exception("Error during chain anchoring")
            next_anchor = time.monotonic() + anchor_interval

        time.sleep(0.5)

    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ZeroVault SIEM background loop (Phase F5).")
    parser.add_argument(
        "--healthcheck",
        action="store_true",
        help="Verify SIEM keys and DB connectivity and exit.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run one incremental verify + anchor pass and exit.",
    )
    args = parser.parse_args(argv)

    if args.healthcheck:
        check_health()
        return 0
    if args.once:
        verify_all_chains(full=False)
        anchor_once()
        return 0
    return run_loop()


if __name__ == "__main__":
    raise SystemExit(main())
