"""Phase F5 periodic SIEM anchor + incremental/full verification runner.

Runs as `siem_worker_role` inside the `siem` container:
- Every `VERIFY_INTERVAL_SECONDS` (default 30s): incremental 8-point verification
  from the latest verified external anchor
- Every `FULL_VERIFY_INTERVAL_SECONDS` (default 300s): full genesis-to-head
  verification to catch pre-anchor single-column edits
- Every `ANCHOR_INTERVAL_SECONDS` (default 60s): signs & appends new chain heads

Phase F6 will extend this loop with `LISTEN audit_events` and behavioral detection rules.
"""
import argparse
from collections.abc import Callable, Sequence
import logging
from pathlib import Path
import signal
import time

import psycopg

from app.core.config import get_settings
from app.siem.anchor import anchor_once, load_public_key, load_signing_key
from app.siem.chain_hash import load_row_public_key
from app.siem.verifier import verify_all_chains

logger = logging.getLogger("zerovault.siem")


def check_health() -> None:
    """Container healthcheck: verify Ed25519 keys load and DB is reachable as `siem_worker_role`."""
    settings = get_settings()
    load_signing_key()
    load_public_key()
    load_row_public_key()
    with psycopg.connect(settings.siem_conninfo) as conn:
        conn.execute("SELECT 1")


def run_loop(
    *,
    anchor_interval_override: float | None = None,
    verify_interval_override: float | None = None,
    full_verify_interval_override: float | None = None,
    anchor_file: Path | str | None = None,
    tick_sleep: float = 0.5,
    stop_when: Callable[[], bool] | None = None,
    register_signals: bool = True,
) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    settings = get_settings()
    anchor_interval = (
        float(anchor_interval_override)
        if anchor_interval_override is not None
        else float(max(1, settings.anchor_interval_seconds))
    )
    verify_interval = (
        float(verify_interval_override)
        if verify_interval_override is not None
        else float(max(1, settings.verify_interval_seconds))
    )
    full_verify_interval = (
        float(full_verify_interval_override)
        if full_verify_interval_override is not None
        else float(max(1, settings.full_verify_interval_seconds))
    )
    target_anchor_file = (
        Path(anchor_file) if anchor_file is not None else Path(settings.anchor_file_path)
    )

    # Validate keys immediately at startup (fail fast).
    signing_key = load_signing_key()
    public_key = load_public_key()
    row_public_key = load_row_public_key()

    stop_requested = False

    if register_signals:

        def _handle_signal(signum: int, _frame) -> None:
            nonlocal stop_requested
            logger.info("Received signal %d; shutting down SIEM loop", signum)
            stop_requested = True

        signal.signal(signal.SIGTERM, _handle_signal)
        signal.signal(signal.SIGINT, _handle_signal)

    logger.info(
        "Starting SIEM loop (anchor=%.2fs, verify=%.2fs, full_verify=%.2fs, file=%s)",
        anchor_interval,
        verify_interval,
        full_verify_interval,
        target_anchor_file,
    )

    start_mono = time.monotonic()
    next_verify = start_mono
    next_full_verify = start_mono + full_verify_interval
    next_anchor = start_mono

    while not stop_requested:
        if stop_when is not None and stop_when():
            break

        now = time.monotonic()
        if now >= next_full_verify:
            try:
                report = verify_all_chains(
                    full=True,
                    anchor_file=target_anchor_file,
                    public_key=public_key,
                    row_public_key=row_public_key,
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
        elif now >= next_verify:
            try:
                report = verify_all_chains(
                    full=False,
                    anchor_file=target_anchor_file,
                    public_key=public_key,
                    row_public_key=row_public_key,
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

        if time.monotonic() >= next_anchor:
            try:
                written = anchor_once(anchor_file=target_anchor_file, signing_key=signing_key)
                if written:
                    logger.info("Anchored %d updated chain(s)", len(written))
            except Exception:
                logger.exception("Error during chain anchoring")
            next_anchor = time.monotonic() + anchor_interval

        if stop_when is not None and stop_when():
            break
        time.sleep(tick_sleep)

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
