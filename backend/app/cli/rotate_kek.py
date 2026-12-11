"""Batch KEK rotation CLI (`python -m app.cli.rotate_kek --from 1 --to 2`).

Connects as `vault_kms_role`, which can read and update only the DEK-wrapping
columns on `vault_secrets` across tenants and never accesses secret ciphertext.
"""
import argparse
from collections.abc import Sequence
from dataclasses import dataclass
import logging
import sys
import time
from uuid import UUID

from cryptography.exceptions import InvalidTag
import psycopg

from app.core.config import get_settings
from app.core.crypto import KeyProvider, LocalKeyProvider, rewrap_dek

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RotationResult:
    rotated: int
    failed_ids: tuple[UUID, ...]
    remaining_unrotated: int

    @property
    def ok(self) -> bool:
        return not self.failed_ids and self.remaining_unrotated == 0


def rotate_kek_detailed(
    *,
    from_version: int,
    to_version: int,
    batch_size: int = 100,
    max_lock_retries: int = 3,
    retry_delay_seconds: float = 0.25,
    key_provider: KeyProvider | None = None,
    conninfo: str | None = None,
) -> RotationResult:
    """Re-wrap DEKs from `from_version` to `to_version` with lock retries and corrupt-row isolation."""
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")
    if max_lock_retries < 0:
        raise ValueError("max_lock_retries must be >= 0")
    if from_version == to_version:
        raise ValueError("from_version and to_version must differ")

    provider = key_provider if key_provider is not None else LocalKeyProvider.from_env()
    # Fail fast before opening a DB connection if either KEK version is missing.
    provider.get_kek(from_version)
    provider.get_kek(to_version)

    dsn = conninfo if conninfo is not None else get_settings().kms_conninfo
    total_rotated = 0
    failed_ids: list[UUID] = []

    with psycopg.connect(dsn, autocommit=False) as conn:
        for attempt in range(max_lock_retries + 1):
            while True:
                with conn.transaction():
                    if failed_ids:
                        rows = conn.execute(
                            """
                            SELECT secret_id, tenant_id, wrapped_dek, dek_nonce, key_version
                            FROM vault_secrets
                            WHERE key_version = %s
                              AND NOT (secret_id = ANY(%s))
                            ORDER BY secret_id
                            LIMIT %s
                            FOR UPDATE SKIP LOCKED
                            """,
                            (from_version, failed_ids, batch_size),
                        ).fetchall()
                    else:
                        rows = conn.execute(
                            """
                            SELECT secret_id, tenant_id, wrapped_dek, dek_nonce, key_version
                            FROM vault_secrets
                            WHERE key_version = %s
                            ORDER BY secret_id
                            LIMIT %s
                            FOR UPDATE SKIP LOCKED
                            """,
                            (from_version, batch_size),
                        ).fetchall()

                    if not rows:
                        break

                    for secret_id, tenant_id, wrapped_dek, dek_nonce, key_version in rows:
                        sid = UUID(str(secret_id))
                        tid = UUID(str(tenant_id))
                        try:
                            new_wrapped_dek, new_dek_nonce = rewrap_dek(
                                wrapped_dek=bytes(wrapped_dek),
                                dek_nonce=bytes(dek_nonce),
                                from_version=int(key_version),
                                to_version=to_version,
                                tenant_id=tid,
                                secret_id=sid,
                                key_provider=provider,
                            )
                        except InvalidTag:
                            logger.error(
                                "Failed to unwrap DEK (InvalidTag) for secret_id=%s tenant_id=%s; skipping row",
                                sid,
                                tid,
                            )
                            failed_ids.append(sid)
                            continue

                        conn.execute(
                            """
                            UPDATE vault_secrets
                            SET wrapped_dek = %s,
                                dek_nonce   = %s,
                                key_version = %s
                            WHERE secret_id = %s
                            """,
                            (new_wrapped_dek, new_dek_nonce, to_version, sid),
                        )
                        total_rotated += 1

            # Verify whether any rows still remain at `from_version` (e.g. skipped by SKIP LOCKED).
            with conn.transaction():
                total_remaining = conn.execute(
                    "SELECT count(*) FROM vault_secrets WHERE key_version = %s",
                    (from_version,),
                ).fetchone()[0]

            locked_remaining = total_remaining - len(failed_ids)
            if locked_remaining <= 0:
                break

            if attempt < max_lock_retries:
                logger.warning(
                    "%d row(s) at KEK v%d were locked during rotation; retrying (%d/%d) after %.2fs",
                    locked_remaining,
                    from_version,
                    attempt + 1,
                    max_lock_retries,
                    retry_delay_seconds,
                )
                if retry_delay_seconds > 0:
                    time.sleep(retry_delay_seconds)

    return RotationResult(
        rotated=total_rotated,
        failed_ids=tuple(failed_ids),
        remaining_unrotated=total_remaining,
    )


def rotate_kek(
    *,
    from_version: int,
    to_version: int,
    batch_size: int = 100,
    key_provider: KeyProvider | None = None,
    conninfo: str | None = None,
) -> int:
    """Convenience wrapper returning rotated count when clean, or raising RuntimeError if incomplete."""
    result = rotate_kek_detailed(
        from_version=from_version,
        to_version=to_version,
        batch_size=batch_size,
        key_provider=key_provider,
        conninfo=conninfo,
    )
    if not result.ok:
        raise RuntimeError(
            f"KEK rotation incomplete: remaining={result.remaining_unrotated}, "
            f"failed_ids={[str(x) for x in result.failed_ids]}. "
            f"DO NOT remove KEK v{from_version}."
        )
    return result.rotated


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Re-wrap Vault DEKs from one KEK version to another without touching ciphertext.",
    )
    parser.add_argument(
        "--from",
        dest="from_version",
        type=int,
        required=True,
        help="Source KEK version currently wrapping the DEKs.",
    )
    parser.add_argument(
        "--to",
        dest="to_version",
        type=int,
        required=True,
        help="Target KEK version to re-wrap the DEKs under.",
    )
    parser.add_argument(
        "--batch-size",
        dest="batch_size",
        type=int,
        default=100,
        help="Maximum rows rotated per database transaction (default: 100).",
    )
    parser.add_argument(
        "--max-retries",
        dest="max_retries",
        type=int,
        default=3,
        help="Retries for rows skipped due to concurrent row locks (default: 3).",
    )
    parser.add_argument(
        "--retry-delay",
        dest="retry_delay",
        type=float,
        default=0.25,
        help="Seconds to sleep between lock retries (default: 0.25).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    result = rotate_kek_detailed(
        from_version=args.from_version,
        to_version=args.to_version,
        batch_size=args.batch_size,
        max_lock_retries=args.max_retries,
        retry_delay_seconds=args.retry_delay,
    )
    print(
        f"Rotated {result.rotated} secret DEK(s) from KEK v{args.from_version} to KEK v{args.to_version}."
    )

    if result.failed_ids:
        formatted = ", ".join(str(sid) for sid in result.failed_ids)
        print(
            f"ERROR: {len(result.failed_ids)} row(s) failed DEK integrity check (InvalidTag): [{formatted}].",
            file=sys.stderr,
        )

    locked_left = result.remaining_unrotated - len(result.failed_ids)
    if locked_left > 0:
        print(
            f"WARNING: {locked_left} row(s) remain locked/unrotated at KEK v{args.from_version}.",
            file=sys.stderr,
        )

    if not result.ok:
        print(
            f"CRITICAL: {result.remaining_unrotated} row(s) still use KEK v{args.from_version} — "
            f"DO NOT remove old KEK (VAULT_KEK_V{args.from_version})!",
            file=sys.stderr,
        )
        return 2 if result.failed_ids else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
