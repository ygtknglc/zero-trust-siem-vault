"""Batch KEK rotation CLI (`python -m app.cli.rotate_kek --from 1 --to 2`).

Connects as `vault_kms_role`, which can read and update only the DEK-wrapping
columns on `vault_secrets` across tenants and never accesses secret ciphertext.
"""
import argparse
from collections.abc import Sequence
from uuid import UUID

import psycopg

from app.core.config import get_settings
from app.core.crypto import KeyProvider, LocalKeyProvider, rewrap_dek


def rotate_kek(
    *,
    from_version: int,
    to_version: int,
    batch_size: int = 100,
    key_provider: KeyProvider | None = None,
    conninfo: str | None = None,
) -> int:
    """Re-wrap all DEKs at `from_version` under `to_version` in single-transaction batches."""
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")
    if from_version == to_version:
        raise ValueError("from_version and to_version must differ")

    provider = key_provider if key_provider is not None else LocalKeyProvider.from_env()
    # Fail fast before opening a DB connection if either KEK version is missing.
    provider.get_kek(from_version)
    provider.get_kek(to_version)

    dsn = conninfo if conninfo is not None else get_settings().kms_conninfo
    total_rotated = 0

    with psycopg.connect(dsn, autocommit=False) as conn:
        while True:
            with conn.transaction():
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
                    new_wrapped_dek, new_dek_nonce = rewrap_dek(
                        wrapped_dek=bytes(wrapped_dek),
                        dek_nonce=bytes(dek_nonce),
                        from_version=int(key_version),
                        to_version=to_version,
                        tenant_id=UUID(str(tenant_id)),
                        secret_id=UUID(str(secret_id)),
                        key_provider=provider,
                    )
                    conn.execute(
                        """
                        UPDATE vault_secrets
                        SET wrapped_dek = %s,
                            dek_nonce   = %s,
                            key_version = %s
                        WHERE secret_id = %s
                        """,
                        (new_wrapped_dek, new_dek_nonce, to_version, secret_id),
                    )
                    total_rotated += 1

    return total_rotated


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
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    rotated = rotate_kek(
        from_version=args.from_version,
        to_version=args.to_version,
        batch_size=args.batch_size,
    )
    print(f"Rotated {rotated} secret DEK(s) from KEK v{args.from_version} to KEK v{args.to_version}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
