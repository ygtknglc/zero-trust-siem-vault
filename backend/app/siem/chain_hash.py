"""Length-prefixed canonical audit serialization and SHA-256 chain hashing.

Bit-for-bit identical to `canonical_audit_field()` and `audit_logs_hash_chain_trg()`
in `database/init/04_hash_chain_triggers.sql`. Shared with the F5 chain verifier.

IMPORTANT on `ip_address` vs `ip_host`:
Python's `ipaddress` normalizes IPv4-compatible IPv6 addresses like `'::1.2.3.4'`
to `'::102:304'`, whereas PostgreSQL `pg_catalog.host('::1.2.3.4'::inet)` returns
`'::1.2.3.4'`. When verifying rows read from PostgreSQL, select `host(ip_address)`
as text and pass it via `ip_host=...` so zero Python IP reformatting occurs.
"""
from datetime import datetime, timezone
import hashlib
from ipaddress import IPv4Address, IPv4Interface, IPv6Address, IPv6Interface, ip_interface
from uuid import UUID

SYSTEM_CHAIN_ID = UUID("00000000-0000-0000-0000-000000000000")

IPAddressLike = str | IPv4Address | IPv6Address | IPv4Interface | IPv6Interface


def encode_canonical_field(value: str | None) -> bytes:
    """Encode NULL as `b'-'` and non-NULL strings as `<utf8_byte_len>:<utf8_bytes>`."""
    if value is None:
        return b"-"
    raw = value.encode("utf-8")
    return f"{len(raw)}:".encode("ascii") + raw


def format_utc_timestamp(created_at: datetime) -> str:
    """Format a timezone-aware timestamp identically to PostgreSQL `YYYY-MM-DD"T"HH24:MI:SS.US"Z"`."""
    if created_at.tzinfo is None or created_at.utcoffset() is None:
        raise ValueError("created_at must be a timezone-aware datetime")
    utc_dt = created_at.astimezone(timezone.utc)
    return (
        f"{utc_dt.year:04d}-{utc_dt.month:02d}-{utc_dt.day:02d}"
        f"T{utc_dt.hour:02d}:{utc_dt.minute:02d}:{utc_dt.second:02d}"
        f".{utc_dt.microsecond:06d}Z"
    )


def format_ip_host(ip_address: IPAddressLike) -> str:
    """Fallback IP formatter when PostgreSQL `host(ip_address)` text is not supplied directly."""
    return ip_interface(str(ip_address)).ip.compressed


def compute_genesis_hash(chain_id: UUID) -> bytes:
    """Compute the 32-byte genesis `last_hash` for `chain_id` (`SHA-256('GENESIS|' || chain_id)`)."""
    canonical_id = str(UUID(str(chain_id))).lower()
    return hashlib.sha256(f"GENESIS|{canonical_id}".encode("utf-8")).digest()


def _uuid_str(value: UUID | str | None) -> str | None:
    if value is None:
        return None
    return str(UUID(str(value))).lower()


def _resolve_ip_field(
    ip_address: IPAddressLike | None,
    ip_host: str | None,
) -> str:
    if ip_host is not None:
        return ip_host
    if ip_address is not None:
        return format_ip_host(ip_address)
    raise ValueError("Either `ip_host` (verbatim PG `host(ip_address)`) or `ip_address` is required")


def canonicalize_audit_record(
    *,
    chain_id: UUID | str,
    chain_seq: int,
    tenant_id: UUID | str | None,
    actor_id: UUID | str | None,
    api_key_id: UUID | str | None,
    action_type: str,
    target_resource: str | None,
    ip_address: IPAddressLike | None = None,
    ip_host: str | None = None,
    user_agent: str | None,
    request_id: UUID | str | None,
    created_at: datetime,
    prev_hash: bytes,
) -> bytes:
    """Build the exact UTF-8 byte sequence hashed by `audit_logs_hash_chain_trg()`."""
    if isinstance(chain_seq, bool) or not isinstance(chain_seq, int) or chain_seq < 1:
        raise ValueError("chain_seq must be a positive integer")

    fields: tuple[str | None, ...] = (
        _uuid_str(chain_id),
        str(chain_seq),
        _uuid_str(tenant_id),
        _uuid_str(actor_id),
        _uuid_str(api_key_id),
        action_type,
        target_resource,
        _resolve_ip_field(ip_address, ip_host),
        user_agent,
        _uuid_str(request_id),
        format_utc_timestamp(created_at),
        bytes(prev_hash).hex(),
    )
    return b"|".join(encode_canonical_field(field) for field in fields)


def compute_entry_hash(
    *,
    chain_id: UUID | str,
    chain_seq: int,
    tenant_id: UUID | str | None,
    actor_id: UUID | str | None,
    api_key_id: UUID | str | None,
    action_type: str,
    target_resource: str | None,
    ip_address: IPAddressLike | None = None,
    ip_host: str | None = None,
    user_agent: str | None,
    request_id: UUID | str | None,
    created_at: datetime,
    prev_hash: bytes,
) -> bytes:
    """Return the 32-byte SHA-256 `curr_hash` for an `audit_logs` record."""
    payload = canonicalize_audit_record(
        chain_id=chain_id,
        chain_seq=chain_seq,
        tenant_id=tenant_id,
        actor_id=actor_id,
        api_key_id=api_key_id,
        action_type=action_type,
        target_resource=target_resource,
        ip_address=ip_address,
        ip_host=ip_host,
        user_agent=user_agent,
        request_id=request_id,
        created_at=created_at,
        prev_hash=prev_hash,
    )
    return hashlib.sha256(payload).digest()
