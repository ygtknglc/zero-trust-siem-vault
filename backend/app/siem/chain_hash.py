"""Length-prefixed canonical audit serialization, SHA-256 chain hashing, and Ed25519 row signing.

Bit-for-bit identical to `canonical_audit_field()` and `audit_logs_hash_chain_trg()`
in `database/init/04_hash_chain_triggers.sql`. Shared between the API audit writer
and the SIEM chain verifier.

IMPORTANT on `ip_address` vs `ip_host`:
Python's `ipaddress` normalizes IPv4-compatible IPv6 addresses like `'::1.2.3.4'`
to `'::102:304'`, whereas PostgreSQL `pg_catalog.host('::1.2.3.4'::inet)` returns
`'::1.2.3.4'`. `format_ip_host()` preserves `::d.d.d.d` to match PG at sign time,
and when verifying rows read from PostgreSQL, `SELECT host(ip_address)` is passed
verbatim via `ip_host=...` so zero Python IP reformatting occurs.
"""
import base64
import binascii
from datetime import datetime, timezone
import hashlib
from ipaddress import IPv4Address, IPv4Interface, IPv6Address, IPv6Interface, ip_interface
import os
from pathlib import Path
import re
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from app.core.crypto import _read_dotenv_file

SYSTEM_CHAIN_ID = UUID("00000000-0000-0000-0000-000000000000")

ED25519_KEY_BYTES = 32
ED25519_SIG_BYTES = 64
ROW_SIG_DOMAIN_PREFIX = b"ZEROVAULT_AUDIT_ROW_V1|"
_IPV4_COMPAT_V6_RE = re.compile(r"^::(\d{1,3}(?:\.\d{1,3}){3})(?:/\d+)?$")

IPAddressLike = str | IPv4Address | IPv6Address | IPv4Interface | IPv6Interface


class RowSigningKeyError(ValueError):
    """Raised when `AUDIT_ROW_SIGNING_KEY` or `AUDIT_ROW_PUBLIC_KEY` is missing or malformed."""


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
    """Format an IP to match PostgreSQL `pg_catalog.host(inet)` (including `::d.d.d.d`)."""
    raw = str(ip_address).strip()
    match = _IPV4_COMPAT_V6_RE.match(raw)
    if match is not None:
        # Validate the embedded IPv4 octets while preserving PG's `::a.b.c.d` output form.
        ip_interface(match.group(1))
        return f"::{match.group(1)}"
    return ip_interface(raw).ip.compressed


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
    app_sig: bytes | None = None,
) -> bytes:
    """Build the exact 13-field UTF-8 byte sequence hashed by `audit_logs_hash_chain_trg()`."""
    if isinstance(chain_seq, bool) or not isinstance(chain_seq, int) or chain_seq < 1:
        raise ValueError("chain_seq must be a positive integer")

    app_sig_hex = bytes(app_sig).hex() if app_sig is not None else None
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
        app_sig_hex,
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
    app_sig: bytes | None = None,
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
        app_sig=app_sig,
    )
    return hashlib.sha256(payload).digest()


# -------------------------------------------- Ed25519 row authenticity (app_sig)
def _read_row_key_env(var_name: str, explicit_b64: str | None = None) -> bytes:
    if explicit_b64 is not None:
        raw = explicit_b64.strip()
    elif var_name in os.environ:
        raw = os.environ[var_name].strip()
    else:
        raw = _read_dotenv_file(Path(".env")).get(var_name, "").strip()

    if not raw:
        raise RowSigningKeyError(f"{var_name} is not configured")
    try:
        decoded = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RowSigningKeyError(f"{var_name} is not valid base64") from exc
    if len(decoded) != ED25519_KEY_BYTES:
        raise RowSigningKeyError(
            f"{var_name} decoded to {len(decoded)} bytes; expected {ED25519_KEY_BYTES} bytes"
        )
    return decoded


def load_row_signing_key(raw_b64: str | None = None) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(
        _read_row_key_env("AUDIT_ROW_SIGNING_KEY", raw_b64)
    )


def load_row_public_key(raw_b64: str | None = None) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(
        _read_row_key_env("AUDIT_ROW_PUBLIC_KEY", raw_b64)
    )


def canonicalize_row_signature_payload(
    *,
    tenant_id: UUID | str | None,
    actor_id: UUID | str | None,
    api_key_id: UUID | str | None,
    action_type: str,
    target_resource: str | None,
    ip_address: IPAddressLike | None = None,
    ip_host: str | None = None,
    user_agent: str | None,
    request_id: UUID | str | None,
) -> bytes:
    """Domain-separated canonical payload for Ed25519 `app_sig` over the 8 application fields."""
    fields: tuple[str | None, ...] = (
        _uuid_str(tenant_id),
        _uuid_str(actor_id),
        _uuid_str(api_key_id),
        action_type,
        target_resource,
        _resolve_ip_field(ip_address, ip_host),
        user_agent,
        _uuid_str(request_id),
    )
    return ROW_SIG_DOMAIN_PREFIX + b"|".join(encode_canonical_field(f) for f in fields)


_row_signing_key: Ed25519PrivateKey | None = None


def init_row_signing_key(key: Ed25519PrivateKey | None = None) -> Ed25519PrivateKey:
    global _row_signing_key
    _row_signing_key = key if key is not None else load_row_signing_key()
    return _row_signing_key


def set_row_signing_key(key: Ed25519PrivateKey | None) -> None:
    global _row_signing_key
    _row_signing_key = key


def get_row_signing_key() -> Ed25519PrivateKey:
    global _row_signing_key
    if _row_signing_key is None:
        _row_signing_key = load_row_signing_key()
    return _row_signing_key


def sign_audit_row_fields(
    *,
    tenant_id: UUID | str | None,
    actor_id: UUID | str | None,
    api_key_id: UUID | str | None,
    action_type: str,
    target_resource: str | None,
    ip_address: IPAddressLike | None = None,
    ip_host: str | None = None,
    user_agent: str | None,
    request_id: UUID | str | None,
    signing_key: Ed25519PrivateKey | None = None,
) -> bytes:
    """Sign an audit row's 8 application fields with `AUDIT_ROW_SIGNING_KEY` (64-byte Ed25519)."""
    priv = signing_key if signing_key is not None else get_row_signing_key()
    payload = canonicalize_row_signature_payload(
        tenant_id=tenant_id,
        actor_id=actor_id,
        api_key_id=api_key_id,
        action_type=action_type,
        target_resource=target_resource,
        ip_address=ip_address,
        ip_host=ip_host,
        user_agent=user_agent,
        request_id=request_id,
    )
    return priv.sign(payload)


def verify_audit_row_signature(
    *,
    app_sig: bytes | None,
    public_key: Ed25519PublicKey,
    tenant_id: UUID | str | None,
    actor_id: UUID | str | None,
    api_key_id: UUID | str | None,
    action_type: str,
    target_resource: str | None,
    ip_host: str,
    user_agent: str | None,
    request_id: UUID | str | None,
) -> bool:
    """Verify a row's `app_sig` against `AUDIT_ROW_PUBLIC_KEY` (Check 8)."""
    if app_sig is None or len(app_sig) != ED25519_SIG_BYTES:
        return False
    payload = canonicalize_row_signature_payload(
        tenant_id=tenant_id,
        actor_id=actor_id,
        api_key_id=api_key_id,
        action_type=action_type,
        target_resource=target_resource,
        ip_host=ip_host,
        user_agent=user_agent,
        request_id=request_id,
    )
    try:
        public_key.verify(bytes(app_sig), payload)
        return True
    except InvalidSignature:
        return False
