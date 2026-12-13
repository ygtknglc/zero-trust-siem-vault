"""API key generation, constant-time verification, and FastAPI auth dependencies."""
from collections.abc import Callable, Coroutine
import hashlib
import hmac
import secrets
from typing import Any, Literal, NamedTuple
from uuid import UUID

from fastapi import Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict

from app.core.audit import (
    commit_auth_failure,
    commit_policy_violation,
    get_client_ip,
    get_request_id,
)
from app.core.db import get_pool

Role = Literal["tenant_admin", "developer", "auditor"]

KEY_PREFIX_LENGTH = 8
_AUTH_ERROR_DETAIL = "Invalid credentials"
_DUMMY_KEY_HASH = "0" * 64


class GeneratedApiKey(NamedTuple):
    raw_key: str
    key_prefix: str
    key_hash: str


class Principal(BaseModel):
    model_config = ConfigDict(frozen=True)

    key_id: UUID
    tenant_id: UUID
    user_id: UUID
    role: Role


def hash_api_key(raw_key: str) -> str:
    """Return the hex-encoded SHA-256 digest of a high-entropy API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def verify_api_key_hash(raw_key: str, expected_hash: str) -> bool:
    """Compare the SHA-256 digest of `raw_key` against `expected_hash` in constant time."""
    return hmac.compare_digest(hash_api_key(raw_key), expected_hash)


def generate_api_key() -> GeneratedApiKey:
    """Generate a high-entropy API key formatted as `zt_<prefix8>_<secret>`."""
    prefix = secrets.token_hex(KEY_PREFIX_LENGTH // 2)  # 8 hex chars
    secret = secrets.token_hex(24)  # 48 hex chars (192 bits of entropy)
    raw_key = f"zt_{prefix}_{secret}"
    return GeneratedApiKey(
        raw_key=raw_key,
        key_prefix=prefix,
        key_hash=hash_api_key(raw_key),
    )


def parse_api_key_prefix(raw_key: str) -> str | None:
    """Extract the 8-character lookup prefix from `zt_<prefix8>_<secret>`, or None if malformed."""
    if not raw_key or any(ch.isspace() for ch in raw_key):
        return None
    parts = raw_key.split("_", 2)
    if len(parts) != 3:
        return None
    tag, prefix, secret = parts
    if tag != "zt" or len(prefix) != KEY_PREFIX_LENGTH or not secret:
        return None
    return prefix


def _unauthorized() -> HTTPException:
    # Never disclose whether the key was missing, malformed, unknown, or revoked.
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=_AUTH_ERROR_DETAIL,
    )


async def authenticate_principal(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> Principal:
    """Authenticate an incoming request strictly following the §7.3 check order."""
    ip_address = get_client_ip(request)
    user_agent = request.headers.get("user-agent")
    request_id = get_request_id(request)

    async with get_pool().connection() as conn:
        # 1. Blocked IP/CIDR check comes first -> 403 even if a valid key were supplied.
        # Uses `<<=` (subnet-or-equal) backed by `blocked_ips_ip_gist` so both IPv4 /32
        # and IPv6 /64 blocks match every address inside the blocked prefix.
        cur = await conn.execute(
            """
            SELECT 1
            FROM blocked_ips
            WHERE %s::inet <<= ip_address
              AND (blocked_until IS NULL OR blocked_until > now())
            """,
            (ip_address,),
        )
        if await cur.fetchone() is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied",
            )

        # 2. Validate key format and extract the 8-char prefix.
        prefix = parse_api_key_prefix(x_api_key) if x_api_key is not None else None
        if x_api_key is None or prefix is None:
            row = None
        else:
            # 3. Pre-tenant lookup via SECURITY DEFINER function.
            cur = await conn.execute(
                """
                SELECT key_id, tenant_id, user_id, role, key_hash, key_is_revoked, user_is_revoked
                FROM lookup_api_key(%s)
                """,
                (prefix,),
            )
            row = await cur.fetchone()

    if x_api_key is None or prefix is None:
        await commit_auth_failure(
            ip_address=ip_address,
            user_agent=user_agent,
            attempted_prefix=prefix,
            request_id=request_id,
        )
        raise _unauthorized()

    if row is None:
        verify_api_key_hash(x_api_key, _DUMMY_KEY_HASH)
        await commit_auth_failure(
            ip_address=ip_address,
            user_agent=user_agent,
            attempted_prefix=prefix,
            request_id=request_id,
        )
        raise _unauthorized()

    key_id, tenant_id, user_id, role, expected_hash, key_is_revoked, user_is_revoked = row

    # 4. Constant-time SHA-256 verification, key revocation, and user revocation.
    hash_matches = verify_api_key_hash(x_api_key, expected_hash)
    if not hash_matches or key_is_revoked or user_is_revoked:
        await commit_auth_failure(
            ip_address=ip_address,
            user_agent=user_agent,
            attempted_prefix=prefix,
            request_id=request_id,
        )
        raise _unauthorized()

    return Principal(
        key_id=key_id,
        tenant_id=tenant_id,
        user_id=user_id,
        role=role,
    )


def require_role(*allowed_roles: Role) -> Callable[..., Coroutine[Any, Any, Principal]]:
    """Dependency factory enforcing RBAC on top of `authenticate_principal`."""
    if not allowed_roles:
        raise ValueError("require_role() requires at least one allowed role")
    allowed = frozenset(allowed_roles)

    async def _enforce_role(
        request: Request,
        principal: Principal = Depends(authenticate_principal),
    ) -> Principal:
        if principal.role not in allowed:
            await commit_policy_violation(
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                api_key_id=principal.key_id,
                target_resource=f"{request.method} {request.url.path}",
                ip_address=get_client_ip(request),
                user_agent=request.headers.get("user-agent"),
                request_id=get_request_id(request),
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return principal

    return _enforce_role
