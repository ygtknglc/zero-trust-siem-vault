"""Application-layer audit log writers with Ed25519 per-row authenticity signatures.

Every row written by the API carries `app_sig` signed under `AUDIT_ROW_SIGNING_KEY`
(which exists exclusively in the `api` container, never in `db` or `siem`), preventing
a Rogue DBA from appending forged rows via `SET session_replication_role = replica`.
"""
from typing import Literal
from uuid import UUID, uuid4

from fastapi import Request
import psycopg

from app.core.db import get_pool, tenant_transaction
from app.siem.chain_hash import sign_audit_row_fields

AuditAction = Literal["READ", "WRITE", "DELETE", "AUTH_FAIL", "POLICY_VIOLATION", "ADMIN"]


def get_request_id(request: Request) -> UUID:
    req_id = getattr(request.state, "request_id", None)
    if isinstance(req_id, UUID):
        return req_id
    generated = uuid4()
    request.state.request_id = generated
    return generated


def get_client_ip(request: Request) -> str:
    # Direct socket peer address; never trust spoofable X-Forwarded-For headers.
    return request.client.host if request.client and request.client.host else "127.0.0.1"


async def write_audit_in_tx(
    conn: psycopg.AsyncConnection,
    *,
    tenant_id: UUID,
    actor_id: UUID | None,
    api_key_id: UUID | None,
    action_type: AuditAction,
    target_resource: str | None,
    ip_address: str,
    user_agent: str | None,
    request_id: UUID,
) -> None:
    """Sign and insert an audit row using only the columns permitted to `vault_app_role`."""
    app_sig = sign_audit_row_fields(
        tenant_id=tenant_id,
        actor_id=actor_id,
        api_key_id=api_key_id,
        action_type=action_type,
        target_resource=target_resource,
        ip_address=ip_address,
        user_agent=user_agent,
        request_id=request_id,
    )
    await conn.execute(
        """
        INSERT INTO audit_logs (
            tenant_id, actor_id, api_key_id, action_type,
            target_resource, ip_address, user_agent, request_id, app_sig
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            tenant_id,
            actor_id,
            api_key_id,
            action_type,
            target_resource,
            ip_address,
            user_agent,
            request_id,
            app_sig,
        ),
    )


async def check_secret_exists_globally(
    conn: psycopg.AsyncConnection,
    secret_id: UUID,
) -> bool:
    """Invoke SECURITY DEFINER `secret_exists(uuid)` to detect cross-tenant BOLA probes."""
    cur = await conn.execute("SELECT secret_exists(%s)", (secret_id,))
    row = await cur.fetchone()
    return bool(row and row[0])


async def commit_auth_failure(
    *,
    ip_address: str,
    user_agent: str | None,
    attempted_prefix: str | None,
    request_id: UUID,
) -> None:
    """Sign and record a pre-tenant `AUTH_FAIL` on the SYSTEM chain in an independent committed tx."""
    target_resource = f"key_prefix:{attempted_prefix}" if attempted_prefix else None
    app_sig = sign_audit_row_fields(
        tenant_id=None,
        actor_id=None,
        api_key_id=None,
        action_type="AUTH_FAIL",
        target_resource=target_resource,
        ip_address=ip_address,
        user_agent=user_agent,
        request_id=request_id,
    )
    async with get_pool().connection() as conn:
        async with conn.transaction():
            await conn.execute(
                "SELECT log_auth_failure(%s, %s, %s, %s, %s)",
                (ip_address, user_agent, attempted_prefix, request_id, app_sig),
            )


async def commit_policy_violation(
    *,
    tenant_id: UUID,
    actor_id: UUID,
    api_key_id: UUID,
    target_resource: str,
    ip_address: str,
    user_agent: str | None,
    request_id: UUID,
) -> None:
    """Commit a signed `POLICY_VIOLATION` record in its own transaction before raising 403/404."""
    async with tenant_transaction(tenant_id) as conn:
        await write_audit_in_tx(
            conn,
            tenant_id=tenant_id,
            actor_id=actor_id,
            api_key_id=api_key_id,
            action_type="POLICY_VIOLATION",
            target_resource=target_resource,
            ip_address=ip_address,
            user_agent=user_agent,
            request_id=request_id,
        )


async def commit_integrity_failure(
    *,
    tenant_id: UUID,
    actor_id: UUID,
    api_key_id: UUID,
    secret_id: UUID,
    ip_address: str,
    user_agent: str | None,
    request_id: UUID,
) -> None:
    """Commit a signed `ADMIN` (`integrity:<secret_id>`) record before raising 500."""
    async with tenant_transaction(tenant_id) as conn:
        await write_audit_in_tx(
            conn,
            tenant_id=tenant_id,
            actor_id=actor_id,
            api_key_id=api_key_id,
            action_type="ADMIN",
            target_resource=f"integrity:{secret_id}",
            ip_address=ip_address,
            user_agent=user_agent,
            request_id=request_id,
        )
