"""Encrypted multi-tenant Vault CRUD endpoints (`/v1/secrets`)."""
import logging
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidTag
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from psycopg import errors

from app.api.schemas import (
    SecretCreateRequest,
    SecretMetadataResponse,
    SecretReadResponse,
    SecretUpdateRequest,
)
from app.core.audit import (
    check_secret_exists_globally,
    commit_integrity_failure,
    commit_policy_violation,
    get_client_ip,
    get_request_id,
    write_audit_in_tx,
)
from app.core.crypto import (
    EncryptedSecret,
    UnknownKeyVersionError,
    decrypt_secret,
    encrypt_secret,
    get_key_provider,
)
from app.core.db import tenant_transaction
from app.core.security import Principal, require_role

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1/secrets", tags=["vault"])

_NOT_FOUND_DETAIL = "Secret not found"
_INTEGRITY_ERROR_DETAIL = "Integrity check failed"


class _DecryptionFailure(Exception):
    """Internal sentinel separating decrypt/KEK errors before committing ADMIN audit logs."""

    def __init__(self, secret_id: UUID) -> None:
        super().__init__(str(secret_id))
        self.secret_id = secret_id


def _decrypt_row_checked(
    *,
    tenant_id: UUID,
    secret_id: UUID,
    ciphertext: bytes,
    iv_nonce: bytes,
    auth_tag: bytes,
    wrapped_dek: bytes,
    dek_nonce: bytes,
    key_version: int,
) -> str:
    bundle = EncryptedSecret(
        ciphertext=bytes(ciphertext),
        iv_nonce=bytes(iv_nonce),
        auth_tag=bytes(auth_tag),
        wrapped_dek=bytes(wrapped_dek),
        dek_nonce=bytes(dek_nonce),
        key_version=int(key_version),
    )
    try:
        raw = decrypt_secret(
            bundle,
            tenant_id=tenant_id,
            secret_id=secret_id,
            key_provider=get_key_provider(),
        )
        return raw.decode("utf-8")
    except UnknownKeyVersionError as exc:
        logger.error(
            "Missing KEK version %s while decrypting secret (tenant_id=%s, secret_id=%s)",
            key_version,
            tenant_id,
            secret_id,
        )
        raise _DecryptionFailure(secret_id) from exc
    except (InvalidTag, UnicodeDecodeError) as exc:
        logger.critical(
            "Vault integrity check failed during decryption (tenant_id=%s, secret_id=%s)",
            tenant_id,
            secret_id,
        )
        raise _DecryptionFailure(secret_id) from exc


@router.post(
    "",
    response_model=SecretMetadataResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_secret(
    payload: SecretCreateRequest,
    request: Request,
    principal: Principal = Depends(require_role("tenant_admin", "developer")),
) -> SecretMetadataResponse:
    # `secret_id` is generated in the application because it is part of the AES-GCM AAD.
    secret_id = uuid4()
    encrypted = encrypt_secret(
        payload.plaintext.encode("utf-8"),
        tenant_id=principal.tenant_id,
        secret_id=secret_id,
        key_provider=get_key_provider(),
    )
    ip_address = get_client_ip(request)
    user_agent = request.headers.get("user-agent")
    request_id = get_request_id(request)

    try:
        async with tenant_transaction(principal.tenant_id) as conn:
            cur = await conn.execute(
                """
                INSERT INTO vault_secrets (
                    secret_id, tenant_id, secret_name, ciphertext, iv_nonce,
                    auth_tag, wrapped_dek, dek_nonce, key_version, created_by
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING created_at, updated_at
                """,
                (
                    secret_id,
                    principal.tenant_id,
                    payload.secret_name,
                    encrypted.ciphertext,
                    encrypted.iv_nonce,
                    encrypted.auth_tag,
                    encrypted.wrapped_dek,
                    encrypted.dek_nonce,
                    encrypted.key_version,
                    principal.user_id,
                ),
            )
            created_at, updated_at = await cur.fetchone()
            # Placed at the very end of the transaction so `chain_head` lock is held briefly.
            await write_audit_in_tx(
                conn,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                api_key_id=principal.key_id,
                action_type="WRITE",
                target_resource=str(secret_id),
                ip_address=ip_address,
                user_agent=user_agent,
                request_id=request_id,
            )
    except errors.UniqueViolation as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Secret with this name already exists",
        ) from exc

    return SecretMetadataResponse(
        secret_id=secret_id,
        secret_name=payload.secret_name,
        key_version=encrypted.key_version,
        created_at=created_at,
        updated_at=updated_at,
    )


@router.get("", response_model=list[SecretReadResponse])
async def list_secrets(
    request: Request,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(require_role("tenant_admin", "developer")),
) -> list[SecretReadResponse]:
    ip_address = get_client_ip(request)
    user_agent = request.headers.get("user-agent")
    request_id = get_request_id(request)
    results: list[SecretReadResponse] = []

    try:
        async with tenant_transaction(principal.tenant_id) as conn:
            cur = await conn.execute(
                """
                SELECT secret_id, secret_name, ciphertext, iv_nonce, auth_tag,
                       wrapped_dek, dek_nonce, key_version, created_at, updated_at
                FROM vault_secrets
                ORDER BY created_at ASC, secret_id ASC
                LIMIT %s OFFSET %s
                """,
                (limit, offset),
            )
            rows = await cur.fetchall()

            # Decrypt every row before touching `audit_logs` so `chain_head` is locked
            # only at the end of the transaction, and no partial READ logs commit on 500.
            for (
                secret_id,
                secret_name,
                ciphertext,
                iv_nonce,
                auth_tag,
                wrapped_dek,
                dek_nonce,
                key_version,
                created_at,
                updated_at,
            ) in rows:
                plaintext = _decrypt_row_checked(
                    tenant_id=principal.tenant_id,
                    secret_id=secret_id,
                    ciphertext=ciphertext,
                    iv_nonce=iv_nonce,
                    auth_tag=auth_tag,
                    wrapped_dek=wrapped_dek,
                    dek_nonce=dek_nonce,
                    key_version=key_version,
                )
                results.append(
                    SecretReadResponse(
                        secret_id=secret_id,
                        secret_name=secret_name,
                        plaintext=plaintext,
                        key_version=key_version,
                        created_at=created_at,
                        updated_at=updated_at,
                    )
                )

            # Spec §7.4: one READ audit record per returned secret, in the same transaction.
            for item in results:
                await write_audit_in_tx(
                    conn,
                    tenant_id=principal.tenant_id,
                    actor_id=principal.user_id,
                    api_key_id=principal.key_id,
                    action_type="READ",
                    target_resource=str(item.secret_id),
                    ip_address=ip_address,
                    user_agent=user_agent,
                    request_id=request_id,
                )
    except _DecryptionFailure as fail:
        await commit_integrity_failure(
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            api_key_id=principal.key_id,
            secret_id=fail.secret_id,
            ip_address=ip_address,
            user_agent=user_agent,
            request_id=request_id,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=_INTEGRITY_ERROR_DETAIL,
        ) from fail

    return results


@router.get("/{secret_id}", response_model=SecretReadResponse)
async def get_secret(
    secret_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role("tenant_admin", "developer")),
) -> SecretReadResponse:
    ip_address = get_client_ip(request)
    user_agent = request.headers.get("user-agent")
    request_id = get_request_id(request)
    cross_tenant_probe = False
    response_obj: SecretReadResponse | None = None

    try:
        async with tenant_transaction(principal.tenant_id) as conn:
            cur = await conn.execute(
                """
                SELECT secret_name, ciphertext, iv_nonce, auth_tag,
                       wrapped_dek, dek_nonce, key_version, created_at, updated_at
                FROM vault_secrets
                WHERE secret_id = %s
                """,
                (secret_id,),
            )
            row = await cur.fetchone()
            if row is None:
                cross_tenant_probe = await check_secret_exists_globally(conn, secret_id)
            else:
                (
                    secret_name,
                    ciphertext,
                    iv_nonce,
                    auth_tag,
                    wrapped_dek,
                    dek_nonce,
                    key_version,
                    created_at,
                    updated_at,
                ) = row
                plaintext = _decrypt_row_checked(
                    tenant_id=principal.tenant_id,
                    secret_id=secret_id,
                    ciphertext=ciphertext,
                    iv_nonce=iv_nonce,
                    auth_tag=auth_tag,
                    wrapped_dek=wrapped_dek,
                    dek_nonce=dek_nonce,
                    key_version=key_version,
                )
                await write_audit_in_tx(
                    conn,
                    tenant_id=principal.tenant_id,
                    actor_id=principal.user_id,
                    api_key_id=principal.key_id,
                    action_type="READ",
                    target_resource=str(secret_id),
                    ip_address=ip_address,
                    user_agent=user_agent,
                    request_id=request_id,
                )
                response_obj = SecretReadResponse(
                    secret_id=secret_id,
                    secret_name=secret_name,
                    plaintext=plaintext,
                    key_version=key_version,
                    created_at=created_at,
                    updated_at=updated_at,
                )
    except _DecryptionFailure as fail:
        await commit_integrity_failure(
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            api_key_id=principal.key_id,
            secret_id=fail.secret_id,
            ip_address=ip_address,
            user_agent=user_agent,
            request_id=request_id,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=_INTEGRITY_ERROR_DETAIL,
        ) from fail

    if response_obj is None:
        if cross_tenant_probe:
            await commit_policy_violation(
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                api_key_id=principal.key_id,
                target_resource=str(secret_id),
                ip_address=ip_address,
                user_agent=user_agent,
                request_id=request_id,
            )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=_NOT_FOUND_DETAIL,
        )

    return response_obj


@router.put("/{secret_id}", response_model=SecretMetadataResponse)
async def update_secret(
    secret_id: UUID,
    payload: SecretUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role("tenant_admin", "developer")),
) -> SecretMetadataResponse:
    # Re-encrypt under a fresh random 32-byte DEK and fresh 12-byte nonces.
    encrypted = encrypt_secret(
        payload.plaintext.encode("utf-8"),
        tenant_id=principal.tenant_id,
        secret_id=secret_id,
        key_provider=get_key_provider(),
    )
    ip_address = get_client_ip(request)
    user_agent = request.headers.get("user-agent")
    request_id = get_request_id(request)
    cross_tenant_probe = False
    updated_meta: SecretMetadataResponse | None = None

    async with tenant_transaction(principal.tenant_id) as conn:
        cur = await conn.execute(
            """
            UPDATE vault_secrets
            SET ciphertext  = %s,
                iv_nonce    = %s,
                auth_tag    = %s,
                wrapped_dek = %s,
                dek_nonce   = %s,
                key_version = %s,
                updated_at  = now()
            WHERE secret_id = %s
            RETURNING secret_name, created_at, updated_at
            """,
            (
                encrypted.ciphertext,
                encrypted.iv_nonce,
                encrypted.auth_tag,
                encrypted.wrapped_dek,
                encrypted.dek_nonce,
                encrypted.key_version,
                secret_id,
            ),
        )
        row = await cur.fetchone()
        if row is None:
            cross_tenant_probe = await check_secret_exists_globally(conn, secret_id)
        else:
            secret_name, created_at, updated_at = row
            await write_audit_in_tx(
                conn,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                api_key_id=principal.key_id,
                action_type="WRITE",
                target_resource=str(secret_id),
                ip_address=ip_address,
                user_agent=user_agent,
                request_id=request_id,
            )
            updated_meta = SecretMetadataResponse(
                secret_id=secret_id,
                secret_name=secret_name,
                key_version=encrypted.key_version,
                created_at=created_at,
                updated_at=updated_at,
            )

    if updated_meta is None:
        if cross_tenant_probe:
            await commit_policy_violation(
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                api_key_id=principal.key_id,
                target_resource=str(secret_id),
                ip_address=ip_address,
                user_agent=user_agent,
                request_id=request_id,
            )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=_NOT_FOUND_DETAIL,
        )

    return updated_meta


@router.delete("/{secret_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_secret(
    secret_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role("tenant_admin")),
) -> Response:
    ip_address = get_client_ip(request)
    user_agent = request.headers.get("user-agent")
    request_id = get_request_id(request)
    cross_tenant_probe = False
    deleted = False

    async with tenant_transaction(principal.tenant_id) as conn:
        cur = await conn.execute(
            "DELETE FROM vault_secrets WHERE secret_id = %s RETURNING secret_id",
            (secret_id,),
        )
        row = await cur.fetchone()
        if row is None:
            cross_tenant_probe = await check_secret_exists_globally(conn, secret_id)
        else:
            deleted = True
            await write_audit_in_tx(
                conn,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                api_key_id=principal.key_id,
                action_type="DELETE",
                target_resource=str(secret_id),
                ip_address=ip_address,
                user_agent=user_agent,
                request_id=request_id,
            )

    if not deleted:
        if cross_tenant_probe:
            await commit_policy_violation(
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                api_key_id=principal.key_id,
                target_resource=str(secret_id),
                ip_address=ip_address,
                user_agent=user_agent,
                request_id=request_id,
            )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=_NOT_FOUND_DETAIL,
        )

    return Response(status_code=status.HTTP_204_NO_CONTENT)
