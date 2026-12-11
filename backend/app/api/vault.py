"""Encrypted multi-tenant Vault CRUD endpoints (`/v1/secrets`)."""
import logging
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidTag
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
import psycopg
from psycopg import errors

from app.api.schemas import (
    SecretCreateRequest,
    SecretMetadataResponse,
    SecretReadResponse,
    SecretUpdateRequest,
)
from app.core.crypto import (
    EncryptedSecret,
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


async def _audit_hook(
    conn: psycopg.AsyncConnection,
    *,
    action_type: str,
    principal: Principal,
    request: Request,
    target_resource: str,
) -> None:
    # TODO(F4): Write hash-chained audit entry via `append_audit_log()` inside
    # the active `tenant_transaction` so READ/WRITE/DELETE and data access share
    # a single atomic transaction.
    _ = (conn, action_type, principal, request, target_resource)


async def _missing_or_cross_tenant_hook(
    conn: psycopg.AsyncConnection,
    *,
    secret_id: UUID,
    principal: Principal,
    request: Request,
) -> None:
    # TODO(F4): Invoke SECURITY DEFINER `secret_exists(secret_id)` to detect
    # cross-tenant BOLA probes and record `POLICY_VIOLATION` while still
    # returning the exact same 404 to the caller.
    _ = (conn, secret_id, principal, request)


async def _integrity_failure_hook(
    *,
    tenant_id: UUID,
    secret_id: UUID,
) -> None:
    # TODO(F4/F6): Emit a CRITICAL tamper/integrity alert so Rogue DBA ciphertext
    # swaps or bit-rot surface immediately in `security_alerts`.
    _ = (tenant_id, secret_id)


def _decrypt_row_or_500(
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
    except (InvalidTag, UnicodeDecodeError) as exc:
        logger.critical(
            "Vault integrity check failed during decryption (tenant_id=%s, secret_id=%s)",
            tenant_id,
            secret_id,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=_INTEGRITY_ERROR_DETAIL,
        ) from exc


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
            await _audit_hook(
                conn,
                action_type="WRITE",
                principal=principal,
                request=request,
                target_resource=str(secret_id),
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
    results: list[SecretReadResponse] = []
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
            try:
                plaintext = _decrypt_row_or_500(
                    tenant_id=principal.tenant_id,
                    secret_id=secret_id,
                    ciphertext=ciphertext,
                    iv_nonce=iv_nonce,
                    auth_tag=auth_tag,
                    wrapped_dek=wrapped_dek,
                    dek_nonce=dek_nonce,
                    key_version=key_version,
                )
            except HTTPException:
                await _integrity_failure_hook(
                    tenant_id=principal.tenant_id,
                    secret_id=secret_id,
                )
                raise

            # Spec §7.4: one READ audit record per returned secret.
            await _audit_hook(
                conn,
                action_type="READ",
                principal=principal,
                request=request,
                target_resource=str(secret_id),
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

    return results


@router.get("/{secret_id}", response_model=SecretReadResponse)
async def get_secret(
    secret_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role("tenant_admin", "developer")),
) -> SecretReadResponse:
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
            await _missing_or_cross_tenant_hook(
                conn,
                secret_id=secret_id,
                principal=principal,
                request=request,
            )
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=_NOT_FOUND_DETAIL,
            )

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

        try:
            plaintext = _decrypt_row_or_500(
                tenant_id=principal.tenant_id,
                secret_id=secret_id,
                ciphertext=ciphertext,
                iv_nonce=iv_nonce,
                auth_tag=auth_tag,
                wrapped_dek=wrapped_dek,
                dek_nonce=dek_nonce,
                key_version=key_version,
            )
        except HTTPException:
            await _integrity_failure_hook(
                tenant_id=principal.tenant_id,
                secret_id=secret_id,
            )
            raise

        await _audit_hook(
            conn,
            action_type="READ",
            principal=principal,
            request=request,
            target_resource=str(secret_id),
        )

    return SecretReadResponse(
        secret_id=secret_id,
        secret_name=secret_name,
        plaintext=plaintext,
        key_version=key_version,
        created_at=created_at,
        updated_at=updated_at,
    )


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
            await _missing_or_cross_tenant_hook(
                conn,
                secret_id=secret_id,
                principal=principal,
                request=request,
            )
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=_NOT_FOUND_DETAIL,
            )

        secret_name, created_at, updated_at = row
        await _audit_hook(
            conn,
            action_type="WRITE",
            principal=principal,
            request=request,
            target_resource=str(secret_id),
        )

    return SecretMetadataResponse(
        secret_id=secret_id,
        secret_name=secret_name,
        key_version=encrypted.key_version,
        created_at=created_at,
        updated_at=updated_at,
    )


@router.delete("/{secret_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_secret(
    secret_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role("tenant_admin")),
) -> Response:
    async with tenant_transaction(principal.tenant_id) as conn:
        cur = await conn.execute(
            "DELETE FROM vault_secrets WHERE secret_id = %s RETURNING secret_id",
            (secret_id,),
        )
        row = await cur.fetchone()
        if row is None:
            await _missing_or_cross_tenant_hook(
                conn,
                secret_id=secret_id,
                principal=principal,
                request=request,
            )
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=_NOT_FOUND_DETAIL,
            )

        await _audit_hook(
            conn,
            action_type="DELETE",
            principal=principal,
            request=request,
            target_resource=str(secret_id),
        )

    return Response(status_code=status.HTTP_204_NO_CONTENT)
