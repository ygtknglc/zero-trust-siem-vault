"""Strict Pydantic v2 request and response schemas for Vault secret endpoints."""
from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

SECRET_NAME_PATTERN = r"^[a-zA-Z0-9_.-]{1,128}$"
MAX_SECRET_PLAINTEXT_BYTES = 64 * 1024  # 64 KB


def _check_plaintext_size(value: str) -> str:
    if len(value.encode("utf-8")) > MAX_SECRET_PLAINTEXT_BYTES:
        raise ValueError(f"Secret value exceeds maximum size of {MAX_SECRET_PLAINTEXT_BYTES} bytes")
    return value


class SecretCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    secret_name: str = Field(..., pattern=SECRET_NAME_PATTERN)
    plaintext: str

    @field_validator("plaintext")
    @classmethod
    def _validate_size(cls, value: str) -> str:
        return _check_plaintext_size(value)


class SecretUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plaintext: str

    @field_validator("plaintext")
    @classmethod
    def _validate_size(cls, value: str) -> str:
        return _check_plaintext_size(value)


class SecretMetadataResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    secret_id: UUID
    secret_name: str
    key_version: int
    created_at: datetime
    updated_at: datetime


class SecretReadResponse(SecretMetadataResponse):
    plaintext: str
