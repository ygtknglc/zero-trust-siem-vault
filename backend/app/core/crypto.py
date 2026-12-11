"""Envelope encryption (AES-256-GCM DEK/KEK) with domain-separated binary AAD.

Cryptographic primitives come exclusively from `cryptography`'s `AESGCM`.
- Data AAD      = tenant_id (16B) || secret_id (16B)                         [32 bytes]
- DEK wrap AAD  = tenant_id (16B) || secret_id (16B) || uint32_be(kek_ver)   [36 bytes]

Keeping `kek_version` out of the data AAD allows KEK rotation to re-wrap only
the 32-byte DEK without touching `ciphertext`, `iv_nonce`, or `auth_tag`.
"""
from abc import ABC, abstractmethod
import base64
import binascii
from collections.abc import Mapping
import os
from pathlib import Path
import re
import struct
from typing import NamedTuple
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_BYTES = 32
NONCE_BYTES = 12
TAG_BYTES = 16
MAX_KEK_VERSION = 0x7FFFFFFF  # fits signed 32-bit PostgreSQL INTEGER

_KEK_ENV_PREFIX = "VAULT_KEK_V"
_KEK_CURRENT_VERSION_ENV = "VAULT_KEK_CURRENT_VERSION"
_KEK_ENV_RE = re.compile(r"^VAULT_KEK_V([1-9][0-9]*)$")


class KeyConfigurationError(ValueError):
    """Raised at startup when KEK configuration is missing or malformed."""


class UnknownKeyVersionError(KeyConfigurationError):
    """Raised when a requested KEK version is not loaded in the provider."""


class EncryptedSecret(NamedTuple):
    ciphertext: bytes
    iv_nonce: bytes
    auth_tag: bytes
    wrapped_dek: bytes
    dek_nonce: bytes
    key_version: int


def _validate_version(version: int) -> None:
    if isinstance(version, bool) or not isinstance(version, int):
        raise KeyConfigurationError("KEK version must be an integer")
    if not (1 <= version <= MAX_KEK_VERSION):
        raise KeyConfigurationError(f"KEK version {version} out of supported int32 range")


def encode_data_aad(tenant_id: UUID, secret_id: UUID) -> bytes:
    """Fixed 32-byte binary AAD binding ciphertext to its exact (tenant_id, secret_id)."""
    return tenant_id.bytes + secret_id.bytes


def encode_wrap_aad(tenant_id: UUID, secret_id: UUID, kek_version: int) -> bytes:
    """Fixed 36-byte binary AAD binding a wrapped DEK to (tenant_id, secret_id, kek_version)."""
    _validate_version(kek_version)
    return tenant_id.bytes + secret_id.bytes + struct.pack(">I", kek_version)


class KeyProvider(ABC):
    """Interface for Master Key / KEK retrieval (ready for a future KmsKeyProvider)."""

    @property
    @abstractmethod
    def current_version(self) -> int:
        """Active KEK version used for new encryptions."""

    @abstractmethod
    def get_kek(self, version: int) -> bytes:
        """Return the 32-byte KEK for `version`, or raise `UnknownKeyVersionError`."""


def _read_dotenv_file(dotenv_path: Path) -> dict[str, str]:
    parsed: dict[str, str] = {}
    if not dotenv_path.is_file():
        return parsed
    for raw_line in dotenv_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        parsed[key] = val
    return parsed


class LocalKeyProvider(KeyProvider):
    """Loads base64-encoded 32-byte KEKs (`VAULT_KEK_V1`, `VAULT_KEK_V2`, ...) from env."""

    def __init__(self, keks: Mapping[int, bytes], current_version: int) -> None:
        if not keks:
            raise KeyConfigurationError("At least one KEK version must be configured")
        _validate_version(current_version)

        validated: dict[int, bytes] = {}
        for ver, key in keks.items():
            _validate_version(ver)
            if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_BYTES:
                raise KeyConfigurationError(
                    f"KEK version {ver} must be exactly {KEY_BYTES} bytes"
                )
            validated[ver] = bytes(key)

        if current_version not in validated:
            raise KeyConfigurationError(
                f"{_KEK_CURRENT_VERSION_ENV}={current_version} has no matching "
                f"{_KEK_ENV_PREFIX}{current_version}"
            )

        self._keks = validated
        self._current_version = current_version

    @property
    def current_version(self) -> int:
        return self._current_version

    def get_kek(self, version: int) -> bytes:
        _validate_version(version)
        try:
            return self._keks[version]
        except KeyError as exc:
            raise UnknownKeyVersionError(f"KEK version {version} is not available") from exc

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
        *,
        dotenv_path: Path | None = None,
    ) -> "LocalKeyProvider":
        if env is not None:
            source: Mapping[str, str] = env
        else:
            has_process_kek = any(
                k == _KEK_CURRENT_VERSION_ENV or k.startswith(_KEK_ENV_PREFIX)
                for k in os.environ
            )
            if has_process_kek:
                # Never resurrect keys removed from os.environ out of a .env file.
                source = os.environ
            else:
                source = _read_dotenv_file(dotenv_path or Path(".env"))

        keks: dict[int, bytes] = {}
        for name, raw_val in source.items():
            if not name.startswith(_KEK_ENV_PREFIX):
                continue
            match = _KEK_ENV_RE.match(name)
            if match is None:
                raise KeyConfigurationError(f"Invalid KEK variable name: {name}")
            version = int(match.group(1))
            try:
                decoded = base64.b64decode(raw_val.strip(), validate=True)
            except (binascii.Error, ValueError) as exc:
                raise KeyConfigurationError(f"{name} is not valid base64") from exc
            if len(decoded) != KEY_BYTES:
                raise KeyConfigurationError(
                    f"{name} decoded to {len(decoded)} bytes; expected {KEY_BYTES} bytes"
                )
            keks[version] = decoded

        if not keks:
            raise KeyConfigurationError(
                f"No KEKs configured (expected {_KEK_ENV_PREFIX}1, ...)"
            )

        raw_current = source.get(_KEK_CURRENT_VERSION_ENV, "").strip()
        if not raw_current:
            raise KeyConfigurationError(f"{_KEK_CURRENT_VERSION_ENV} must be set")
        try:
            current_version = int(raw_current)
        except ValueError as exc:
            raise KeyConfigurationError(
                f"{_KEK_CURRENT_VERSION_ENV} must be a positive integer"
            ) from exc

        return cls(keks=keks, current_version=current_version)


def encrypt_secret(
    plaintext: bytes,
    *,
    tenant_id: UUID,
    secret_id: UUID,
    key_provider: KeyProvider,
) -> EncryptedSecret:
    """Encrypt `plaintext` under a fresh random 32-byte DEK and wrap the DEK with the active KEK."""
    version = key_provider.current_version
    kek = key_provider.get_kek(version)

    dek = os.urandom(KEY_BYTES)
    iv_nonce = os.urandom(NONCE_BYTES)
    dek_nonce = os.urandom(NONCE_BYTES)

    data_aad = encode_data_aad(tenant_id, secret_id)
    ct_and_tag = AESGCM(dek).encrypt(iv_nonce, plaintext, data_aad)
    ciphertext = ct_and_tag[:-TAG_BYTES]
    auth_tag = ct_and_tag[-TAG_BYTES:]

    wrap_aad = encode_wrap_aad(tenant_id, secret_id, version)
    wrapped_dek = AESGCM(kek).encrypt(dek_nonce, dek, wrap_aad)

    return EncryptedSecret(
        ciphertext=ciphertext,
        iv_nonce=iv_nonce,
        auth_tag=auth_tag,
        wrapped_dek=wrapped_dek,
        dek_nonce=dek_nonce,
        key_version=version,
    )


def decrypt_secret(
    encrypted: EncryptedSecret,
    *,
    tenant_id: UUID,
    secret_id: UUID,
    key_provider: KeyProvider,
) -> bytes:
    """Unwrap the DEK and verify/decrypt the secret; raises `InvalidTag` on any tampering."""
    if (
        len(encrypted.iv_nonce) != NONCE_BYTES
        or len(encrypted.dek_nonce) != NONCE_BYTES
        or len(encrypted.auth_tag) != TAG_BYTES
        or len(encrypted.wrapped_dek) != KEY_BYTES + TAG_BYTES
    ):
        raise InvalidTag()

    kek = key_provider.get_kek(encrypted.key_version)
    wrap_aad = encode_wrap_aad(tenant_id, secret_id, encrypted.key_version)
    dek = AESGCM(kek).decrypt(encrypted.dek_nonce, encrypted.wrapped_dek, wrap_aad)

    data_aad = encode_data_aad(tenant_id, secret_id)
    return AESGCM(dek).decrypt(
        encrypted.iv_nonce,
        encrypted.ciphertext + encrypted.auth_tag,
        data_aad,
    )


def rewrap_dek(
    *,
    wrapped_dek: bytes,
    dek_nonce: bytes,
    from_version: int,
    to_version: int,
    tenant_id: UUID,
    secret_id: UUID,
    key_provider: KeyProvider,
) -> tuple[bytes, bytes]:
    """Re-wrap an existing DEK under `to_version` with a fresh 12-byte nonce without touching data."""
    if len(dek_nonce) != NONCE_BYTES or len(wrapped_dek) != KEY_BYTES + TAG_BYTES:
        raise InvalidTag()

    old_kek = key_provider.get_kek(from_version)
    new_kek = key_provider.get_kek(to_version)

    old_wrap_aad = encode_wrap_aad(tenant_id, secret_id, from_version)
    dek = AESGCM(old_kek).decrypt(dek_nonce, wrapped_dek, old_wrap_aad)

    new_dek_nonce = os.urandom(NONCE_BYTES)
    new_wrap_aad = encode_wrap_aad(tenant_id, secret_id, to_version)
    new_wrapped_dek = AESGCM(new_kek).encrypt(new_dek_nonce, dek, new_wrap_aad)
    return new_wrapped_dek, new_dek_nonce


_key_provider: KeyProvider | None = None


def init_key_provider(provider: KeyProvider | None = None) -> KeyProvider:
    global _key_provider
    _key_provider = provider if provider is not None else LocalKeyProvider.from_env()
    return _key_provider


def set_key_provider(provider: KeyProvider | None) -> None:
    global _key_provider
    _key_provider = provider


def get_key_provider() -> KeyProvider:
    global _key_provider
    if _key_provider is None:
        _key_provider = LocalKeyProvider.from_env()
    return _key_provider
