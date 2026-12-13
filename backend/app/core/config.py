"""Application settings loaded from environment variables or .env."""
from functools import lru_cache

from psycopg.conninfo import make_conninfo
from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    db_host: str = Field(
        default="localhost",
        validation_alias=AliasChoices("DB_HOST", "POSTGRES_HOST"),
    )
    db_port: int = Field(
        default=5432,
        validation_alias=AliasChoices("DB_PORT", "POSTGRES_PORT"),
    )
    db_name: str = Field(
        default="vault",
        validation_alias=AliasChoices("DB_NAME", "POSTGRES_DB"),
    )
    # The API service MUST connect as vault_app_role, never as superuser or vault_owner.
    db_user: str = Field(default="vault_app_role", validation_alias="DB_USER")
    db_password: str = Field(
        default="vault_app_dev_pw",
        validation_alias=AliasChoices("DB_PASSWORD", "VAULT_APP_PASSWORD"),
    )
    db_pool_min_size: int = Field(default=1, validation_alias="DB_POOL_MIN_SIZE")
    db_pool_max_size: int = Field(default=10, validation_alias="DB_POOL_MAX_SIZE")

    kms_db_user: str = Field(default="vault_kms_role", validation_alias="KMS_DB_USER")
    kms_db_password: str = Field(
        default="vault_kms_dev_pw",
        validation_alias=AliasChoices("KMS_DB_PASSWORD", "VAULT_KMS_PASSWORD"),
    )

    siem_db_user: str = Field(default="siem_worker_role", validation_alias="SIEM_DB_USER")
    siem_db_password: str = Field(
        default="siem_worker_dev_pw",
        validation_alias=AliasChoices("SIEM_DB_PASSWORD", "SIEM_WORKER_PASSWORD"),
    )

    anchor_file_path: str = Field(
        default="anchors/anchors.jsonl",
        validation_alias="ANCHOR_FILE_PATH",
    )
    anchor_interval_seconds: int = Field(
        default=60,
        validation_alias="ANCHOR_INTERVAL_SECONDS",
    )
    verify_interval_seconds: int = Field(
        default=30,
        validation_alias="VERIFY_INTERVAL_SECONDS",
    )
    full_verify_interval_seconds: int = Field(
        default=300,
        validation_alias="FULL_VERIFY_INTERVAL_SECONDS",
    )
    anchor_signing_key: str | None = Field(
        default=None,
        validation_alias="ANCHOR_SIGNING_KEY",
    )
    anchor_public_key: str | None = Field(
        default=None,
        validation_alias="ANCHOR_PUBLIC_KEY",
    )
    audit_row_signing_key: str | None = Field(
        default=None,
        validation_alias="AUDIT_ROW_SIGNING_KEY",
    )
    audit_row_public_key: str | None = Field(
        default=None,
        validation_alias="AUDIT_ROW_PUBLIC_KEY",
    )
    siem_row_signing_key: str | None = Field(
        default=None,
        validation_alias="SIEM_ROW_SIGNING_KEY",
    )
    siem_row_public_key: str | None = Field(
        default=None,
        validation_alias="SIEM_ROW_PUBLIC_KEY",
    )
    siem_ip_allowlist: str = Field(
        default="127.0.0.1/32, ::1/128",
        validation_alias="SIEM_IP_ALLOWLIST",
    )
    dry_run: bool = Field(
        default=False,
        validation_alias="DRY_RUN",
    )
    rule_poll_interval_seconds: float = Field(
        default=10.0,
        validation_alias="RULE_POLL_INTERVAL_SECONDS",
    )
    rule_debounce_seconds: float = Field(
        default=1.0,
        validation_alias="RULE_DEBOUNCE_SECONDS",
    )

    @property
    def conninfo(self) -> str:
        return make_conninfo(
            host=self.db_host,
            port=self.db_port,
            dbname=self.db_name,
            user=self.db_user,
            password=self.db_password,
        )

    @property
    def kms_conninfo(self) -> str:
        return make_conninfo(
            host=self.db_host,
            port=self.db_port,
            dbname=self.db_name,
            user=self.kms_db_user,
            password=self.kms_db_password,
        )

    @property
    def siem_conninfo(self) -> str:
        return make_conninfo(
            host=self.db_host,
            port=self.db_port,
            dbname=self.db_name,
            user=self.siem_db_user,
            password=self.siem_db_password,
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()
