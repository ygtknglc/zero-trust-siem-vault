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


@lru_cache
def get_settings() -> Settings:
    return Settings()
