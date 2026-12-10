from __future__ import annotations

from functools import lru_cache
from typing import Literal
from urllib.parse import quote_plus

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Identidad por defecto del operador
    infra_actor: str = Field(default="operador_local", alias="INFRA_ACTOR")

    # PostgreSQL 18 (Docker local) / Neon PostgreSQL (Producción)
    db_host: str = Field(default="localhost", alias="DB_HOST")
    db_port: int = Field(default=5432, alias="DB_PORT")
    db_name: str = Field(default="infra_tools", alias="DB_NAME")
    db_user: str = Field(default="role_app", alias="DB_USER")
    db_password: SecretStr = Field(
        default=SecretStr("AppLocalDevPass32Chars0000000002"),
        alias="DB_PASSWORD",
    )
    db_sslmode: str = Field(default="disable", alias="DB_SSLMODE")
    database_url: SecretStr | None = Field(default=None, alias="DATABASE_URL")

    # Vaultwarden + Bitwarden CLI (`bw serve`)
    bw_mock_mode: bool = Field(default=False, alias="BW_MOCK_MODE")
    bw_serve_url: str = Field(default="http://127.0.0.1:8087", alias="BW_SERVE_URL")
    vaultwarden_public_url: str = Field(
        default="https://vault.tudominio.com",
        alias="VAULTWARDEN_PUBLIC_URL",
    )
    bw_org_id: str | None = Field(default=None, alias="BW_ORG_ID")
    bw_collection_sftpgo_id: str | None = Field(default=None, alias="BW_COLLECTION_SFTPGO_ID")
    bw_collection_resend_id: str | None = Field(default=None, alias="BW_COLLECTION_RESEND_ID")
    bw_collection_stalwart_id: str | None = Field(default=None, alias="BW_COLLECTION_STALWART_ID")
    bw_collection_wasabi_id: str | None = Field(default=None, alias="BW_COLLECTION_WASABI_ID")
    bw_collection_gcp_id: str | None = Field(default=None, alias="BW_COLLECTION_GCP_ID")

    # Correo de notificación (Outlook SMTP Relay por defecto)
    mail_driver: Literal["outlook_smtp", "resend", "none"] = Field(
        default="outlook_smtp",
        alias="MAIL_DRIVER",
    )
    mail_from_email: str = Field(default="infra@tudominio.com", alias="MAIL_FROM_EMAIL")
    mail_from_name: str = Field(default="Infra Security Team", alias="MAIL_FROM_NAME")

    smtp_host: str = Field(default="smtp.office365.com", alias="SMTP_HOST")
    smtp_port: int = Field(default=587, alias="SMTP_PORT")
    smtp_username: str | None = Field(default=None, alias="SMTP_USERNAME")
    smtp_password: SecretStr | None = Field(default=None, alias="SMTP_PASSWORD")
    smtp_use_starttls: bool = Field(default=True, alias="SMTP_USE_STARTTLS")

    # Resend Admin
    resend_master_api_key: SecretStr | None = Field(default=None, alias="RESEND_MASTER_API_KEY")
    resend_base_url: str = Field(default="https://api.resend.com", alias="RESEND_BASE_URL")

    # SFTPGo Admin API v2
    sftpgo_base_url: str = Field(default="http://localhost:8090", alias="SFTPGO_BASE_URL")
    sftpgo_admin_user: str = Field(default="admin", alias="SFTPGO_ADMIN_USER")
    sftpgo_admin_password: SecretStr = Field(
        default=SecretStr("SftpAdminLocalPass123"),
        alias="SFTPGO_ADMIN_PASSWORD",
    )

    # Stalwart Mail Server Management API
    stalwart_base_url: str = Field(default="http://localhost:8080", alias="STALWART_BASE_URL")
    stalwart_api_token: SecretStr | None = Field(default=None, alias="STALWART_API_TOKEN")
    stalwart_admin_user: str | None = Field(default=None, alias="STALWART_ADMIN_USER")
    stalwart_admin_password: SecretStr | None = Field(default=None, alias="STALWART_ADMIN_PASSWORD")

    # Wasabi IAM (S3-compatible IAM API con SigV4)
    wasabi_access_key_id: SecretStr | None = Field(default=None, alias="WASABI_ACCESS_KEY_ID")
    wasabi_secret_access_key: SecretStr | None = Field(default=None, alias="WASABI_SECRET_ACCESS_KEY")
    wasabi_iam_endpoint: str = Field(default="https://iam.wasabisys.com", alias="WASABI_IAM_ENDPOINT")
    wasabi_region: str = Field(default="us-east-1", alias="WASABI_REGION")

    # GCP IAM & Resource Manager
    gcp_project_id: str | None = Field(default=None, alias="GCP_PROJECT_ID")
    gcp_access_token: SecretStr | None = Field(default=None, alias="GCP_ACCESS_TOKEN")

    @property
    def effective_database_url(self) -> str:
        if self.database_url and self.database_url.get_secret_value().strip():
            return self.database_url.get_secret_value().strip()
        pwd = quote_plus(self.db_password.get_secret_value())
        user = quote_plus(self.db_user)
        return (
            f"postgresql://{user}:{pwd}@{self.db_host}:{self.db_port}"
            f"/{self.db_name}?sslmode={self.db_sslmode}"
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
