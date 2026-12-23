"""Application settings loaded from environment variables."""

import json
from functools import lru_cache
from typing import Annotated, List

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    """Typed runtime configuration for the CyberSentinel AI backend."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    APP_NAME: str = "CyberSentinel AI API"
    APP_VERSION: str = "0.1.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True
    LOG_LEVEL: str = "INFO"

    HOST: str = "0.0.0.0"
    PORT: int = 8000
    API_V1_PREFIX: str = "/api/v1"

    CORS_ORIGINS: Annotated[List[str], NoDecode] = Field(
        default_factory=lambda: [
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        ]
    )

    DATABASE_URL: str | None = None
    SUPABASE_URL: str | None = None
    SUPABASE_PUBLISHABLE_KEY: str | None = None
    SUPABASE_ANON_KEY: str | None = None
    SUPABASE_SECRET_KEY: str | None = None
    SUPABASE_SERVICE_ROLE_KEY: str | None = None
    SUPABASE_JWT_SECRET: str | None = None
    SIGNED_URL_TTL_SECONDS: int = 300
    ALLOW_SELF_SERVICE_ORG_CREATION: bool = True
    MAX_ORGS_PER_USER: int = 3

    # Rate Limiting & Ingestion Guardrails
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_REQUESTS: int = 180
    RATE_LIMIT_WINDOW_SECONDS: int = 60
    TRUST_PROXY_HEADERS: bool = False
    MAX_INGEST_FILE_BYTES: int = 5 * 1024 * 1024
    MAX_INGEST_RECORDS: int = 1000
    MAX_EVIDENCE_FILE_BYTES: int = 25 * 1024 * 1024
    EVIDENCE_LOCAL_VAULT_DIR: str = ".local_vault"

    # Wazuh Indexer & Server API Configuration (TLS verification always enabled)
    WAZUH_INDEXER_URL: str | None = None
    WAZUH_INDEXER_USERNAME: str | None = None
    WAZUH_INDEXER_PASSWORD: str | None = None
    WAZUH_CA_CERT: str | None = None
    WAZUH_API_URL: str | None = None
    WAZUH_API_USERNAME: str | None = None
    WAZUH_API_PASSWORD: str | None = None

    # ML Threat Detection Artifacts (Phase 8)
    ML_MODELS_DIR: str = "../ml/models"
    ML_EVALUATION_PATH: str = "../ml/evaluation/model_evaluation_report.json"

    # Threat Intelligence & Vulnerability Enrichment Feeds (Phase 9)
    VIRUSTOTAL_API_KEY: str | None = None
    ABUSEIPDB_API_KEY: str | None = None
    NVD_API_KEY: str | None = None

    # Generative AI SOC Assistant (Phase 10 - server-side only)
    GEMINI_API_KEY: str | None = None
    GEMINI_MODEL: str = "gemini-3.5-flash-lite"
    AI_RATE_LIMIT_PER_MINUTE: int = 20

    # n8n SOAR Automation & Optional Notification Channels (Phase 10)
    N8N_WEBHOOK_BASE_URL: str | None = None
    N8N_WEBHOOK_SECRET: str | None = None
    AUTOMATION_RATE_LIMIT_PER_MINUTE: int = 30
    SMTP_HOST: str | None = None
    SMTP_PORT: int = 587
    SMTP_USERNAME: str | None = None
    SMTP_PASSWORD: str | None = None
    SMTP_FROM_EMAIL: str | None = None
    SMTP_USE_TLS: bool = True
    WHATSAPP_API_URL: str | None = None
    WHATSAPP_ACCESS_TOKEN: str | None = None
    WHATSAPP_PHONE_NUMBER_ID: str | None = None
    WHATSAPP_DEFAULT_RECIPIENT: str | None = None

    @property
    def effective_supabase_secret_key(self) -> str | None:
        """Return the configured server-side Supabase secret key."""
        return self.SUPABASE_SECRET_KEY or self.SUPABASE_SERVICE_ROLE_KEY

    @property
    def effective_supabase_publishable_key(self) -> str | None:
        """Return the configured public Supabase publishable/anon key."""
        return self.SUPABASE_PUBLISHABLE_KEY or self.SUPABASE_ANON_KEY

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: str | List[str]) -> List[str]:
        """Accept a JSON array, comma-separated string, or list; strip trailing slashes."""
        if isinstance(value, str):
            stripped = value.strip()
            if stripped.startswith("["):
                parsed = json.loads(stripped)
                return [
                    str(origin).strip().rstrip("/")
                    for origin in parsed
                    if str(origin).strip().rstrip("/")
                ]
            return [
                origin.strip().rstrip("/")
                for origin in stripped.split(",")
                if origin.strip().rstrip("/")
            ]
        return [
            str(origin).strip().rstrip("/")
            for origin in value
            if str(origin).strip().rstrip("/")
        ]


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
