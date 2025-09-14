from __future__ import annotations
from pydantic_settings import BaseSettings
from pydantic import Field, field_validator

class Settings(BaseSettings):
    ENV: str = Field(default="dev")  # dev|prod
    LOG_LEVEL: str = Field(default="INFO")

    ES_URL: str = Field(default="http://localhost:9200")
    ES_USERNAME: str | None = None
    ES_PASSWORD: str | None = None
    ES_INDEX_EVENTS: str = Field(default="tdr-events")
    ES_INDEX_INCIDENTS: str = Field(default="tdr-incidents")
    ES_ILM_POLICY: str = Field(default="tdr-ilm")

    DATABASE_URL: str = Field(default="sqlite+aiosqlite:///./tdr.db")
    REDIS_URL: str = Field(default="redis://localhost:6379/0")

    # Auth / JWT
    JWT_SECRETS: str = Field(default="dev-secret")  # "active,old1,old2"
    JWT_ISSUER: str = Field(default="tdr-pro")
    JWT_AUDIENCE: str = Field(default="tdr-clients")
    ACCESS_TTL_SECONDS: int = Field(default=600)
    REFRESH_TTL_SECONDS: int = Field(default=86400)

    # Policy
    ALLOW_INTERNAL_IP_BLOCKS: bool = Field(default=False)
    INDICATOR_MAX_BYTES: int = Field(default=4096)
    INDICATOR_MAX_KEYS: int = Field(default=64)

    # External services
    SLACK_WEBHOOK: str | None = None
    ABUSEIPDB_KEY: str | None = None
    SPLUNK_HEC_URL: str | None = None
    SPLUNK_HEC_TOKEN: str | None = None
    ENABLE_IPTABLES: bool = Field(default=False)

    # Dev bootstrap
    DEV_ADMIN_EMAIL: str | None = None
    DEV_ADMIN_PASSWORD: str | None = None

    class Config:
        env_file = ".env"

    @field_validator("JWT_SECRETS")
    @classmethod
    def validate_secrets(cls, v: str, info):
        active = v.split(",")[0].strip() if v else ""
        env = info.data.get("ENV", "dev")
        if env == "prod" and len(active) < 32:
            raise ValueError("JWT active secret must be >=32 chars in prod")
        return v

settings = Settings()
