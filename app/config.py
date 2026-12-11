from pathlib import Path
from typing import Annotated

from dotenv import load_dotenv
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

# Load environment variables from .env if present.
load_dotenv()


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = Field(default="defensive-security-intelligence", alias="APP_NAME")
    secret_key: str = Field(default="change-me-in-real-environments", alias="SECRET_KEY")
    database_path: str = Field(default="instance/app.db", alias="DATABASE_PATH")
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")
    flask_debug: bool = Field(default=False, alias="FLASK_DEBUG")

    website_request_timeout_connect: float = Field(
        default=5.0, alias="WEBSITE_REQUEST_TIMEOUT_CONNECT"
    )
    website_request_timeout_read: float = Field(
        default=10.0, alias="WEBSITE_REQUEST_TIMEOUT_READ"
    )
    website_max_redirects: int = Field(default=3, alias="WEBSITE_MAX_REDIRECTS")
    website_expiry_warning_days: int = Field(default=30, alias="WEBSITE_EXPIRY_WARNING_DAYS")
    website_user_agent: str = Field(
        default="DefensiveSecurityIntelligence/1.0 (+passive-assessment)",
        alias="WEBSITE_USER_AGENT",
    )
    website_max_response_size: int = Field(default=65536, alias="WEBSITE_MAX_RESPONSE_SIZE")
    website_sensitive_path_limit: int = Field(default=12, alias="WEBSITE_SENSITIVE_PATH_LIMIT")

    zap_api_base_url: str = Field(default="http://127.0.0.1:8080", alias="ZAP_API_BASE_URL")
    zap_api_key: str = Field(default="", alias="ZAP_API_KEY")

    nuclei_templates: Annotated[list[str], NoDecode] = Field(
        default_factory=list, alias="NUCLEI_TEMPLATES"
    )
    nuclei_timeout: float = Field(default=420.0, alias="NUCLEI_TIMEOUT")
    nvd_api_key: str = Field(default="", alias="NVD_API_KEY")
    allow_active_scan: bool = Field(default=False, alias="ALLOW_ACTIVE_SCAN")
    allow_local_targets: bool = Field(default=False, alias="ALLOW_LOCAL_TARGETS")

    @field_validator("nuclei_templates", mode="before")
    @classmethod
    def _parse_nuclei_templates(cls, value):
        if value is None or value == "":
            return []
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        return value

    def database_path_obj(self) -> Path:
        """Return the database path as a Path object."""
        return Path(self.database_path)
