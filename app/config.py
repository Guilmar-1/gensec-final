from pathlib import Path

from dotenv import load_dotenv
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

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

    def database_path_obj(self) -> Path:
        """Return the database path as a Path object."""
        return Path(self.database_path)
