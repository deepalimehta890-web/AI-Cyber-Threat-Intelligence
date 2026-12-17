"""Application configuration loaded from environment variables via Pydantic Settings."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

# Resolve the repository root so `.env` is discovered regardless of working directory.
PROJECT_ROOT: Path = Path(__file__).resolve().parents[3]
ENV_FILE_PATH: Path = PROJECT_ROOT / ".env"


class Settings(BaseSettings):
    """Central configuration model for application and database settings."""

    model_config = SettingsConfigDict(
        env_file=ENV_FILE_PATH,
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Core application metadata
    app_name: str = Field(
        default="AI Cyber Threat & Data Intelligence Platform",
        description="Human-readable application name.",
    )
    app_version: str = Field(
        default="0.1.0",
        description="Semantic version of the backend service.",
    )
    environment: str = Field(
        default="development",
        description="Deployment environment name (e.g., development, staging, production).",
    )
    debug: bool = Field(
        default=False,
        description="Enable debug mode when running in local development.",
    )

    # MongoDB settings (credentials must come from environment variables or `.env`)
    mongodb_uri: SecretStr | None = Field(
        default=None,
        description="MongoDB connection URI loaded from MONGODB_URI.",
    )
    mongodb_db_name: str | None = Field(
        default=None,
        description="Target MongoDB database name loaded from MONGODB_DB_NAME.",
    )
    mongodb_server_selection_timeout_ms: int = Field(
        default=5000,
        ge=100,
        description="Server selection timeout in milliseconds for PyMongo.",
    )

    # Authentication / JWT settings (secret key must come from environment variables or `.env`)
    jwt_secret_key: SecretStr | None = Field(
        default=None,
        description="Secret key for signing and verifying JWT access tokens loaded from JWT_SECRET_KEY.",
    )
    jwt_algorithm: str = Field(
        default="HS256",
        description="Signing algorithm used for JWT access tokens.",
    )
    access_token_expire_minutes: int = Field(
        default=30,
        ge=1,
        description="Access token expiration lifetime in minutes.",
    )

    def get_jwt_secret_key(self) -> str:
        """Return the configured JWT secret key or raise if missing/empty."""
        secret: str = (
            self.jwt_secret_key.get_secret_value().strip()
            if self.jwt_secret_key is not None
            else ""
        )
        if not secret:
            raise ValueError(
                "JWT_SECRET_KEY is not configured. Set a strong secret in your environment."
            )
        return secret


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance to avoid re-reading `.env` repeatedly."""
    return Settings()


# Shared application settings instance for convenient module-level imports.
settings: Settings = get_settings()
