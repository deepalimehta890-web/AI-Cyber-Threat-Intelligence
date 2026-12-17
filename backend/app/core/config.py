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

    # CORS & API rate limiting
    cors_origins: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173",
        description="Comma-separated list of allowed CORS origins.",
    )
    rate_limit_enabled: bool = Field(
        default=True,
        description="Enable in-memory sliding-window API rate limiting.",
    )
    rate_limit_requests_per_minute: int = Field(
        default=120,
        ge=1,
        description="Default per-client API requests allowed per minute.",
    )
    auth_rate_limit_requests_per_minute: int = Field(
        default=20,
        ge=1,
        description="Stricter per-client requests per minute for auth endpoints.",
    )

    # Threat Detection & ML defaults
    detection_window_minutes: int = Field(default=15, ge=1)
    brute_force_threshold: int = Field(default=5, ge=2)
    high_frequency_threshold: int = Field(default=50, ge=5)
    suspicious_ip_threshold: int = Field(default=10, ge=2)
    anomaly_contamination: float = Field(default=0.1, gt=0.0, lt=0.5)
    ml_model_dir: str = Field(default="backend/models")

    # Claude AI Assistant (credentials must come from environment or `.env`)
    anthropic_api_key: SecretStr | None = Field(
        default=None,
        description="Anthropic API key loaded from ANTHROPIC_API_KEY.",
    )
    claude_model: str = Field(default="claude-sonnet-4-20250514")
    claude_max_tokens: int = Field(default=1500, ge=100, le=8192)

    # Voyage AI & RAG Knowledge Base
    voyage_api_key: SecretStr | None = Field(
        default=None,
        description="Voyage AI API key loaded from VOYAGE_API_KEY.",
    )
    voyage_embedding_model: str = Field(default="voyage-3.5")
    rag_vector_index_name: str = Field(default="knowledge_vector_index")
    rag_chunk_size: int = Field(default=800, ge=100, le=4000)
    rag_chunk_overlap: int = Field(default=150, ge=0, le=1000)

    # Optional AWS settings
    aws_region: str | None = Field(default=None)
    aws_s3_bucket: str | None = Field(default=None)
    aws_secrets_manager_secret_id: str | None = Field(default=None)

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

    def get_anthropic_api_key(self) -> str:
        """Return the configured Anthropic API key or raise if missing/empty."""
        secret: str = (
            self.anthropic_api_key.get_secret_value().strip()
            if self.anthropic_api_key is not None
            else ""
        )
        if not secret:
            raise ValueError(
                "ANTHROPIC_API_KEY is not configured. Set it in your environment."
            )
        return secret

    def get_voyage_api_key(self) -> str:
        """Return the configured Voyage AI API key or raise if missing/empty."""
        secret: str = (
            self.voyage_api_key.get_secret_value().strip()
            if self.voyage_api_key is not None
            else ""
        )
        if not secret:
            raise ValueError(
                "VOYAGE_API_KEY is not configured. Set it in your environment."
            )
        return secret

    def get_cors_origins(self) -> list[str]:
        """Parse comma-separated CORS origins cleanly."""
        return [
            origin.strip()
            for origin in self.cors_origins.split(",")
            if origin.strip()
        ]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance to avoid re-reading `.env` repeatedly."""
    return Settings()


# Shared application settings instance for convenient module-level imports.
settings: Settings = get_settings()
