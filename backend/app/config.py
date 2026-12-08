"""Application settings — secrets come only from environment variables (SRS 4.2)."""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Security
    secret_key: str = "dev-only-change-me-in-production"
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 60

    # Database (production path: Motor + MongoDB)
    mongodb_url: str = "mongodb://localhost:27017"
    database_name: str = "vibeguard"

    # Explicit test/dev fallback: when True (or TESTING=1) an in-memory store
    # is used instead of MongoDB. Production must leave this False.
    use_in_memory_db: bool = False
    testing: bool = False

    frontend_url: str = "http://localhost:3000"

    # Scanning (Phases 2-3)
    data_dir: str = "data"
    max_upload_mb: int = 50
    max_uncompressed_mb: int = 200
    max_archive_files: int = 5000
    git_clone_timeout_seconds: int = 60
    # Local testing ONLY: allow website scans of private/loopback targets
    # (e.g. a test server on 127.0.0.1). Never enable in production (SSRF).
    allow_private_scan_targets: bool = False
    # Optional LLM enrichment for explanations (Phase 5). Works fully without.
    openai_api_key: str | None = None
    llm_api_key: str | None = None

    @property
    def in_memory(self) -> bool:
        return self.use_in_memory_db or self.testing


@lru_cache
def get_settings() -> Settings:
    return Settings()
