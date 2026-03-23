"""Application configuration via Pydantic Settings v2."""
from __future__ import annotations
import os
from pathlib import Path
from typing import Literal
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", case_sensitive=False, extra="ignore"
    )

    app_env: Literal["development", "production", "test"] = "development"
    app_secret_key: str = "dev-insecure-key-change-in-production-use-only"
    app_debug: bool = False
    app_host: str = "127.0.0.1"
    app_port: int = 8000

    database_url: str = f"sqlite+aiosqlite:///{BASE_DIR}/data/phishing_triage.db"
    max_upload_size_bytes: int = 5 * 1024 * 1024
    upload_dir: Path = BASE_DIR / "uploads"

    log_level: str = "INFO"
    log_format: Literal["json", "console"] = "console"

    score_suspicious_threshold: int = 20
    score_phishing_threshold: int = 50
    max_links_before_flag: int = 15
    max_received_hops_before_flag: int = 10

    allowed_email_extensions: frozenset[str] = frozenset({".eml"})

    # Optional enrichment — all off by default
    enable_virustotal: bool = False
    virustotal_api_key: str = ""
    virustotal_api_base: str = "https://www.virustotal.com/api/v3"
    enable_urlscan: bool = False
    urlscan_api_key: str = ""
    urlscan_api_base: str = "https://urlscan.io/api/v1"
    enrichment_timeout_seconds: int = 15
    enrichment_max_batch_size: int = 20

    @field_validator("upload_dir", mode="before")
    @classmethod
    def coerce_path(cls, v: str | Path) -> Path:
        return Path(v)

    @property
    def is_development(self) -> bool:
        return self.app_env == "development"

    @property
    def is_test(self) -> bool:
        return self.app_env == "test"

    def ensure_dirs(self) -> None:
        self.upload_dir.mkdir(parents=True, exist_ok=True)
        db_path = self.database_url.replace("sqlite+aiosqlite:///", "")
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)


def get_settings() -> Settings:
    return _settings


_settings = Settings()
