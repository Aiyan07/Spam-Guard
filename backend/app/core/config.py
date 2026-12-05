"""Application configuration loaded from environment / .env without exposing secrets."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import List, Optional

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(ROOT_DIR / ".env"),
        env_prefix="SPAMGUARD_",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "SpamGuard"
    app_version: str = "3.0.0"
    environment: str = "local"
    host: str = "127.0.0.1"
    port: int = 8000

    # Paths
    model_path: Path = ROOT_DIR / "artifacts" / "models" / "spamguard_sms_pipeline_v3.joblib"
    model_metadata_path: Path = ROOT_DIR / "artifacts" / "metadata" / "model_metadata.json"
    model_comparison_path: Path = ROOT_DIR / "artifacts" / "metadata" / "model_comparison.json"
    dataset_report_path: Path = ROOT_DIR / "datasets" / "reports" / "dataset_quality_report.json"
    data_manifest_path: Path = ROOT_DIR / "datasets" / "reports" / "data_manifest.json"
    database_path: Path = ROOT_DIR / "data" / "spamguard.db"

    # Security & request limits
    cors_origins_raw: str = "http://127.0.0.1:8000,http://localhost:8000"
    max_message_length: int = Field(default=2000, ge=100, le=10000)
    max_batch_size: int = Field(default=100, ge=1, le=500)
    max_request_body_bytes: int = Field(default=524288, ge=4096)  # 512 KB
    rate_limit_requests_per_minute: int = Field(default=120, ge=10)
    log_level: str = "INFO"

    # Optional PhishTank reputation provider (backend-only, never exposed to frontend)
    phishtank_api_key: Optional[str] = None
    phishtank_enabled: bool = False
    phishtank_timeout_seconds: float = 6.0

    @property
    def cors_origins(self) -> List[str]:
        return [o.strip() for o in self.cors_origins_raw.split(",") if o.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
