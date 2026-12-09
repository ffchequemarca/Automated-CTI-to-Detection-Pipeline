"""Centralized environment configuration enforcing SRS operational limits (Doc B §2.2)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables and local .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    # --- LLM Configuration (NVIDIA NIM / OpenAI-compatible) ---
    llm_provider: str = Field(default="nvidia", alias="LLM_PROVIDER")
    llm_mode: Literal["local", "external"] = Field(default="external", alias="LLM_MODE")
    nvidia_api_key: SecretStr = Field(default=SecretStr(""), alias="NVIDIA_API_KEY")
    nvidia_invoke_url: str = Field(
        default="https://integrate.api.nvidia.com/v1/chat/completions",
        alias="NVIDIA_INVOKE_URL",
    )
    nvidia_model: str = Field(
        default="minimaxai/minimax-m3.1-flash",
        alias="NVIDIA_MODEL",
    )
    llm_max_tokens: int = Field(default=16384, ge=256, le=65536, alias="LLM_MAX_TOKENS")
    llm_temperature: float = Field(default=0.2, ge=0.0, le=2.0, alias="LLM_TEMPERATURE")
    llm_top_p: float = Field(default=0.95, ge=0.0, le=1.0, alias="LLM_TOP_P")
    llm_seed: int = Field(default=0, ge=0, alias="LLM_SEED")
    llm_stream: bool = Field(default=False, alias="LLM_STREAM")
    # MiniMax-M3.1-Flash thinks by default at effort "max". Those tokens share
    # max_tokens with the answer, so the default empties content on long prompts.
    llm_reasoning_effort: Literal["low", "medium", "high", "xhigh", "max"] = Field(
        default="low", alias="LLM_REASONING_EFFORT"
    )
    llm_timeout_sec: int = Field(default=90, ge=10, le=180, alias="LLM_TIMEOUT_SEC")
    # Reuse a prior READY_FOR_REVIEW result for the same report hash and model (HU-14).
    llm_cache_enabled: bool = Field(default=True, alias="LLM_CACHE_ENABLED")

    # --- Local Network Isolation (RNF-007 / ADR-007) ---
    app_host: str = Field(default="127.0.0.1", alias="APP_HOST")
    app_port: int = Field(default=8000, ge=1, le=65535, alias="APP_PORT")

    # --- Contractual Operational Limits (Doc B §2.2) ---
    max_upload_bytes: int = Field(default=20_971_520, ge=1024, le=20_971_520, alias="MAX_UPLOAD_BYTES")
    max_workers: int = Field(default=2, ge=1, le=4, alias="MAX_WORKERS")
    max_rule_retries: int = Field(default=2, ge=0, le=5, alias="MAX_RULE_RETRIES")
    worker_lease_timeout_sec: int = Field(default=300, ge=60, le=900, alias="WORKER_LEASE_TIMEOUT_SEC")
    stage_timeout_sec: int = Field(default=30, ge=10, le=180, alias="STAGE_TIMEOUT_SEC")
    chunk_max_tokens: int = Field(default=3000, ge=1000, le=8000, alias="CHUNK_MAX_TOKENS")
    chunk_overlap_tokens: int = Field(default=300, ge=100, le=600, alias="CHUNK_OVERLAP_TOKENS")
    data_retention_days: int = Field(default=30, ge=0, alias="DATA_RETENTION_DAYS")

    # --- Standards & Export ---
    attack_catalog_version: str = Field(
        default="enterprise-attack-16.1",
        alias="ATTACK_CATALOG_VERSION",
    )
    enable_pdf_export: bool = Field(default=False, alias="ENABLE_PDF_EXPORT")

    # --- Observability (RNF-009) ---
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = Field(
        default="INFO",
        alias="LOG_LEVEL",
    )
    log_include_cti_content: bool = Field(default=False, alias="LOG_INCLUDE_CTI_CONTENT")

    # --- Hybrid Persistence Paths (Doc D) ---
    data_dir: Path = Field(default=Path("./data"), alias="DATA_DIR")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
