"""Pydantic models aligned with Docs/openapi.yaml (HealthResponse, ProblemDetails)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    sqlite_wal: bool
    active_workers: int = Field(ge=0)
    bind_address: str
    attack_catalog_version: str
    llm_provider: str
    llm_mode: Literal["local", "external"]
    enabled_export_formats: list[str]


class ProblemDetails(BaseModel):
    type: str
    title: str
    status: int
    detail: str | None = None
    instance: str | None = None
