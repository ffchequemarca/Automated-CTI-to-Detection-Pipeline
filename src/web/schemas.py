"""Pydantic models aligned with Docs/openapi.yaml (v1.2.1)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

TlpLevel = Literal["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"]

JobStatus = Literal[
    "QUEUED",
    "INGESTING",
    "EXTRACTING_CTI",
    "GENERATING_RULES",
    "VALIDATING_RULES",
    "READY_FOR_REVIEW",
    "EXPORTING",
    "COMPLETED",
    "FAILED",
    "INTERRUPTED",
]

PipelineStage = Literal[
    "queue",
    "module1_ingestion",
    "module1_extraction",
    "module2_generation",
    "module2_validation",
    "module3_review",
    "module3_export",
]

RuleType = Literal["sigma", "yara"]

RuleStatus = Literal["draft", "valid", "invalid", "approved", "rejected"]

IocType = Literal[
    "md5",
    "sha1",
    "sha256",
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "filepath",
    "registry_key",
    "command",
]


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


class JobSummary(BaseModel):
    id: str
    status: JobStatus
    current_stage: PipelineStage
    progress_pct: int = Field(ge=0, le=100)
    source_filename: str
    tlp: TlpLevel
    attempt_count: int = Field(ge=1)
    created_at: str
    updated_at: str


class JobListResponse(BaseModel):
    total: int = Field(ge=0)
    limit: int
    offset: int
    items: list[JobSummary]


class JobDetail(JobSummary):
    source_sha256: str
    llm_provider: str
    llm_model: str
    cache_hit: bool = False
    iocs_count: int = Field(default=0, ge=0)
    ttps_count: int = Field(default=0, ge=0)
    rules_count: int = Field(default=0, ge=0)
    error_message: str | None = None


class ExtractedIoc(BaseModel):
    id: str
    ioc_type: IocType
    value_defanged: str
    value_raw: str
    source_excerpt: str | None = None


class ExtractedTtp(BaseModel):
    id: str
    attack_id: str = Field(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")
    tactic: str
    technique_name: str
    is_valid_attack_id: bool
    source_excerpt: str
    linked_rule_ids: list[str] = Field(default_factory=list)


class CtiExtractionResult(BaseModel):
    job_id: str
    iocs: list[ExtractedIoc]
    ttps: list[ExtractedTtp]


class DetectionRule(BaseModel):
    id: str
    job_id: str
    rule_type: RuleType
    title: str
    status: RuleStatus
    attack_tags: list[str] = Field(default_factory=list)
    source_ttp_ids: list[str]
    content: str
    retry_count: int = Field(ge=0, le=5)
    validation_errors: list[str]
    updated_at: str


class RulesListResponse(BaseModel):
    job_id: str
    rules: list[DetectionRule]


class RuleUpdateRequest(BaseModel):
    content: str | None = None
    status: Literal["approved", "rejected", "draft"] | None = None


ExportFormat = Literal["md", "json", "zip", "html", "pdf"]

ExportStatus = Literal["QUEUED", "PROCESSING", "READY", "FAILED"]


class ExportRequest(BaseModel):
    format: ExportFormat
    only_approved_rules: bool = True


class ExportArtifact(BaseModel):
    id: str
    job_id: str
    format: ExportFormat
    status: ExportStatus
    download_url: str | None = None
    created_at: str


class ExportsListResponse(BaseModel):
    job_id: str
    exports: list[ExportArtifact]
