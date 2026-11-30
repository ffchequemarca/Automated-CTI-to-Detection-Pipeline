"""Read-only view of a job for export: CTI plus approved rules only (QA-41)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from src.core.config import Settings
from src.persistence.cti import get_cti_results
from src.persistence.db import Database
from src.persistence.jobs import JobNotFoundError, get_job
from src.persistence.rules import list_rules

EXPORT_VERSION = "1.0"


@dataclass(frozen=True)
class ExportSnapshot:
    job: dict[str, Any]
    ttps: list[dict[str, Any]]
    iocs: list[dict[str, Any]]
    rules: list[dict[str, Any]]
    attack_catalog_version: str
    generated_at: str


def build_snapshot(
    db: Database, settings: Settings, job_id: str, *, rule_status: str = "approved"
) -> ExportSnapshot:
    job = get_job(db, job_id)
    if job is None:
        raise JobNotFoundError(job_id)
    cti = get_cti_results(db, job_id)
    attack_by_ttp = {t["id"]: t["attack_id"] for t in cti["ttps"]}
    rules = [
        {
            "id": rule["id"],
            "rule_type": rule["rule_type"],
            "title": rule["title"],
            "attack_tags": rule["attack_tags"],
            "source_attack_ids": sorted(
                attack_by_ttp[t] for t in rule["source_ttp_ids"] if t in attack_by_ttp
            ),
            "content": rule["content"],
        }
        for rule in list_rules(db, settings, job_id, status=rule_status)
    ]
    return ExportSnapshot(
        job={
            "id": job["id"],
            "source_filename": job["source_filename"] or "",
            "source_sha256": job["source_sha256"] or "",
            "tlp": job["tlp"],
            "llm_provider": job["llm_provider"] or "",
            "llm_model": job["llm_model"] or "",
            "attempt_count": max(int(job["attempt_count"] or 0), 1),
            "created_at": job["created_at"],
        },
        ttps=cti["ttps"],
        iocs=cti["iocs"],
        rules=rules,
        attack_catalog_version=settings.attack_catalog_version,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
