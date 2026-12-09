"""SQLite cache of a finished analysis, keyed by report hash and model (HU-14).

The payload is the CTI rows and the rules as they stood at READY_FOR_REVIEW.
It does not include the report text or later HITL decisions.
"""

from __future__ import annotations

import json
from typing import Any

from src.core.config import Settings
from src.core.logging import get_logger
from src.persistence.cti import IocRow, TtpRow, load_cti_rows, replace_cti_results
from src.persistence.db import Database
from src.persistence.jobs import LeaseLostError
from src.persistence.rules import RuleRow, list_rules, replace_rules

logger = get_logger(__name__)

_PIPELINE_STATUS = {
    "draft": "draft",
    "valid": "valid",
    "invalid": "invalid",
    "approved": "valid",
    "rejected": "invalid",
}


def _key(job: dict[str, Any], settings: Settings) -> tuple[Any, ...] | None:
    sha = job.get("source_sha256") or ""
    model = job.get("llm_model") or ""
    if not sha or not model:
        return None
    return (
        sha,
        model,
        int(bool(job.get("generate_sigma", 1))),
        int(bool(job.get("generate_yara", 1))),
        settings.attack_catalog_version,
    )


def _strings(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise TypeError("cache list field is not a list")
    return [str(item) for item in value]


def lookup_llm_cache(
    db: Database, settings: Settings, job: dict[str, Any]
) -> dict[str, Any] | None:
    """Return the cached snapshot, or None when the cache is off or has no row."""
    if not settings.llm_cache_enabled:
        return None
    key = _key(job, settings)
    if key is None:
        return None
    row = db.execute(
        """
        SELECT payload_json FROM llm_cache
        WHERE source_sha256 = ? AND llm_model = ? AND sigma_enabled = ?
          AND yara_enabled = ? AND attack_catalog_version = ?
        """,
        key,
    ).fetchone()
    if row is None:
        return None
    try:
        payload = json.loads(row["payload_json"])
    except json.JSONDecodeError:
        logger.warning("LLM cache row unreadable job_id=%s", job.get("id"))
        return None
    if not isinstance(payload, dict) or not {"iocs", "ttps", "rules"} <= payload.keys():
        logger.warning("LLM cache row unreadable job_id=%s", job.get("id"))
        return None
    return payload


def store_llm_cache(db: Database, settings: Settings, job: dict[str, Any]) -> None:
    """Save the current CTI and rules when this job did not itself come from cache."""
    if not settings.llm_cache_enabled:
        return
    key = _key(job, settings)
    if key is None:
        return
    current = db.execute("SELECT cache_hit FROM jobs WHERE id = ?", (job["id"],)).fetchone()
    if current is None or current["cache_hit"]:
        return

    job_id = str(job["id"])
    iocs, ttps = load_cti_rows(db, job_id)
    attack_by_ttp = {
        row["id"]: row["attack_id"]
        for row in db.execute("SELECT id, attack_id FROM extracted_ttps WHERE job_id = ?", (job_id,))
    }
    rules = []
    for rule in list_rules(db, settings, job_id):
        rules.append(
            {
                "rule_type": rule["rule_type"],
                "title": rule["title"],
                "content": rule["content"],
                "status": _PIPELINE_STATUS.get(rule["status"], "invalid"),
                "attack_tags": rule["attack_tags"],
                "validation_errors": rule["validation_errors"],
                "retry_count": rule["retry_count"],
                "source_attack_ids": [
                    attack_by_ttp[ttp_id]
                    for ttp_id in rule["source_ttp_ids"]
                    if ttp_id in attack_by_ttp
                ],
            }
        )
    payload = {
        "iocs": [
            {
                "ioc_type": ioc.ioc_type,
                "value_raw": ioc.value_raw,
                "value_defanged": ioc.value_defanged,
                "source_excerpt": ioc.source_excerpt,
            }
            for ioc in iocs
        ],
        "ttps": [
            {
                "attack_id": ttp.attack_id,
                "tactic": ttp.tactic,
                "technique_name": ttp.technique_name,
                "is_valid_attack_id": ttp.is_valid_attack_id,
                "source_excerpt": ttp.source_excerpt,
            }
            for ttp in ttps
        ],
        "rules": rules,
    }
    db.execute(
        """
        INSERT OR REPLACE INTO llm_cache (
            source_sha256, llm_model, sigma_enabled, yara_enabled,
            attack_catalog_version, payload_json
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        (*key, json.dumps(payload, ensure_ascii=False)),
    )
    logger.info("LLM cache stored job_id=%s", job_id)


def restore_llm_cache(
    db: Database, settings: Settings, job: dict[str, Any], payload: dict[str, Any]
) -> None:
    """Copy a snapshot onto a leased job and mark cache_hit. Does not call the LLM."""
    job_id = str(job["id"])
    worker_id = str(job["worker_id"])
    iocs = [
        IocRow(
            ioc_type=str(row["ioc_type"]),
            value_raw=str(row["value_raw"]),
            value_defanged=str(row.get("value_defanged") or row["value_raw"]),
            source_excerpt=row.get("source_excerpt"),
        )
        for row in payload["iocs"]
    ]
    ttps = [
        TtpRow(
            attack_id=str(row["attack_id"]),
            tactic=str(row.get("tactic") or ""),
            technique_name=str(row.get("technique_name") or ""),
            is_valid_attack_id=bool(row.get("is_valid_attack_id")),
            source_excerpt=str(row.get("source_excerpt") or ""),
        )
        for row in payload["ttps"]
    ]
    rules = [
        RuleRow(
            rule_type=str(row["rule_type"]),
            title=str(row["title"]),
            content=str(row["content"]),
            source_attack_ids=_strings(row.get("source_attack_ids")),
            attack_tags=_strings(row.get("attack_tags")),
            status=_PIPELINE_STATUS.get(str(row.get("status")), "invalid"),
            validation_errors=_strings(row.get("validation_errors")),
            retry_count=int(row.get("retry_count") or 0),
        )
        for row in payload["rules"]
    ]
    replace_cti_results(db, job_id, worker_id, iocs, ttps)
    replace_rules(db, settings, job_id, worker_id, rules)
    updated = db.execute(
        """
        UPDATE jobs
        SET cache_hit = 1, updated_at = CURRENT_TIMESTAMP
        WHERE id = ? AND worker_id = ?
        """,
        (job_id, worker_id),
    )
    if updated.rowcount != 1:
        raise LeaseLostError(f"Worker {worker_id} lost lease on job {job_id}")
