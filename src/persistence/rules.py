"""Detection rules repository: rule files in cti_artifacts + detection_rules / rule_ttp_links."""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.core.config import Settings
from src.core.logging import get_logger
from src.persistence.db import Database
from src.persistence.jobs import LeaseLostError
from src.persistence.volumes import job_rules_dir

logger = get_logger(__name__)

RULE_EXTENSIONS = {"sigma": ".yml", "yara": ".yar"}


@dataclass
class RuleRow:
    rule_type: str
    title: str
    content: str
    source_attack_ids: list[str]
    attack_tags: list[str] = field(default_factory=list)
    status: str = "draft"
    validation_errors: list[str] = field(default_factory=list)
    retry_count: int = 0


def write_rule_file(path: Path, content: str) -> None:
    """Atomic write (temp file + os.replace) so readers never see partial rules."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)


def replace_rules(
    db: Database,
    settings: Settings,
    job_id: str,
    worker_id: str,
    rules: Sequence[RuleRow],
) -> list[str]:
    """Replace all rules of a job still leased by ``worker_id``; returns the new rule ids."""
    rules_dir = job_rules_dir(settings, job_id)
    written: list[tuple[str, Path, RuleRow]] = []
    try:
        for rule in rules:
            rule_id = str(uuid.uuid4())
            path = rules_dir / f"{rule_id}{RULE_EXTENSIONS[rule.rule_type]}"
            write_rule_file(path, rule.content)
            written.append((rule_id, path, rule))

        with db.immediate_transaction() as conn:
            owner = conn.execute("SELECT worker_id FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if owner is None or owner["worker_id"] != worker_id:
                raise LeaseLostError(f"Worker {worker_id} lost lease on job {job_id}")

            old_paths = [
                Path(row["file_path"])
                for row in conn.execute(
                    "SELECT file_path FROM detection_rules WHERE job_id = ?", (job_id,)
                )
            ]
            ttp_ids = {
                row["attack_id"]: row["id"]
                for row in conn.execute(
                    "SELECT id, attack_id FROM extracted_ttps "
                    "WHERE job_id = ? AND is_valid_attack_id = 1",
                    (job_id,),
                )
            }
            conn.execute("DELETE FROM detection_rules WHERE job_id = ?", (job_id,))
            for rule_id, path, rule in written:
                conn.execute(
                    """
                    INSERT INTO detection_rules (
                        id, job_id, rule_type, title, status, file_path,
                        attack_tags_json, validation_errors_json, retry_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rule_id,
                        job_id,
                        rule.rule_type,
                        rule.title,
                        rule.status,
                        str(path),
                        json.dumps(rule.attack_tags),
                        json.dumps(rule.validation_errors),
                        rule.retry_count,
                    ),
                )
                conn.executemany(
                    "INSERT OR IGNORE INTO rule_ttp_links (rule_id, ttp_id) VALUES (?, ?)",
                    [
                        (rule_id, ttp_ids[attack_id])
                        for attack_id in rule.source_attack_ids
                        if attack_id in ttp_ids
                    ],
                )
    except BaseException:
        for _, path, _ in written:
            path.unlink(missing_ok=True)
        raise

    new_paths = {path for _, path, _ in written}
    for old in old_paths:
        if old not in new_paths:
            old.unlink(missing_ok=True)
    return [rule_id for rule_id, _, _ in written]


class RuleNotFoundError(Exception):
    """Raised when the rule does not exist or belongs to another job."""


class RuleEditLockedError(Exception):
    """Raised when the job state forbids HITL edits (EXPORTING or not yet reviewable)."""

    def __init__(self, job_status: str) -> None:
        self.job_status = job_status
        super().__init__(f"Rule edits not allowed while job status={job_status}")


class InvalidRuleError(Exception):
    """Raised when approval is requested for a rule with validation findings."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("; ".join(errors))


RuleValidator = Callable[[str, str], list[str]]

REVIEWABLE_JOB_STATUSES: frozenset[str] = frozenset({"READY_FOR_REVIEW", "COMPLETED"})


def update_rule(
    db: Database,
    settings: Settings,
    job_id: str,
    rule_id: str,
    *,
    content: str | None,
    status: str | None,
    validate: RuleValidator,
) -> dict[str, Any]:
    """HITL edit (Doc E §4): revalidate, approve, reject or reopen a rule.

    ``validate(rule_type, content)`` returns validator + overbroad findings. Content-only
    edits become ``valid``/``invalid``; ``approved`` requires zero findings.
    """
    row = db.execute(
        "SELECT * FROM detection_rules WHERE id = ? AND job_id = ?", (rule_id, job_id)
    ).fetchone()
    if row is None:
        raise RuleNotFoundError(rule_id)

    text = content if content is not None else _read_rule_content(settings, job_id, row["file_path"])
    errors: list[str] | None = None
    if content is not None or status == "approved":
        errors = validate(row["rule_type"], text)
    if status == "approved" and errors:
        raise InvalidRuleError(errors)
    new_status = status or ("invalid" if errors else "valid")

    with db.immediate_transaction() as conn:
        job = conn.execute("SELECT status FROM jobs WHERE id = ?", (job_id,)).fetchone()
        if job is None:
            raise RuleNotFoundError(rule_id)
        if job["status"] not in REVIEWABLE_JOB_STATUSES:
            raise RuleEditLockedError(job["status"])
        if content is not None:
            path = _safe_rule_path(settings, job_id, row["file_path"])
            if path is None:
                raise RuleNotFoundError(rule_id)
            write_rule_file(path, content)
        conn.execute(
            """
            UPDATE detection_rules
            SET status = ?,
                validation_errors_json = COALESCE(?, validation_errors_json),
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (new_status, None if errors is None else json.dumps(errors), rule_id),
        )
    logger.info("Rule updated job_id=%s rule_id=%s status=%s", job_id, rule_id, new_status)
    return list_rules(db, settings, job_id, rule_id=rule_id)[0]


def count_rules_by_type(db: Database, job_ids: list[str]) -> dict[str, dict[str, int]]:
    """{job_id: {"sigma": n, "yara": m}} for the given jobs (history S/Y column)."""
    counts: dict[str, dict[str, int]] = {job_id: {"sigma": 0, "yara": 0} for job_id in job_ids}
    if not job_ids:
        return counts
    placeholders = ",".join("?" for _ in job_ids)
    rows = db.execute(
        "SELECT job_id, rule_type, COUNT(*) AS n FROM detection_rules "  # nosec B608
        f"WHERE job_id IN ({placeholders}) GROUP BY job_id, rule_type",
        tuple(job_ids),
    ).fetchall()
    for row in rows:
        counts[row["job_id"]][row["rule_type"]] = row["n"]
    return counts


def _safe_rule_path(settings: Settings, job_id: str, file_path: str) -> Path | None:
    base = job_rules_dir(settings, job_id).resolve()
    path = Path(file_path).resolve()
    return path if path.is_relative_to(base) else None


def _read_rule_content(settings: Settings, job_id: str, file_path: str) -> str:
    path = _safe_rule_path(settings, job_id, file_path)
    if path is None or not path.is_file():
        logger.warning("Rule file unavailable job_id=%s", job_id)
        return ""
    return path.read_text(encoding="utf-8")


def list_rules(
    db: Database,
    settings: Settings,
    job_id: str,
    *,
    rule_type: str | None = None,
    status: str | None = None,
    rule_id: str | None = None,
) -> list[dict[str, Any]]:
    """DetectionRule-shaped dicts with content read from file_path and source_ttp_ids."""
    query = "SELECT * FROM detection_rules WHERE job_id = ?"
    params: list[Any] = [job_id]
    if rule_type is not None:
        query += " AND rule_type = ?"
        params.append(rule_type)
    if status is not None:
        query += " AND status = ?"
        params.append(status)
    if rule_id is not None:
        query += " AND id = ?"
        params.append(rule_id)
    query += " ORDER BY rule_type, title, id"
    rows = db.execute(query, tuple(params)).fetchall()

    links: dict[str, list[str]] = {}
    for link in db.execute(
        """
        SELECT l.rule_id, l.ttp_id FROM rule_ttp_links l
        JOIN detection_rules r ON r.id = l.rule_id
        WHERE r.job_id = ?
        ORDER BY l.ttp_id
        """,
        (job_id,),
    ):
        links.setdefault(link["rule_id"], []).append(link["ttp_id"])

    return [
        {
            "id": row["id"],
            "job_id": job_id,
            "rule_type": row["rule_type"],
            "title": row["title"],
            "status": row["status"],
            "attack_tags": json.loads(row["attack_tags_json"] or "[]"),
            "source_ttp_ids": links.get(row["id"], []),
            "content": _read_rule_content(settings, job_id, row["file_path"]),
            "retry_count": row["retry_count"],
            "validation_errors": json.loads(row["validation_errors_json"] or "[]"),
            "updated_at": row["updated_at"],
        }
        for row in rows
    ]
