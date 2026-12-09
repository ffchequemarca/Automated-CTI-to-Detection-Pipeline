"""Canonical SQLite schema aligned 1:1 with Doc D §4.1 / OpenAPI (QA-17, QA-18)."""

from __future__ import annotations

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS jobs (
    id                  TEXT PRIMARY KEY NOT NULL,
    status              TEXT NOT NULL,
    current_stage       TEXT NOT NULL,
    progress_pct        INTEGER NOT NULL DEFAULT 0,
    source_filename     TEXT,
    source_sha256       TEXT,
    source_path         TEXT,
    tlp                 TEXT NOT NULL DEFAULT 'TLP:CLEAR',
    llm_provider        TEXT,
    llm_model           TEXT,
    cache_hit           INTEGER NOT NULL DEFAULT 0,
    generate_sigma      INTEGER NOT NULL DEFAULT 1,
    generate_yara       INTEGER NOT NULL DEFAULT 1,
    attempt_count       INTEGER NOT NULL DEFAULT 0,
    worker_id           TEXT,
    leased_at           TEXT,
    created_at          TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    updated_at          TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    error_message       TEXT
);

CREATE TABLE IF NOT EXISTS job_attempts (
    id                  TEXT PRIMARY KEY NOT NULL,
    job_id              TEXT NOT NULL,
    attempt_number      INTEGER NOT NULL,
    final_status        TEXT NOT NULL,
    error_message       TEXT,
    started_at          TEXT NOT NULL,
    finished_at         TEXT,
    FOREIGN KEY (job_id) REFERENCES jobs(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS extracted_iocs (
    id                  TEXT PRIMARY KEY NOT NULL,
    job_id              TEXT NOT NULL,
    ioc_type            TEXT NOT NULL,
    value_raw           TEXT NOT NULL,
    value_defanged      TEXT,
    source_excerpt      TEXT,
    FOREIGN KEY (job_id) REFERENCES jobs(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS extracted_ttps (
    id                  TEXT PRIMARY KEY NOT NULL,
    job_id              TEXT NOT NULL,
    attack_id           TEXT NOT NULL,
    tactic              TEXT,
    technique_name      TEXT,
    is_valid_attack_id  INTEGER NOT NULL DEFAULT 0,
    source_excerpt      TEXT,
    FOREIGN KEY (job_id) REFERENCES jobs(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS detection_rules (
    id                      TEXT PRIMARY KEY NOT NULL,
    job_id                  TEXT NOT NULL,
    rule_type               TEXT NOT NULL,
    title                   TEXT NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'draft',
    file_path               TEXT NOT NULL,
    attack_tags_json        TEXT NOT NULL DEFAULT '[]',
    validation_errors_json  TEXT NOT NULL DEFAULT '[]',
    retry_count             INTEGER NOT NULL DEFAULT 0,
    updated_at              TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    FOREIGN KEY (job_id) REFERENCES jobs(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS rule_ttp_links (
    rule_id     TEXT NOT NULL,
    ttp_id      TEXT NOT NULL,
    PRIMARY KEY (rule_id, ttp_id),
    FOREIGN KEY (rule_id) REFERENCES detection_rules(id) ON DELETE CASCADE,
    FOREIGN KEY (ttp_id) REFERENCES extracted_ttps(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS export_artifacts (
    id              TEXT PRIMARY KEY NOT NULL,
    job_id          TEXT NOT NULL,
    format          TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'QUEUED',
    file_path       TEXT,
    worker_id       TEXT,
    leased_at       TEXT,
    error_message   TEXT,
    created_at      TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    FOREIGN KEY (job_id) REFERENCES jobs(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS llm_cache (
    source_sha256 TEXT NOT NULL,
    llm_model TEXT NOT NULL,
    attack_catalog_version TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    sigma_enabled INTEGER NOT NULL,
    yara_enabled INTEGER NOT NULL,
    PRIMARY KEY (
        source_sha256, llm_model, sigma_enabled, yara_enabled, attack_catalog_version
    )
);

CREATE INDEX IF NOT EXISTS idx_jobs_status_created
    ON jobs(status, created_at);
CREATE INDEX IF NOT EXISTS idx_jobs_updated_at
    ON jobs(updated_at);
CREATE INDEX IF NOT EXISTS idx_export_artifacts_status_created
    ON export_artifacts(status, created_at);
"""

# Columns added after the v1.3 baseline; applied with ALTER TABLE on existing databases.
JOB_COLUMN_MIGRATIONS: tuple[tuple[str, str], ...] = (
    ("generate_sigma", "INTEGER NOT NULL DEFAULT 1"),
    ("generate_yara", "INTEGER NOT NULL DEFAULT 1"),
)

# JobStatus values that block DELETE /jobs (Doc D §5.2 — active stages).
ACTIVE_JOB_STATUSES: frozenset[str] = frozenset(
    {
        "INGESTING",
        "EXTRACTING_CTI",
        "GENERATING_RULES",
        "VALIDATING_RULES",
        "EXPORTING",
    }
)

# Analysis stages eligible for lease-timeout → INTERRUPTED recovery (QA-50).
LEASED_ANALYSIS_STATUSES: frozenset[str] = frozenset(
    {
        "INGESTING",
        "EXTRACTING_CTI",
        "GENERATING_RULES",
        "VALIDATING_RULES",
    }
)
