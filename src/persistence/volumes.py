"""Filesystem helpers for hybrid persistence volumes (Doc D §4.2)."""

from __future__ import annotations

import os
import shutil
import uuid
from pathlib import Path

from src.core.config import Settings
from src.core.logging import get_logger

logger = get_logger(__name__)


def ensure_data_dirs(settings: Settings) -> None:
    """Create required volume directories under DATA_DIR."""
    base = settings.data_dir
    for sub in ("db", "uploads", "rules", "exports", "catalogs"):
        (base / sub).mkdir(parents=True, exist_ok=True)


def job_upload_dir(settings: Settings, job_id: str) -> Path:
    return settings.data_dir / "uploads" / job_id


def job_rules_dir(settings: Settings, job_id: str) -> Path:
    return settings.data_dir / "rules" / job_id


def job_exports_dir(settings: Settings, job_id: str) -> Path:
    return settings.data_dir / "exports" / job_id


def save_upload(settings: Settings, job_id: str, data: bytes, ext: str) -> Path:
    """Persist an upload under an internal UUID name, never the client filename (RSK-02)."""
    target_dir = job_upload_dir(settings, job_id)
    target_dir.mkdir(parents=True, exist_ok=True)
    path = target_dir / f"{uuid.uuid4()}{ext}"
    path.write_bytes(data)
    return path


def write_atomic(path: Path, data: bytes) -> None:
    """Temp file + os.replace so readers never see a partial artifact."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def purge_job_files(settings: Settings, job_id: str) -> None:
    """Remove all physical artifacts for a job_id under uploads/rules/exports."""
    for path in (
        job_upload_dir(settings, job_id),
        job_rules_dir(settings, job_id),
        job_exports_dir(settings, job_id),
    ):
        if path.exists():
            shutil.rmtree(path, ignore_errors=True)
            logger.info("Purged volume path job_id=%s path=%s", job_id, path)
