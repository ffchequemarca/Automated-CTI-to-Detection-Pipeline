"""Export worker step: EXPORTING -> artifact READY (job COMPLETED) or FAILED (QA-49/QA-50)."""

from __future__ import annotations

from typing import Any

from src.core.config import Settings
from src.core.logging import get_logger
from src.module3_export import EXPORT_EXTENSIONS
from src.module3_export.generators import GENERATORS
from src.module3_export.snapshot import build_snapshot
from src.persistence.db import Database
from src.persistence.exports import finish_export
from src.persistence.volumes import job_exports_dir, write_atomic

logger = get_logger(__name__)


def run_export(db: Database, settings: Settings, artifact: dict[str, Any]) -> str:
    """Generate a claimed artifact; returns READY, FAILED or INTERRUPTED (lease lost).

    Failure messages never include report content (RNF-009).
    """
    export_id: str = artifact["id"]
    job_id: str = artifact["job_id"]
    worker_id: str = artifact["worker_id"]
    fmt: str = artifact["format"]
    path = job_exports_dir(settings, job_id) / f"{export_id}{EXPORT_EXTENSIONS.get(fmt, '')}"

    try:
        data = GENERATORS[fmt](build_snapshot(db, settings, job_id))
        write_atomic(path, data)
    except Exception as exc:
        logger.exception("Export failed job_id=%s export_id=%s", job_id, export_id)
        path.unlink(missing_ok=True)
        message = f"Error interno al generar la exportación ({type(exc).__name__})."
        return "FAILED" if finish_export(db, export_id, worker_id, error_message=message) else (
            "INTERRUPTED"
        )

    if not finish_export(db, export_id, worker_id, file_path=path):
        path.unlink(missing_ok=True)
        logger.warning("Export aborted job_id=%s export_id=%s: lease lost", job_id, export_id)
        return "INTERRUPTED"
    logger.info("Export ready job_id=%s export_id=%s format=%s bytes=%d",
                job_id, export_id, fmt, len(data))
    return "READY"
