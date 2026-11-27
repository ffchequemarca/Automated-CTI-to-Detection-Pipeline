"""Module 1 orchestration for a claimed job: INGESTING -> EXTRACTING_CTI -> READY_FOR_REVIEW."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.core.config import Settings
from src.core.logging import get_logger
from src.llm.base import LLMClient, LLMClientError
from src.module1_cti.attack_catalog import CatalogNotFoundError, load_catalog
from src.module1_cti.chunking import chunk_text
from src.module1_cti.iocs import extract_iocs, merge_llm_iocs
from src.module1_cti.parsers import ParseError, extract_text
from src.module1_cti.ttp_extractor import TtpExtractionError, extract_ttps
from src.persistence.cti import LeaseLostError, replace_cti_results
from src.persistence.db import Database
from src.persistence.jobs import update_job_stage

logger = get_logger(__name__)

# Sprint 2 stub: Module 2 (Sprint 3) will continue to GENERATING_RULES instead.
FINAL_STATUS = ("READY_FOR_REVIEW", "module3_review", 90)


def run_module1(db: Database, settings: Settings, job: dict[str, Any], llm: LLMClient) -> str:
    """Process a job claimed by ``job['worker_id']``; returns the final JobStatus.

    Error messages persisted on FAILED never include report content (RNF-009).
    """
    job_id: str = job["id"]
    worker_id: str = job["worker_id"]
    stage = ("INGESTING", "module1_ingestion", 15)

    def advance(status: str, current_stage: str, progress: int, *, final: bool = False) -> None:
        nonlocal stage
        if not update_job_stage(
            db,
            job_id,
            worker_id=worker_id,
            status=status,
            current_stage=current_stage,
            progress_pct=progress,
            release_lease=final,
        ):
            raise LeaseLostError(f"Worker {worker_id} lost lease on job {job_id}")
        stage = (status, current_stage, progress)

    try:
        text = extract_text(Path(job["source_path"]))
        chunks = chunk_text(text, settings.chunk_max_tokens, settings.chunk_overlap_tokens)
        logger.info("Module 1 ingestion job_id=%s chunks=%d", job_id, len(chunks))

        advance("EXTRACTING_CTI", "module1_extraction", 35)
        catalog = load_catalog(settings)
        iocs = extract_iocs(text)
        result = extract_ttps(
            text,
            chunks,
            llm,
            catalog,
            model=job.get("llm_model"),
            on_chunk_done=lambda _done, _total: advance(*stage),
        )
        iocs = merge_llm_iocs(text, iocs, result.ioc_candidates)
        replace_cti_results(db, job_id, worker_id, iocs, result.ttps)

        advance(*FINAL_STATUS, final=True)
        logger.info(
            "Module 1 done job_id=%s iocs=%d ttps=%d invalid_ttps=%d",
            job_id,
            len(iocs),
            len(result.ttps),
            sum(1 for t in result.ttps if not t.is_valid_attack_id),
        )
        return FINAL_STATUS[0]
    except LeaseLostError:
        logger.warning("Module 1 aborted job_id=%s: lease lost", job_id)
        return "INTERRUPTED"
    except (ParseError, LLMClientError, TtpExtractionError, CatalogNotFoundError) as exc:
        message = str(exc)
    except Exception as exc:
        logger.exception("Module 1 unexpected error job_id=%s", job_id)
        message = f"Error interno en Módulo 1 ({type(exc).__name__})."

    logger.warning("Module 1 failed job_id=%s stage=%s", job_id, stage[1])
    update_job_stage(
        db,
        job_id,
        worker_id=worker_id,
        status="FAILED",
        current_stage=stage[1],
        progress_pct=stage[2],
        release_lease=True,
        error_message=message,
    )
    return "FAILED"
