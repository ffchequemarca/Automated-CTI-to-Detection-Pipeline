"""Module 1 orchestration for a claimed job: INGESTING -> EXTRACTING_CTI -> GENERATING_RULES."""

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
from src.persistence.cti import replace_cti_results
from src.persistence.db import Database
from src.persistence.jobs import LeasedJobTracker, LeaseLostError

logger = get_logger(__name__)

HANDOFF_STAGE = ("GENERATING_RULES", "module2_generation", 60)


def run_module1(db: Database, settings: Settings, job: dict[str, Any], llm: LLMClient) -> str:
    """Process a job claimed by ``job['worker_id']``; returns the resulting JobStatus.

    On success the job is left in GENERATING_RULES, still leased, for Module 2.
    Error messages persisted on FAILED never include report content (RNF-009).
    """
    job_id: str = job["id"]
    tracker = LeasedJobTracker(db, job_id, job["worker_id"], ("INGESTING", "module1_ingestion", 15))

    try:
        text = extract_text(Path(job["source_path"]))
        chunks = chunk_text(text, settings.chunk_max_tokens, settings.chunk_overlap_tokens)
        logger.info("Module 1 ingestion job_id=%s chunks=%d", job_id, len(chunks))

        tracker.advance("EXTRACTING_CTI", "module1_extraction", 35)
        catalog = load_catalog(settings)
        iocs = extract_iocs(text)
        tracker.renew()
        with tracker.hold():
            result = extract_ttps(
                text,
                chunks,
                llm,
                catalog,
                model=job.get("llm_model"),
                on_chunk_done=lambda _done, _total: tracker.renew(),
            )
        iocs = merge_llm_iocs(text, iocs, result.ioc_candidates)
        replace_cti_results(db, job_id, tracker.worker_id, iocs, result.ttps)

        tracker.advance(*HANDOFF_STAGE)
        logger.info(
            "Module 1 done job_id=%s iocs=%d ttps=%d invalid_ttps=%d",
            job_id,
            len(iocs),
            len(result.ttps),
            sum(1 for t in result.ttps if not t.is_valid_attack_id),
        )
        return HANDOFF_STAGE[0]
    except LeaseLostError:
        logger.warning("Module 1 aborted job_id=%s: lease lost", job_id)
        return "INTERRUPTED"
    except (ParseError, LLMClientError, TtpExtractionError, CatalogNotFoundError) as exc:
        message = str(exc)
    except Exception as exc:
        logger.exception("Module 1 unexpected error job_id=%s", job_id)
        message = f"Error interno en Módulo 1 ({type(exc).__name__})."

    logger.warning("Module 1 failed job_id=%s stage=%s", job_id, tracker.stage[1])
    tracker.fail(message)
    return "FAILED"
