"""Module 2 orchestration: GENERATING_RULES -> VALIDATING_RULES -> READY_FOR_REVIEW."""

from __future__ import annotations

from typing import Any

from src.core.config import Settings
from src.core.logging import get_logger
from src.llm.base import LLMClient, LLMClientError
from src.module1_cti.attack_catalog import CatalogNotFoundError, load_catalog
from src.module2_rules.autofix import finalize_rule
from src.module2_rules.generator import RuleGenerationError, generate_rules
from src.persistence.cti import load_cti_rows
from src.persistence.db import Database
from src.persistence.jobs import LeasedJobTracker, LeaseLostError
from src.persistence.rules import replace_rules

logger = get_logger(__name__)

GENERATION_STAGE = ("GENERATING_RULES", "module2_generation", 60)
VALIDATION_STAGE = ("VALIDATING_RULES", "module2_validation", 80)
REVIEW_STAGE = ("READY_FOR_REVIEW", "module3_review", 90)


def run_module2(db: Database, settings: Settings, job: dict[str, Any], llm: LLMClient) -> str:
    """Generate, validate and persist rules for a job left in GENERATING_RULES by Module 1.

    Returns the resulting JobStatus; the lease is released on READY_FOR_REVIEW or FAILED.
    """
    job_id: str = job["id"]
    tracker = LeasedJobTracker(db, job_id, job["worker_id"], GENERATION_STAGE)
    model = job.get("llm_model")

    try:
        iocs, ttps = load_cti_rows(db, job_id)
        with tracker.hold():
            rules = generate_rules(
                ttps,
                iocs,
                llm,
                generate_sigma=bool(job.get("generate_sigma", 1)),
                generate_yara=bool(job.get("generate_yara", 1)),
                model=model,
                on_llm_call=tracker.renew,
            )

            tracker.advance(*VALIDATION_STAGE)
            if rules:
                catalog = load_catalog(settings)
                for rule in rules:
                    finalize_rule(
                        rule,
                        llm,
                        catalog,
                        max_retries=settings.max_rule_retries,
                        model=model,
                        on_llm_call=tracker.renew,
                    )
        replace_rules(db, settings, job_id, tracker.worker_id, rules)

        tracker.advance(*REVIEW_STAGE, final=True)
        logger.info(
            "Module 2 done job_id=%s rules=%d valid=%d retries=%d",
            job_id,
            len(rules),
            sum(1 for r in rules if r.status == "valid"),
            sum(r.retry_count for r in rules),
        )
        return REVIEW_STAGE[0]
    except LeaseLostError:
        logger.warning("Module 2 aborted job_id=%s: lease lost", job_id)
        return "INTERRUPTED"
    except (LLMClientError, RuleGenerationError, CatalogNotFoundError) as exc:
        message = str(exc)
    except Exception as exc:
        logger.exception("Module 2 unexpected error job_id=%s", job_id)
        message = f"Error interno en Módulo 2 ({type(exc).__name__})."

    logger.warning("Module 2 failed job_id=%s stage=%s", job_id, tracker.stage[1])
    tracker.fail(message)
    return "FAILED"
