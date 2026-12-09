"""In-process background worker manager: analysis jobs, then exports (MAX_WORKERS, lease recovery)."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable
from typing import Any

from src.core.config import Settings
from src.core.logging import get_logger
from src.llm.base import LLMClient
from src.llm.cache import lookup_llm_cache, restore_llm_cache, store_llm_cache
from src.llm.nvidia_client import NvidiaNimClient
from src.module1_cti.pipeline import HANDOFF_STAGE, run_module1
from src.module2_rules.pipeline import run_module2
from src.module3_export.pipeline import run_export
from src.persistence.db import Database
from src.persistence.jobs import LeasedJobTracker, LeaseLostError
from src.workers.claim import claim_next_export, claim_next_job, recover_expired_leases

logger = get_logger(__name__)

LEASE_RECOVERY_INTERVAL_SEC = 60
CLAIM_POLL_INTERVAL_SEC = 2

LLMFactory = Callable[[Settings], LLMClient]


REVIEW_STAGE = ("READY_FOR_REVIEW", "module3_review", 90)


def process_job(db: Database, settings: Settings, job: dict[str, Any], llm: LLMClient) -> str:
    """Run Module 1 and, when it hands off in GENERATING_RULES, Module 2.

    A cached snapshot for the same report hash and model is copied onto the job
    and the provider is not called.
    """
    cached = lookup_llm_cache(db, settings, job)
    if cached is not None:
        tracker = LeasedJobTracker(
            db, job["id"], job["worker_id"], ("INGESTING", "module1_ingestion", 15)
        )
        try:
            restore_llm_cache(db, settings, job, cached)
            tracker.advance(*REVIEW_STAGE, final=True)
        except LeaseLostError:
            logger.warning("LLM cache restore aborted job_id=%s: lease lost", job["id"])
            return "INTERRUPTED"
        except Exception:
            logger.exception("LLM cache restore failed job_id=%s", job["id"])
            tracker.fail("No se pudo reutilizar la caché local del LLM.")
            return "FAILED"
        logger.info("LLM cache hit job_id=%s", job["id"])
        return REVIEW_STAGE[0]

    status = run_module1(db, settings, job, llm)
    if status == HANDOFF_STAGE[0]:
        status = run_module2(db, settings, job, llm)
    if status == REVIEW_STAGE[0]:
        store_llm_cache(db, settings, job)
    return status


class WorkerManager:
    """Tracks active worker tasks and exposes active_workers for /health."""

    def __init__(
        self,
        db: Database,
        settings: Settings,
        llm_factory: LLMFactory | None = None,
    ) -> None:
        self._db = db
        self._settings = settings
        self._llm_factory: LLMFactory = llm_factory or NvidiaNimClient
        self._tasks: list[asyncio.Task[Any]] = []
        self._stop = asyncio.Event()
        self._active_ids: set[str] = set()
        self._lock = asyncio.Lock()

    @property
    def active_workers(self) -> int:
        return len(self._active_ids)

    async def start(self) -> None:
        """Spawn MAX_WORKERS claim loops + periodic lease recovery."""
        self._stop.clear()
        for i in range(self._settings.max_workers):
            worker_id = f"worker-{i}-{uuid.uuid4().hex[:8]}"
            task = asyncio.create_task(
                self._worker_loop(worker_id),
                name=worker_id,
            )
            self._tasks.append(task)
        recovery = asyncio.create_task(
            self._lease_recovery_loop(),
            name="lease-recovery",
        )
        self._tasks.append(recovery)
        logger.info(
            "WorkerManager started max_workers=%d lease_timeout=%ds",
            self._settings.max_workers,
            self._settings.worker_lease_timeout_sec,
        )

    async def stop(self) -> None:
        self._stop.set()
        for task in self._tasks:
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        async with self._lock:
            self._active_ids.clear()
        logger.info("WorkerManager stopped")

    async def _worker_loop(self, worker_id: str) -> None:
        async with self._lock:
            self._active_ids.add(worker_id)
        try:
            while not self._stop.is_set():
                try:
                    job = await asyncio.to_thread(claim_next_job, self._db, worker_id)
                    if job is not None:
                        final_status = await asyncio.to_thread(
                            process_job,
                            self._db,
                            self._settings,
                            job,
                            self._llm_factory(self._settings),
                        )
                        logger.info(
                            "Worker %s finished job_id=%s status=%s",
                            worker_id,
                            job["id"],
                            final_status,
                        )
                        continue
                    artifact = await asyncio.to_thread(claim_next_export, self._db, worker_id)
                    if artifact is not None:
                        export_status = await asyncio.to_thread(
                            run_export, self._db, self._settings, artifact
                        )
                        logger.info(
                            "Worker %s finished export_id=%s status=%s",
                            worker_id,
                            artifact["id"],
                            export_status,
                        )
                        continue
                    await asyncio.sleep(CLAIM_POLL_INTERVAL_SEC)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("Worker loop error worker_id=%s", worker_id)
                    await asyncio.sleep(CLAIM_POLL_INTERVAL_SEC)
        finally:
            async with self._lock:
                self._active_ids.discard(worker_id)

    async def _lease_recovery_loop(self) -> None:
        # Run once at startup (Doc D §5.1).
        try:
            await asyncio.to_thread(recover_expired_leases, self._db, self._settings)
        except Exception:
            logger.exception("Initial lease recovery failed")

        while not self._stop.is_set():
            try:
                await asyncio.sleep(LEASE_RECOVERY_INTERVAL_SEC)
                if self._stop.is_set():
                    break
                await asyncio.to_thread(
                    recover_expired_leases, self._db, self._settings
                )
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Periodic lease recovery failed")
