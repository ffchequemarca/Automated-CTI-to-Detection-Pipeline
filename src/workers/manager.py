"""In-process background worker manager (MAX_WORKERS, lease recovery loop)."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

from src.core.config import Settings
from src.core.logging import get_logger
from src.persistence.db import Database
from src.workers.claim import claim_next_job, recover_expired_leases

logger = get_logger(__name__)

# Sprint 1: workers claim jobs but do not run Module 1/2 yet (Sprints 2–3).
# Claimed jobs remain INGESTING under lease until Module 1 is implemented
# or the lease expires → INTERRUPTED.
LEASE_RECOVERY_INTERVAL_SEC = 60
CLAIM_POLL_INTERVAL_SEC = 2


class WorkerManager:
    """Tracks active worker tasks and exposes active_workers for /health."""

    def __init__(self, db: Database, settings: Settings) -> None:
        self._db = db
        self._settings = settings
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
                    if job is None:
                        await asyncio.sleep(CLAIM_POLL_INTERVAL_SEC)
                        continue
                    # Sprint 1 stub: hold lease; Module 1 processing arrives in Sprint 2.
                    logger.info(
                        "Worker holding claimed job_id=%s (pipeline stub Sprint 1)",
                        job["id"],
                    )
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
