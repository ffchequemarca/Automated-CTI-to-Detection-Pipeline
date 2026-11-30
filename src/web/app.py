"""FastAPI application factory with lifespan (workers + retention_purge_loop)."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from src.core.config import Settings, get_settings
from src.core.logging import configure_logging, get_logger
from src.core.security import SecurityHeadersMiddleware
from src.events import bus
from src.persistence.db import Database, init_database
from src.persistence.jobs import purge_expired_jobs
from src.persistence.volumes import ensure_data_dirs
from src.web.routes import cti, exports, health, jobs, rules
from src.web.ui import routes as ui_routes
from src.web.ui.routes import STATIC_DIR
from src.workers.manager import LLMFactory, WorkerManager

logger = get_logger(__name__)

RETENTION_INTERVAL_SEC = 86_400  # 24 h (QA-51)


async def _retention_purge_loop(db: Database, settings: Settings) -> None:
    """In-process daily retention purge (Doc D §4.2 / QA-51)."""
    try:
        purged = await asyncio.to_thread(purge_expired_jobs, db, settings)
        logger.info("Retention purge on startup removed %d job(s)", purged)
    except Exception:
        logger.exception("Retention purge on startup failed")

    while True:
        try:
            await asyncio.sleep(RETENTION_INTERVAL_SEC)
            purged = await asyncio.to_thread(purge_expired_jobs, db, settings)
            if purged:
                logger.info("Scheduled retention purge removed %d job(s)", purged)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Scheduled retention purge failed")


def create_app(
    settings: Settings | None = None,
    *,
    enable_workers: bool = True,
    llm_factory: LLMFactory | None = None,
) -> FastAPI:
    """
    Build the FastAPI app.

    ``enable_workers=False`` is used by unit tests that only need the HTTP surface;
    ``llm_factory`` overrides the default NVIDIA client used by workers.
    """
    settings = settings or get_settings()
    configure_logging(settings)
    ensure_data_dirs(settings)
    db = init_database(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI    ) -> AsyncIterator[None]:
        bus.bind(asyncio.get_running_loop())
        workers: WorkerManager | None = None
        retention_task: asyncio.Task[Any] | None = None

        if enable_workers:
            workers = WorkerManager(app.state.db, app.state.settings, llm_factory)
            await workers.start()
            app.state.workers = workers

        retention_task = asyncio.create_task(
            _retention_purge_loop(app.state.db, app.state.settings),
            name="retention-purge",
        )
        app.state.retention_task = retention_task

        logger.info(
            "App started bind=%s:%s llm_mode=%s",
            app.state.settings.app_host,
            app.state.settings.app_port,
            app.state.settings.llm_mode,
        )
        try:
            yield
        finally:
            if retention_task is not None:
                retention_task.cancel()
                try:
                    await retention_task
                except asyncio.CancelledError:
                    pass
            if workers is not None:
                await workers.stop()
            app.state.db.close()
            logger.info("App shutdown complete")

    app = FastAPI(
        title="Automated CTI-to-Detection Pipeline",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.db = db
    app.state.workers = None
    app.state.retention_task = None

    app.add_middleware(SecurityHeadersMiddleware, settings=settings)
    app.include_router(health.router, prefix="/api/v1")
    app.include_router(jobs.router, prefix="/api/v1")
    app.include_router(cti.router, prefix="/api/v1")
    app.include_router(rules.router, prefix="/api/v1")
    app.include_router(exports.router, prefix="/api/v1")
    app.include_router(ui_routes.router)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    return app
