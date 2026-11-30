"""In-process job event bus for SSE subscribers (HU-13B).

Workers publish from their thread. The API task fans the event out to the
queues of whoever is listening to that job. With no listeners the event is
dropped. Payloads never carry report text; ``job_error`` reuses the already
sanitized ``error_message``.
"""

from __future__ import annotations

import asyncio
import json
import threading
from datetime import datetime, timezone
from typing import Any

TERMINAL_EVENTS: frozenset[str] = frozenset({"review_ready", "export_ready", "job_error"})
PING_INTERVAL_SEC = 15


def event_name(status: str) -> str:
    """Map a JobStatus to the SseEvent name (Doc D §5.2)."""
    if status in ("FAILED", "INTERRUPTED"):
        return "job_error"
    if status == "READY_FOR_REVIEW":
        return "review_ready"
    if status == "COMPLETED":
        return "export_ready"
    return "stage_update"


def build_event(
    *,
    job_id: str,
    status: str,
    stage: str,
    progress_pct: int,
    message: str | None = None,
) -> dict[str, Any]:
    """One SseEvent. ``message`` is set only for an already-safe error string."""
    return {
        "event": event_name(status),
        "data": {
            "job_id": job_id,
            "status": status,
            "stage": stage,
            "progress_pct": int(progress_pct),
            "message": message,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
    }


def format_sse(event: dict[str, Any]) -> str:
    """Wire format consumed by the browser's EventSource."""
    payload = json.dumps(event["data"], ensure_ascii=False, separators=(",", ":"))
    return f"event: {event['event']}\ndata: {payload}\n\n"


class JobEventBus:
    """Fan-out from worker threads to the asyncio loop that serves SSE."""

    def __init__(self) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._subs: dict[str, list[asyncio.Queue[dict[str, Any]]]] = {}
        self._lock = threading.Lock()

    def bind(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def subscribe(self, job_id: str) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        with self._lock:
            self._subs.setdefault(job_id, []).append(queue)
        return queue

    def unsubscribe(self, job_id: str, queue: asyncio.Queue[dict[str, Any]]) -> None:
        with self._lock:
            listeners = self._subs.get(job_id)
            if not listeners:
                return
            if queue in listeners:
                listeners.remove(queue)
            if not listeners:
                self._subs.pop(job_id, None)

    def publish(self, event: dict[str, Any]) -> None:
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        job_id = str(event["data"]["job_id"])
        loop.call_soon_threadsafe(self._fanout, job_id, event)

    def _fanout(self, job_id: str, event: dict[str, Any]) -> None:
        with self._lock:
            listeners = list(self._subs.get(job_id, ()))
        for queue in listeners:
            queue.put_nowait(event)


bus = JobEventBus()


def publish_job_state(
    *,
    job_id: str,
    status: str,
    stage: str,
    progress_pct: int,
    message: str | None = None,
) -> None:
    """Publish one transition. No-op until the app has bound the event loop."""
    safe = message if event_name(status) == "job_error" else None
    bus.publish(build_event(
        job_id=job_id, status=status, stage=stage, progress_pct=progress_pct, message=safe,
    ))
