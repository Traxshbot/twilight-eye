"""Typed, in-process event bus for the scan pipeline.

The pipeline publishes lifecycle events for CLI progress rendering, API status
updates and structured logging.  Handlers may be synchronous or asynchronous;
exceptions inside handlers are isolated so telemetry can never break a scan.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any

logger = logging.getLogger(__name__)


class Stage(str, Enum):
    RECON = "recon"
    DNS = "dns"
    PROBE = "probe"
    FINGERPRINT = "fingerprint"
    POSTURE = "posture"
    INTEL = "intel"
    AI = "ai"


class EventType(str, Enum):
    SCAN_STARTED = "scan.started"
    STAGE_STARTED = "stage.started"
    STAGE_PROGRESS = "stage.progress"
    STAGE_COMPLETED = "stage.completed"
    STAGE_FAILED = "stage.failed"
    SCAN_COMPLETED = "scan.completed"
    SCAN_FAILED = "scan.failed"


@dataclass(slots=True)
class PipelineEvent:
    type: EventType
    scan_id: str
    stage: Stage | None = None
    message: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.utcnow)

    def as_dict(self) -> dict[str, Any]:
        return {
            "type": self.type.value,
            "scan_id": self.scan_id,
            "stage": self.stage.value if self.stage else None,
            "message": self.message,
            "data": self.data,
            "timestamp": self.timestamp.isoformat(timespec="seconds") + "Z",
        }


EventHandler = Callable[[PipelineEvent], Awaitable[None] | None]
Subscriber = Callable[[PipelineEvent], None]


class EventBus:
    """Minimal fan-out bus with an in-memory ring buffer for diagnostics."""

    def __init__(self, history_size: int = 200) -> None:
        self._handlers: list[EventHandler] = []
        self._history: deque[PipelineEvent] = deque(maxlen=history_size)

    def subscribe(self, handler: EventHandler) -> None:
        if handler not in self._handlers:
            self._handlers.append(handler)

    def unsubscribe(self, handler: EventHandler) -> None:
        if handler in self._handlers:
            self._handlers.remove(handler)

    @property
    def history(self) -> list[PipelineEvent]:
        return list(self._history)

    async def publish(self, event: PipelineEvent) -> None:
        self._history.append(event)
        for handler in tuple(self._handlers):
            try:
                result = handler(event)
                if inspect.isawaitable(result):
                    await result
            except Exception:  # noqa: BLE001 - telemetry must never break a scan
                logger.exception("event handler failed for %s", event.type.value)


class CallbackSubscriber:
    """Adapt a plain callback (e.g. Rich progress) to an event handler."""

    def __init__(self, callback: Subscriber) -> None:
        self._callback = callback

    def __call__(self, event: PipelineEvent) -> None:
        self._callback(event)


async def collect_until_complete(bus: EventBus, scan_coro: Awaitable[Any]) -> Any:
    """Small helper for tests: await a pipeline and return its result."""

    return await scan_coro


def wait_for_event(
    bus: EventBus,
    event_type: EventType,
    timeout: float = 10.0,
) -> asyncio.Future[PipelineEvent]:
    """Create a future resolved by the first matching event.

    Useful for integration tests that drive the pipeline from a background task.
    """

    loop = asyncio.get_running_loop()
    future: asyncio.Future[PipelineEvent] = loop.create_future()

    def _handler(event: PipelineEvent) -> None:
        if event.type == event_type and not future.done():
            future.set_result(event)

    bus.subscribe(_handler)

    async def _cleanup() -> None:
        try:
            await asyncio.wait_for(future, timeout=timeout)
        finally:
            bus.unsubscribe(_handler)

    _cleanup_task = asyncio.ensure_future(_cleanup())
    _cleanup_task.add_done_callback(lambda task: task.exception() if not task.cancelled() else None)
    return future
