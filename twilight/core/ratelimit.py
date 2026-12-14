"""Global asynchronous token bucket used by every outbound network request.

A single bucket instance is shared per pipeline run, guaranteeing that DNS
(brute-force label fan-out), HTTP probes and TLS handshakes cannot exceed the
operator-configured politeness budget.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field


@dataclass
class TokenBucket:
    """A cooperative token bucket.

    ``rate`` is measured in tokens per second and ``capacity`` bounds bursts.
    The implementation refills lazily from a monotonic clock, so no background
    task is required.
    """

    rate: float
    capacity: float | None = None
    _tokens: float = field(init=False, default=0.0)
    _updated_at: float = field(init=False, default_factory=time.monotonic)
    _lock: asyncio.Lock = field(init=False, default_factory=asyncio.Lock)

    def __post_init__(self) -> None:
        if self.rate <= 0:
            raise ValueError("rate must be positive")
        if self.capacity is None:
            self.capacity = max(1.0, float(self.rate))
        if self.capacity <= 0:
            raise ValueError("capacity must be positive")
        self._tokens = float(self.capacity)

    @property
    def tokens(self) -> float:
        return self._tokens

    def _refill_locked(self) -> None:
        now = time.monotonic()
        elapsed = now - self._updated_at
        if elapsed > 0:
            self._tokens = min(float(self.capacity), self._tokens + elapsed * self.rate)
            self._updated_at = now

    async def acquire(self, tokens: float = 1.0) -> None:
        if tokens <= 0:
            return
        if tokens > float(self.capacity):
            raise ValueError("requested tokens exceed bucket capacity")
        while True:
            async with self._lock:
                self._refill_locked()
                if self._tokens >= tokens:
                    self._tokens -= tokens
                    return
                missing = tokens - self._tokens
                wait_for = missing / self.rate
            # Sleep outside the lock so other waiters can make progress.
            await asyncio.sleep(max(wait_for, 0.001))

    async def __aenter__(self) -> TokenBucket:
        await self.acquire()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        return None


class NullRateLimiter:
    """No-op limiter for tests and offline/dry runs."""

    async def acquire(self, _tokens: float = 1.0) -> None:
        return None
