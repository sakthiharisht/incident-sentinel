"""Per-client token-bucket rate limiting for ingestion endpoints.

This is per process: run the authoritative limit at the ingress (API gateway, load balancer, WAF).
This layer keeps one misbehaving sender from flooding the triage queue when that is misconfigured.
``request.client.host`` is the TCP peer; deploy behind a proxy that sets it correctly (uvicorn
``--proxy-headers`` with ``--forwarded-allow-ips``) rather than trusting client-supplied headers.
"""

from __future__ import annotations

import math
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass


@dataclass
class _Bucket:
    tokens: float
    updated: float


class TokenBucketLimiter:
    def __init__(
        self,
        *,
        per_minute: int,
        burst: int | None = None,
        max_clients: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._rate = per_minute / 60.0
        self._capacity = float(burst if burst is not None else max(1, per_minute))
        self._buckets: OrderedDict[str, _Bucket] = OrderedDict()
        self._max_clients = max_clients
        self._clock = clock

    @property
    def enabled(self) -> bool:
        return self._rate > 0

    def check(self, key: str) -> float | None:
        """Consume one token. Returns None if allowed, else seconds until the next token."""
        if not self.enabled:
            return None
        now = self._clock()
        bucket = self._buckets.get(key)
        if bucket is None:
            bucket = _Bucket(tokens=self._capacity, updated=now)
            self._buckets[key] = bucket
            if len(self._buckets) > self._max_clients:
                self._buckets.popitem(last=False)  # bounded memory: evict the least recently seen
        else:
            self._buckets.move_to_end(key)
        bucket.tokens = min(self._capacity, bucket.tokens + (now - bucket.updated) * self._rate)
        bucket.updated = now
        if bucket.tokens >= 1.0:
            bucket.tokens -= 1.0
            return None
        return (1.0 - bucket.tokens) / self._rate


def retry_after_header(seconds: float) -> dict[str, str]:
    return {"Retry-After": str(max(1, math.ceil(seconds)))}
