from __future__ import annotations

import pytest

from api.ratelimit import TokenBucketLimiter, retry_after_header


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_bucket_allows_a_burst_then_refills_at_the_configured_rate() -> None:
    clock = Clock()
    limiter = TokenBucketLimiter(per_minute=60, burst=3, clock=clock)
    assert [limiter.check("a") for _ in range(3)] == [None, None, None]
    wait = limiter.check("a")
    assert wait == pytest.approx(1.0)
    assert limiter.check("b") is None  # buckets are per client
    clock.now += 1.0
    assert limiter.check("a") is None
    assert limiter.check("a") is not None


def test_disabled_limiter_never_throttles() -> None:
    limiter = TokenBucketLimiter(per_minute=0)
    assert not limiter.enabled
    assert all(limiter.check("a") is None for _ in range(1000))


def test_memory_is_bounded() -> None:
    limiter = TokenBucketLimiter(per_minute=60, max_clients=10)
    for i in range(100):
        limiter.check(f"client-{i}")
    assert len(limiter._buckets) == 10


def test_retry_after_rounds_up_to_whole_seconds() -> None:
    assert retry_after_header(0.2) == {"Retry-After": "1"}
    assert retry_after_header(2.01) == {"Retry-After": "3"}
