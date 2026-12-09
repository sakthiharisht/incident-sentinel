"""Queue workers: claim durable triage jobs and run them.

Workers run inside the API process (``SENTINEL_RUN_WORKERS=true``, the default) or standalone with
``sentinel worker``, so ingestion and triage can scale independently. On PostgreSQL any number of
replicas share the queue: claims use ``FOR UPDATE SKIP LOCKED`` and every state change to a run
takes a per-run advisory lock.
"""

from __future__ import annotations

import asyncio
import logging
import os
import random
import socket

from agent.service import TriageService

log = logging.getLogger("incident_sentinel.worker")


class WorkerPool:
    def __init__(
        self,
        service: TriageService,
        *,
        concurrency: int,
        poll_interval_s: float,
        lease_s: int,
        reap_leases: bool = True,
    ) -> None:
        self._service = service
        self._concurrency = concurrency
        self._poll = poll_interval_s
        self._lease = lease_s
        self._reaper = reap_leases
        self._prefix = f"{socket.gethostname()}-{os.getpid()}"

    async def run(self) -> None:
        """Run until cancelled."""
        async with asyncio.TaskGroup() as group:
            for i in range(self._concurrency):
                group.create_task(self._work(f"{self._prefix}-{i}"))
            if self._reaper:
                group.create_task(self._reap())

    async def drain(self) -> int:
        """Process jobs until the queue is empty (tests and one-shot CLI use)."""
        processed = 0
        while await self._service.process_next_job(f"{self._prefix}-drain") is not None:
            processed += 1
        return processed

    async def _work(self, worker_id: str) -> None:
        while True:
            try:
                run_id = await self._service.process_next_job(worker_id)
            except Exception:
                log.exception("worker %s: unexpected error while claiming a job", worker_id)
                run_id = None
            if run_id is None:
                await asyncio.sleep(self._poll * (1 + random.random()))  # noqa: S311 - jitter

    async def _reap(self) -> None:
        while True:
            await asyncio.sleep(max(1.0, self._lease / 2))
            try:
                requeued = await self._service.requeue_stale_jobs()
            except Exception:
                log.exception("lease reaper failed")
                continue
            if requeued:
                log.warning("re-queued %d job(s) whose worker stopped renewing its lease", requeued)
