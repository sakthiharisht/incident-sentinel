"""Durable work queue: de-duplication, worker processing, crash/lease recovery, bounded retries."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

import pytest

from agent.service import MAX_JOB_ATTEMPTS
from agent.worker import WorkerPool
from api.container import Container, open_container
from core.schemas import RunStatus
from llm.gateway import ModelGateway
from llm.mock_provider import MockProvider
from llm.prompts import PromptTask
from tests.helpers import make_settings

Loader = Callable[[Container, str], Any]


def _pool(container: Container) -> WorkerPool:
    return WorkerPool(container.service, concurrency=1, poll_interval_s=0.01, lease_s=60)


def _crash_on_diagnose(gateway: ModelGateway, times: int) -> dict[str, int]:
    original = gateway.structured
    counter = {"crashes": 0}

    async def structured(**kwargs: Any) -> Any:
        if kwargs["task"] is PromptTask.DIAGNOSE and counter["crashes"] < times:
            counter["crashes"] += 1
            raise RuntimeError("worker process died mid-generation")
        return await original(**kwargs)

    object.__setattr__(gateway, "structured", structured)
    return counter


@pytest.mark.anyio
async def test_enqueue_deduplicates_and_workers_process_the_queue(
    container: Container, case_loader: Loader
) -> None:
    incident = await case_loader(container, "GC-007")
    run_id, created = await container.service.enqueue(incident)
    again, created_again = await container.service.enqueue(incident)
    assert created and not created_again and again == run_id

    queued = await container.service.get(run_id)
    assert queued.status is RunStatus.QUEUED and queued.incident.id == incident.id

    assert await _pool(container).drain() == 1
    view = await container.service.get(run_id)
    assert view.status is RunStatus.AWAITING_APPROVAL
    assert view.diagnosis is not None and view.diagnosis.root_cause_category == "dns_resolution_failure"
    assert (await container.store.get_job(run_id) or {})["status"] == "done"


@pytest.mark.anyio
async def test_a_failed_attempt_is_retried_and_resumes_from_its_checkpoint(case_loader: Loader) -> None:
    mock = MockProvider()
    async with open_container(make_settings(), mock=mock) as container:
        _crash_on_diagnose(container.gateway, times=1)
        run_id, _ = await container.service.enqueue(await case_loader(container, "GC-005"))

        assert await container.service.process_next_job("w1") == run_id  # attempt 1 dies
        job = await container.store.get_job(run_id)
        assert job is not None and job["status"] == "queued" and "died" in job["last_error"]
        assert mock.calls == ["fast", "fast"]  # extraction + planning were checkpointed

        assert await container.service.process_next_job("w2") == run_id  # attempt 2 resumes
        assert mock.calls == ["fast", "fast", "strong", "fast"]  # nothing before generate re-ran
        assert (await container.service.get(run_id)).status is RunStatus.AWAITING_APPROVAL


@pytest.mark.anyio
async def test_jobs_give_up_after_the_retry_budget(case_loader: Loader) -> None:
    async with open_container(make_settings(), mock=MockProvider()) as container:
        _crash_on_diagnose(container.gateway, times=MAX_JOB_ATTEMPTS)
        run_id, _ = await container.service.enqueue(await case_loader(container, "GC-005"))
        for _ in range(MAX_JOB_ATTEMPTS):
            await container.service.process_next_job("w")
        assert await container.service.process_next_job("w") is None  # nothing left to claim
        assert (await container.store.get_job(run_id) or {})["status"] == "failed"
        assert [r["status"] for r in await container.store.list_runs()] == [RunStatus.FAILED.value]


@pytest.mark.anyio
async def test_expired_leases_are_requeued(container: Container, case_loader: Loader) -> None:
    run_id, _ = await container.service.enqueue(await case_loader(container, "GC-008"))
    claimed = await container.store.claim_job(worker_id="dead-worker")
    assert claimed is not None and claimed.run_id == run_id
    assert await container.service.process_next_job("w") is None  # it is leased to the dead worker
    assert await container.store.requeue_stale_jobs(lease_s=0) == 1
    assert await container.service.process_next_job("w") == run_id
    assert (await container.service.get(run_id)).status is RunStatus.AWAITING_APPROVAL


@pytest.mark.anyio
async def test_startup_recovery_skips_runs_held_by_another_process(container: Container) -> None:
    await container.store.upsert_run(run_id="run-held", incident_id="i-held", status=RunStatus.RUNNING)
    async with container.store.run_lock("run-held"):
        async with container.store.try_run_lock("run-held") as acquired:
            assert not acquired
        assert await container.service.recover_incomplete() == []


@pytest.mark.anyio
async def test_worker_pool_runs_until_cancelled(container: Container, case_loader: Loader) -> None:
    run_id, _ = await container.service.enqueue(await case_loader(container, "GC-003"))
    task = asyncio.create_task(_pool(container).run())
    try:
        for _ in range(200):
            if (await container.service.get(run_id)).status is RunStatus.AWAITING_APPROVAL:
                break
            await asyncio.sleep(0.02)
        assert (await container.service.get(run_id)).status is RunStatus.AWAITING_APPROVAL
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
