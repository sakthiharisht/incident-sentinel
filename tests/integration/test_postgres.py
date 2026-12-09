"""PostgreSQL + pgvector: hybrid search in SQL, the Postgres checkpointer, and the audit trigger.

Runs when SENTINEL_TEST_PG_DSN points at a Postgres with the pgvector extension available
(CI provides one as a service container; locally: `docker compose up -d postgres`).
"""

from __future__ import annotations

import asyncio
import os
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from psycopg_pool import AsyncConnectionPool
from sqlalchemy.exc import DBAPIError

from api.container import Container, open_container
from core.schemas import ApprovalDecision, RunStatus
from core.store import OperationalStore
from llm.mock_provider import MockProvider
from retrieval.corpus import DocKind, load_documents
from retrieval.embeddings import HashingEmbedder
from retrieval.store import HybridRetriever, PgVectorHybridIndex
from tests.helpers import make_settings

DSN = os.environ.get("SENTINEL_TEST_PG_DSN")
pytestmark = [
    pytest.mark.postgres,
    pytest.mark.skipif(not DSN, reason="SENTINEL_TEST_PG_DSN not set"),
]
Loader = Callable[[Container, str], Any]


@pytest.mark.anyio
async def test_pgvector_hybrid_search_matches_expectations(seed_dir: Path) -> None:
    assert DSN is not None
    embedder = HashingEmbedder(384)
    async with AsyncConnectionPool(DSN, min_size=1, max_size=2, open=False) as pool:
        await pool.open(wait=True)
        index = PgVectorHybridIndex(pool, embedder)
        await index.init_schema()
        await index.upsert(load_documents(seed_dir))
        assert await index.count() >= 40
        retriever = HybridRetriever(index, embedder, dense_weight=0.5)

        lexical = await index.lexical("QueuePool limit reached", kind=DocKind.RUNBOOK, limit=5)
        assert lexical[0] == "RB-101"
        expectations = {
            "x509 certificate has expired current time is after notafter cert-manager": "RB-301",
            "consumer group rebalancing max.poll.interval.ms commitfailedexception": "RB-702",
            "lookup on 10.96.0.10:53 no such host coredns": "RB-601",
            "cannot execute insert in a read-only transaction failover": "RB-102",
        }
        for query, expected in expectations.items():
            hits = await retriever.search(query, kind=DocKind.RUNBOOK, k=3)
            assert expected in [h.document.id for h in hits], query
        incidents = await retriever.search(
            "Error deserializing key/value at offset", kind=DocKind.INCIDENT, k=3
        )
        assert incidents[0].document.id == "INC-2279"


@pytest.mark.anyio
async def test_audit_log_is_append_only_at_the_database_level() -> None:
    assert DSN is not None
    store = OperationalStore.from_url(DSN)
    await store.init()
    try:
        run_id = f"run-{uuid.uuid4().hex[:8]}"
        await store.append_audit(
            actor="human:alice", action="approval_granted", outcome="recorded", run_id=run_id
        )
        assert (await store.verify_audit_chain()).valid
        with pytest.raises(DBAPIError, match="append-only"):
            async with store.engine.begin() as conn:
                await conn.exec_driver_sql("UPDATE audit_log SET outcome = 'tampered'")
        with pytest.raises(DBAPIError, match="append-only"):
            async with store.engine.begin() as conn:
                await conn.exec_driver_sql("DELETE FROM audit_log")
    finally:
        await store.close()


@pytest.mark.anyio
async def test_full_run_on_postgres_checkpointer_and_pgvector(case_loader: Loader) -> None:
    assert DSN is not None
    settings = make_settings(
        database_url=DSN,
        checkpoint_url=DSN,
        retrieval_backend="pgvector",
        pg_dsn=DSN,
    )
    async with open_container(settings, mock=MockProvider()) as container:
        incident = await case_loader(container, "GC-014")
        # The database outlives test runs and incidents are de-duplicated by id: use a fresh one.
        incident = incident.model_copy(update={"id": f"{incident.id}-{uuid.uuid4().hex[:8]}"})
        view = await container.service.start(incident)
        assert view.status is RunStatus.AWAITING_APPROVAL
        assert view.diagnosis is not None and view.diagnosis.root_cause_category == "db_primary_failover"
        done = await container.service.decide(view.run_id, ApprovalDecision(approve=True), approver="alice")
        assert done.status is RunStatus.COMPLETED
        assert (await container.store.verify_audit_chain()).valid


@pytest.mark.anyio
async def test_skip_locked_gives_each_job_to_exactly_one_replica() -> None:
    assert DSN is not None
    replicas = [OperationalStore.from_url(DSN) for _ in range(4)]
    await replicas[0].init()
    prefix = f"run-q-{uuid.uuid4().hex[:6]}"
    ours = {f"{prefix}-{i}" for i in range(12)}
    for run_id in sorted(ours):
        await replicas[0].enqueue_job(run_id=run_id, incident={"id": run_id})
    claimed: list[str] = []

    async def drain(store: OperationalStore, name: str) -> None:
        while (job := await store.claim_job(worker_id=name)) is not None:
            claimed.append(job.run_id)
            await asyncio.sleep(0)  # yield so replicas interleave
            await store.finish_job(job.id, status="done")

    try:
        await asyncio.gather(*(drain(store, f"replica-{i}") for i, store in enumerate(replicas)))
    finally:
        for store in replicas:
            await store.close()
    mine = [run_id for run_id in claimed if run_id.startswith(prefix)]
    assert sorted(mine) == sorted(ours)  # every job processed, none twice


@pytest.mark.anyio
async def test_advisory_run_lock_serialises_replicas() -> None:
    assert DSN is not None
    first, second = OperationalStore.from_url(DSN), OperationalStore.from_url(DSN)
    run_id = f"run-lock-{uuid.uuid4().hex[:6]}"
    order: list[str] = []
    try:
        async with first.run_lock(run_id):
            async with second.try_run_lock(run_id) as acquired:
                assert not acquired
            waiter = asyncio.create_task(_take(second, run_id, order))
            await asyncio.sleep(0.3)
            order.append("first releases")
        await waiter
        assert order == ["first releases", "second acquired"]
    finally:
        await first.close()
        await second.close()


async def _take(store: OperationalStore, run_id: str, order: list[str]) -> None:
    async with store.run_lock(run_id):
        order.append("second acquired")


@pytest.mark.anyio
async def test_audit_log_cannot_be_truncated() -> None:
    assert DSN is not None
    store = OperationalStore.from_url(DSN)
    await store.init()
    try:
        with pytest.raises(DBAPIError, match="append-only"):
            async with store.engine.begin() as conn:
                await conn.exec_driver_sql("TRUNCATE audit_log")
    finally:
        await store.close()
