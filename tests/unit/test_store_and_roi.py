from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text

from core.schemas import (
    DeployRecord,
    Incident,
    IncidentSource,
    Outcome,
    RunStatus,
    SecurityEvent,
    SecurityEventKind,
    Usage,
)
from core.store import OperationalStore
from observability.roi import compute_roi


@pytest.fixture
async def store() -> AsyncIterator[OperationalStore]:
    built = OperationalStore.from_url("sqlite+aiosqlite:///:memory:")
    await built.init()
    yield built
    await built.close()


@pytest.mark.anyio
async def test_audit_log_is_hash_chained_and_detects_tampering(store: OperationalStore) -> None:
    first = await store.append_audit(
        actor="human:alice", action="approval_granted", outcome="recorded", run_id="r1"
    )
    second = await store.append_audit(
        actor="human:alice", action="tool_executed", outcome="executed", run_id="r1"
    )
    assert second.prev_hash == first.entry_hash
    assert (await store.verify_audit_chain()).valid

    async with store.engine.begin() as conn:
        await conn.execute(text("UPDATE audit_log SET outcome = 'rejected' WHERE seq = 1"))
    verdict = await store.verify_audit_chain()
    assert not verdict.valid and verdict.first_bad_seq == 1


@pytest.mark.anyio
async def test_deleting_an_audit_entry_breaks_the_chain(store: OperationalStore) -> None:
    for i in range(3):
        await store.append_audit(actor="system", action="tool_executed", outcome="executed", run_id=f"r{i}")
    async with store.engine.begin() as conn:
        await conn.execute(text("DELETE FROM audit_log WHERE seq = 2"))
    assert (await store.verify_audit_chain()).first_bad_seq == 3


@pytest.mark.anyio
async def test_nonces_are_single_use(store: OperationalStore) -> None:
    assert await store.consume_nonce(jti="j1", run_id="r", tool="post_incident_summary")
    assert not await store.consume_nonce(jti="j1", run_id="r", tool="post_incident_summary")


@pytest.mark.anyio
async def test_recent_deploys_respects_service_and_window(store: OperationalStore) -> None:
    end = datetime(2026, 11, 3, 18, 0, tzinfo=UTC)
    await store.add_deploys(
        [
            DeployRecord(id="d1", service="checkout", version="1", deployed_at=end - timedelta(hours=2)),
            DeployRecord(id="d2", service="checkout", version="2", deployed_at=end - timedelta(hours=30)),
            DeployRecord(id="d3", service="cart", version="3", deployed_at=end - timedelta(hours=1)),
        ]
    )
    found = await store.recent_deploys(service="checkout", since=end - timedelta(hours=24), until=end)
    assert [d.id for d in found] == ["d1"]
    assert found[0].deployed_at.tzinfo is not None


@pytest.mark.anyio
async def test_security_events_round_trip(store: OperationalStore) -> None:
    await store.record_security_event(
        SecurityEvent(
            kind=SecurityEventKind.FORBIDDEN_TOOL,
            tool="merge_to_main",
            run_id="r",
            source="mcp_server",
            detail="d",
        )
    )
    events = await store.list_security_events("r")
    assert [(e.kind, e.tool) for e in events] == [(SecurityEventKind.FORBIDDEN_TOOL, "merge_to_main")]
    assert await store.list_security_events("other") == []


def _incident(source: IncidentSource) -> Incident:
    return Incident(id="i", source=source, title="t")


def test_roi_credits_outcomes_and_subtracts_review_time() -> None:
    usage = Usage(input_tokens=8_000, output_tokens=400, cost_usd=0.02, calls=4)
    full = compute_roi(
        run_id="r",
        incident=_incident(IncidentSource.ALERT),
        category="disk_full",
        outcome=Outcome.DIAGNOSED,
        status=RunStatus.COMPLETED,
        action_executed=True,
        usage=usage,
        hourly_rate_usd=120,
        review_minutes=5,
    )
    assert full.minutes_saved == 40.0  # 45 baseline - 5 review
    assert full.value_usd == 80.0 and full.net_value_usd == pytest.approx(79.98)
    assert full.roi_multiple == 4000.0

    halted = compute_roi(
        run_id="r",
        incident=_incident(IncidentSource.TICKET),
        category=None,
        outcome=Outcome.HALTED,
        status=RunStatus.BUDGET_EXCEEDED,
        action_executed=False,
        usage=usage,
        hourly_rate_usd=120,
        review_minutes=5,
    )
    assert halted.minutes_saved == 0.0 and halted.net_value_usd == pytest.approx(-0.02)

    tiny = compute_roi(
        run_id="r",
        incident=_incident(IncidentSource.GITHUB_ACTIONS),
        category=None,
        outcome=Outcome.ABSTAINED,
        status=RunStatus.REJECTED,
        action_executed=False,
        usage=Usage(),
        hourly_rate_usd=120,
        review_minutes=5,
    )
    assert tiny.minutes_saved == 0.0  # 25 * 0.15 = 3.75 < 5 review minutes: never negative
    assert tiny.roi_multiple is None


@pytest.mark.anyio
async def test_roi_ledger_upserts_and_summarises(store: OperationalStore) -> None:
    entry = compute_roi(
        run_id="r",
        incident=_incident(IncidentSource.ALERT),
        category="x",
        outcome=Outcome.DIAGNOSED,
        status=RunStatus.COMPLETED,
        action_executed=True,
        usage=Usage(cost_usd=0.01),
        hourly_rate_usd=120,
        review_minutes=5,
    )
    await store.write_roi(entry)
    await store.write_roi(entry)  # idempotent per run
    summary = await store.roi_summary()
    assert summary["runs"] == 1 and summary["minutes_saved"] == 40.0
