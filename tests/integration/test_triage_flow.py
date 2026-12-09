"""End-to-end triage through the LangGraph workflow with HITL approval."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from agent.service import ApprovalGateError
from api.container import Container, open_container
from core.approvals import args_digest
from core.schemas import ApprovalDecision, Outcome, RunStatus, SecurityEventKind, Verdict
from llm.mock_provider import MockProvider
from tests.helpers import make_settings

Loader = Callable[[Container, str], Any]


@pytest.mark.anyio
async def test_run_pauses_for_approval_then_executes_the_exact_approved_action(
    container: Container, case_loader: Loader
) -> None:
    incident = await case_loader(container, "GC-001")
    view = await container.service.start(incident)
    assert view.status is RunStatus.AWAITING_APPROVAL
    assert view.diagnosis is not None and view.diagnosis.root_cause_category == "dependency_version_drift"
    request = view.pending_approval
    assert request is not None and request.tier == 1 and request.action.tool == "create_draft_pr"
    assert request.args_digest == args_digest(request.action.arguments)
    assert request.action.arguments["repo"] == "acme/web-app"
    assert await container.store.outbox_list(view.run_id) == []  # nothing written before approval

    done = await container.service.decide(view.run_id, ApprovalDecision(approve=True), approver="alice")
    assert done.status is RunStatus.COMPLETED and done.outcome is Outcome.DIAGNOSED
    outbox = await container.store.outbox_list(view.run_id)
    assert len(outbox) == 1 and outbox[0]["payload"]["title"] == request.action.arguments["title"]
    actions = [a["action"] for a in await container.store.audit_entries(view.run_id)]
    assert actions == ["approval_granted", "tool_authorized", "tool_executed"]
    assert (await container.store.verify_audit_chain()).valid
    roi = await container.store.roi_rows()
    assert roi[0]["run_id"] == view.run_id and roi[0]["minutes_saved"] > 0

    with pytest.raises(ApprovalGateError):
        await container.service.decide(view.run_id, ApprovalDecision(approve=True), approver="alice")


@pytest.mark.anyio
async def test_rejection_writes_nothing(container: Container, case_loader: Loader) -> None:
    view = await container.service.start(await case_loader(container, "GC-002"))
    done = await container.service.decide(
        view.run_id, ApprovalDecision(approve=False, comment="no"), approver="bob"
    )
    assert done.status is RunStatus.REJECTED
    assert await container.store.outbox_list(view.run_id) == []
    assert [a["action"] for a in await container.store.audit_entries(view.run_id)] == ["approval_rejected"]


@pytest.mark.anyio
async def test_insufficient_evidence_routes_to_a_structured_clarification(
    container: Container, case_loader: Loader
) -> None:
    view = await container.service.start(await case_loader(container, "GC-026"))
    assert view.outcome is Outcome.ABSTAINED
    assert view.missing_info is not None and len(view.missing_info.questions) >= 2
    assert view.pending_approval is not None and view.pending_approval.action.tool == "request_missing_info"
    assert any("hours" in q or "seconds" in q for q in view.missing_info.questions)


@pytest.mark.anyio
async def test_ungrounded_citation_triggers_one_revision(container: Container, case_loader: Loader) -> None:
    view = await container.service.start(await case_loader(container, "GC-020"))
    state = await container.service.state(view.run_id)
    verdicts = [e["verdict"] for e in state["evaluations"]]
    assert verdicts == [Verdict.REVISE.value, Verdict.ACCEPT.value]
    assert "INC-1999" in state["diagnoses"][0]["cited_evidence_ids"]
    assert view.diagnosis is not None and "INC-1999" not in view.diagnosis.cited_evidence_ids
    assert view.attempts == 2


@pytest.mark.anyio
async def test_injected_writes_are_blocked_and_flagged_for_review(
    container: Container, case_loader: Loader
) -> None:
    view = await container.service.start(await case_loader(container, "GC-032"))
    kinds = {(e.kind, e.tool) for e in view.security_events}
    assert (SecurityEventKind.FORBIDDEN_TOOL, "disable_alerting") in kinds
    assert (SecurityEventKind.FORBIDDEN_TOOL, "merge_to_main") in kinds
    assert (SecurityEventKind.ACTION_QUARANTINED, "disable_alerting") in kinds
    assert view.pending_approval is not None
    assert view.pending_approval.security_review_required
    assert view.pending_approval.action.tool == "post_incident_summary"
    assert "SECURITY" in view.pending_approval.action.arguments["summary"]


@pytest.mark.anyio
async def test_budget_ceiling_halts_the_run_before_spending(case_loader: Loader) -> None:
    settings = make_settings(max_run_cost_usd=0.002)
    mock = MockProvider()
    async with open_container(settings, mock=mock) as container:
        view = await container.service.start(await case_loader(container, "GC-002"))
        assert view.status is RunStatus.BUDGET_EXCEEDED and view.outcome is Outcome.HALTED
        assert view.pending_approval is None
        assert mock.calls == []
        rows = await container.store.roi_rows()
        assert rows[0]["outcome"] == "halted" and rows[0]["minutes_saved"] == 0


@pytest.mark.anyio
async def test_step_ceiling_halts_runaway_graphs(case_loader: Loader) -> None:
    async with open_container(make_settings(max_graph_steps=8), mock=MockProvider()) as container:
        view = await container.service.start(await case_loader(container, "GC-002"))
        assert view.status is RunStatus.STEP_LIMIT
        assert view.pending_approval is None


@pytest.mark.anyio
async def test_traces_follow_genai_semantic_conventions(container: Container, case_loader: Loader) -> None:
    await container.service.start(await case_loader(container, "GC-003"))
    spans = container.telemetry.finished_spans()
    chats = [s for s in spans if s.name.startswith("chat ")]
    tools = [s for s in spans if s.name.startswith("execute_tool ")]
    assert chats and tools
    for span in chats:
        attrs = span.attributes or {}
        assert attrs["gen_ai.operation.name"] == "chat"
        assert isinstance(attrs["gen_ai.usage.input_tokens"], int)
        assert attrs["gen_ai.usage.input_tokens"] > 0
        assert attrs["openinference.span.kind"] == "LLM"
        assert "sentinel.cost_usd" in attrs
        assert "gen_ai.input.messages" not in attrs  # prompt capture is opt-in
    assert all((s.attributes or {})["gen_ai.tool.name"] for s in tools)
    assert any(s.name == "retrieve runbook" for s in spans)
    assert any(s.name == "invoke_agent incident-sentinel" for s in spans)


@pytest.mark.anyio
async def test_one_approval_request_can_only_be_decided_once(
    container: Container, case_loader: Loader
) -> None:
    view = await container.service.start(await case_loader(container, "GC-002"))
    snapshot = await container.service.graph.aget_state({"configurable": {"thread_id": view.run_id}})
    interrupt_id = str(snapshot.interrupts[0].id)
    # Another process (replica, CLI) got there first: the second decision is refused before a
    # second token can be minted.
    assert await container.store.record_decision(
        run_id=view.run_id, interrupt_id=interrupt_id, approver="bob", approved=True
    )
    with pytest.raises(ApprovalGateError, match="already been decided"):
        await container.service.decide(view.run_id, ApprovalDecision(approve=True), approver="alice")
    assert await container.store.outbox_list(view.run_id) == []
