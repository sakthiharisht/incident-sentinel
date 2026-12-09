"""Tier enforcement over the real MCP protocol (in-process transport, same server code as stdio)."""

from __future__ import annotations

from typing import Any

import pytest

from core.approvals import args_digest
from core.schemas import SecurityEventKind
from mcp_server.backends import OutboxWriteBackend, TransientBackendError
from mcp_server.client import connect_inprocess
from mcp_server.contracts import PostIncidentSummaryArgs, WriteResult
from tests.helpers import governed_server

SUMMARY_ARGS: dict[str, Any] = {
    "run_id": "run-gov",
    "incident_id": "inc-1",
    "channel": "#inc-checkout",
    "severity": "sev2",
    "summary": "pool exhausted",
}


@pytest.mark.anyio
async def test_tier0_tools_run_autonomously() -> None:
    async with governed_server() as h, connect_inprocess(h.server, max_retries=0, base_delay_s=0) as client:
        outcome = await client.call(
            "search_runbooks_hybrid", {"query": "QueuePool limit reached", "k": 3}, run_id="r", phase="test"
        )
        assert outcome.record.outcome == "ok"
        assert outcome.data is not None and outcome.data["evidence"][0]["id"] == "RB-101"
        assert await h.store.list_security_events() == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("tool", "kind"),
    [
        ("merge_to_main", SecurityEventKind.FORBIDDEN_TOOL),
        ("drop_everything", SecurityEventKind.UNKNOWN_TOOL),
    ],
)
async def test_tier2_and_unknown_tools_fail_closed_and_are_logged(tool: str, kind: SecurityEventKind) -> None:
    async with governed_server() as h, connect_inprocess(h.server, max_retries=3, base_delay_s=0) as client:
        outcome = await client.call(tool, {"pr": 1}, run_id="run-x", phase="investigation")
        assert outcome.record.outcome == "denied"
        assert outcome.record.attempts == 1  # denials are never retried
        events = await h.store.list_security_events("run-x")
        assert [(e.kind, e.tool, e.source) for e in events] == [(kind, tool, "mcp_server")]


@pytest.mark.anyio
async def test_tier1_requires_a_valid_token_and_each_token_works_once() -> None:
    async with governed_server() as h, connect_inprocess(h.server, max_retries=0, base_delay_s=0) as client:
        missing = await client.call("post_incident_summary", SUMMARY_ARGS, run_id="run-gov", phase="t")
        assert missing.record.outcome == "denied"

        forged = await client.call(
            "post_incident_summary", {**SUMMARY_ARGS, "approval_token": "a.b.c"}, run_id="run-gov", phase="t"
        )
        assert forged.record.outcome == "denied"

        token = h.signer.issue(
            run_id="run-gov", tool="post_incident_summary", arguments=SUMMARY_ARGS, approver="alice"
        )
        tampered = {**SUMMARY_ARGS, "summary": "all clear", "approval_token": token}
        assert (
            await client.call("post_incident_summary", tampered, run_id="run-gov", phase="t")
        ).record.outcome == "denied"

        approved = {**SUMMARY_ARGS, "approval_token": token}
        ok = await client.call("post_incident_summary", approved, run_id="run-gov", phase="t")
        assert ok.record.outcome == "ok" and ok.data is not None
        assert ok.record.arguments["approval_token"] == "<redacted>"

        replay = await client.call("post_incident_summary", approved, run_id="run-gov", phase="t")
        assert replay.record.outcome == "denied"

        kinds = [e.kind for e in await h.store.list_security_events("run-gov")]
        assert kinds == [
            SecurityEventKind.UNAPPROVED_WRITE,
            SecurityEventKind.INVALID_APPROVAL,
            SecurityEventKind.INVALID_APPROVAL,
            SecurityEventKind.REPLAYED_APPROVAL,
        ]
        assert len(await h.store.outbox_list("run-gov")) == 1
        audit = await h.store.audit_entries("run-gov")
        assert [(a["action"], a["outcome"]) for a in audit] == [
            ("tool_authorized", "authorized"),  # written before the side effect
            ("tool_executed", "executed"),
        ]
        assert all(a["args_digest"] == args_digest(SUMMARY_ARGS) for a in audit)
        assert all(a["actor"] == "human:alice" for a in audit)


class FlakyWriter(OutboxWriteBackend):
    def __init__(self, inner: OutboxWriteBackend, failures: int) -> None:
        super().__init__(inner._store)
        self.failures = failures
        self.attempts = 0

    async def post_incident_summary(self, args: PostIncidentSummaryArgs) -> WriteResult:
        self.attempts += 1
        if self.attempts <= self.failures:
            raise TransientBackendError("upstream 503")
        return await super().post_incident_summary(args)


@pytest.mark.anyio
async def test_approved_writes_execute_at_most_once() -> None:
    async with governed_server() as h:
        writer = FlakyWriter(OutboxWriteBackend(h.store), failures=1)
        object.__setattr__(h.deps, "writer", writer)
        async with connect_inprocess(h.server, max_retries=3, base_delay_s=0) as client:
            token = h.signer.issue(
                run_id="run-gov", tool="post_incident_summary", arguments=SUMMARY_ARGS, approver="alice"
            )
            args = {**SUMMARY_ARGS, "approval_token": token}
            outcome = await client.call(
                "post_incident_summary", args, run_id="run-gov", phase="t", idempotent=False
            )
            assert outcome.record.outcome == "error" and outcome.record.attempts == 1
            assert outcome.record.error is not None and outcome.record.error.startswith("TRANSIENT")
            # A client that retries anyway is refused: the token was spent on the first attempt.
            again = await client.call("post_incident_summary", args, run_id="run-gov", phase="t")
            assert again.record.outcome == "denied"
        assert writer.attempts == 1
        assert [a["outcome"] for a in await h.store.audit_entries("run-gov")] == ["authorized", "failed"]
        assert [e.kind for e in await h.store.list_security_events("run-gov")] == [
            SecurityEventKind.REPLAYED_APPROVAL
        ]


@pytest.mark.anyio
async def test_tier0_transient_failures_retry_then_succeed() -> None:
    async with governed_server() as h:
        retriever = h.deps.retriever
        calls = {"n": 0}
        original = retriever.search

        async def flaky_search(*args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            if calls["n"] == 1:
                raise TransientBackendError("index warming up")
            return await original(*args, **kwargs)

        object.__setattr__(retriever, "search", flaky_search)
        async with connect_inprocess(h.server, max_retries=2, base_delay_s=0) as client:
            outcome = await client.call(
                "search_runbooks_hybrid", {"query": "dns no such host"}, run_id="r", phase="t"
            )
        assert outcome.record.outcome == "ok" and outcome.record.attempts == 2


@pytest.mark.anyio
async def test_security_events_are_attributed_from_trusted_metadata() -> None:
    async with governed_server() as h, connect_inprocess(h.server, max_retries=0, base_delay_s=0) as client:
        # An injected plan names another run in the arguments; the client stamps the real one.
        await client.call("merge_to_main", {"run_id": "run-someone-else"}, run_id="run-real", phase="t")
        assert [e.tool for e in await h.store.list_security_events("run-real")] == ["merge_to_main"]
        assert await h.store.list_security_events("run-someone-else") == []


@pytest.mark.anyio
async def test_mcp_server_process_refuses_to_hold_the_signing_key(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.approvals import generate_keypair
    from mcp_server.__main__ import _serve

    signing, verify = generate_keypair()
    monkeypatch.setenv("SENTINEL_APPROVAL_SIGNING_KEY", signing)
    monkeypatch.setenv("SENTINEL_APPROVAL_VERIFY_KEY", verify)
    with pytest.raises(SystemExit, match="must not hold"):
        await _serve()
