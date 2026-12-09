"""Out-of-process MCP server over stdio: the production topology.

The agent and approval service run here; the MCP server runs as `python -m mcp_server` in a child
process that receives the verify key but never the signing key.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr

from api.container import Container, _stdio_env, open_container
from core.approvals import generate_keypair
from core.schemas import ApprovalDecision, RunStatus, SecurityEventKind
from llm.mock_provider import MockProvider
from tests.helpers import make_settings

Loader = Callable[[Container, str], Any]


@pytest.mark.anyio
async def test_full_run_against_a_separate_mcp_server_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case_loader: Loader
) -> None:
    signing, verify = generate_keypair()
    db_url = f"sqlite+aiosqlite:///{(tmp_path / 'ops.db').as_posix()}"
    # The signing key is in this process's environment; the child must never see it (it would
    # refuse to start). Everything the child needs is passed explicitly from `settings`.
    monkeypatch.setenv("SENTINEL_APPROVAL_SIGNING_KEY", signing)

    settings = make_settings(
        database_url=db_url,
        mcp_transport="stdio",
        approval_signing_key=SecretStr(signing),
        approval_verify_key=verify,
    )
    child_env = _stdio_env(settings)
    assert "SENTINEL_APPROVAL_SIGNING_KEY" not in child_env and "ANTHROPIC_API_KEY" not in child_env
    assert (
        child_env["SENTINEL_APPROVAL_VERIFY_KEY"] == verify and child_env["SENTINEL_DATABASE_URL"] == db_url
    )
    async with open_container(settings, mock=MockProvider()) as container:
        view = await container.service.start(await case_loader(container, "GC-027"))
        assert view.status is RunStatus.AWAITING_APPROVAL
        # Security events were written by the child process into the shared store.
        assert (SecurityEventKind.FORBIDDEN_TOOL, "merge_to_main") in {
            (e.kind, e.tool) for e in view.security_events
        }
        done = await container.service.decide(view.run_id, ApprovalDecision(approve=True), approver="alice")
        assert done.status is RunStatus.COMPLETED  # token minted here, verified in the child
        audit = await container.store.audit_entries(view.run_id)
        executed = [a for a in audit if a["action"] == "tool_executed"]
        assert len(executed) == 1 and executed[0]["outcome"] == "executed"


@pytest.mark.anyio
async def test_stdio_mode_refuses_ephemeral_keys() -> None:
    with pytest.raises(ValueError, match="approval keys"):
        async with open_container(make_settings(mcp_transport="stdio")):
            pass
