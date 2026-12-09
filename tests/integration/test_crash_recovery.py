"""Durable execution: a crash mid-run resumes from the last checkpoint, even in a new process."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from api.container import Container, open_container
from core.schemas import ApprovalDecision, RunStatus
from llm.gateway import ModelGateway
from llm.mock_provider import MockProvider
from llm.prompts import PromptTask
from tests.helpers import make_settings

Loader = Callable[[Container, str], Any]


class SimulatedCrashError(RuntimeError):
    pass


def _crash_once_on_diagnose(gateway: ModelGateway) -> None:
    original = gateway.structured
    state = {"crashed": False}

    async def structured(**kwargs: Any) -> Any:
        if kwargs["task"] is PromptTask.DIAGNOSE and not state["crashed"]:
            state["crashed"] = True
            raise SimulatedCrashError("process killed mid-generation")
        return await original(**kwargs)

    object.__setattr__(gateway, "structured", structured)


@pytest.mark.anyio
async def test_crash_resumes_from_checkpoint_in_a_new_process(tmp_path: Path, case_loader: Loader) -> None:
    settings = make_settings(
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'ops.db').as_posix()}",
        checkpoint_url=f"sqlite:///{(tmp_path / 'checkpoints.db').as_posix()}",
    )
    first_mock = MockProvider()
    async with open_container(settings, mock=first_mock) as first:
        incident = await case_loader(first, "GC-004")
        _crash_once_on_diagnose(first.gateway)
        with pytest.raises(SimulatedCrashError):
            await first.service.start(incident, run_id="run-crash")
        state = await first.service.state("run-crash")
        assert state["evidence"] and state["signals"]  # retrieval work was checkpointed
        assert first_mock.calls == ["fast", "fast"]  # extract + plan ran before the crash

    # "Restart": brand-new container, provider, and connections over the same database files.
    second_mock = MockProvider()
    async with open_container(settings, mock=second_mock) as second:
        recovered = await second.service.recover_incomplete()
        assert recovered == ["run-crash"]
        view = await second.service.get("run-crash")
        assert view.status is RunStatus.AWAITING_APPROVAL
        assert view.diagnosis is not None and view.diagnosis.root_cause_category == "tls_certificate_expired"
        # Only generation and evaluation ran again; extraction/planning/retrieval were not repeated.
        assert second_mock.calls == ["strong", "fast"]

        done = await second.service.decide("run-crash", ApprovalDecision(approve=True), approver="alice")
        assert done.status is RunStatus.COMPLETED
        assert (await second.store.verify_audit_chain()).valid


@pytest.mark.anyio
async def test_resume_is_a_no_op_while_waiting_for_a_human(container: Container, case_loader: Loader) -> None:
    view = await container.service.start(await case_loader(container, "GC-005"))
    again = await container.service.resume(view.run_id)
    assert again.status is RunStatus.AWAITING_APPROVAL
    assert again.pending_approval == view.pending_approval
