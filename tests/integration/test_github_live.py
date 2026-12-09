"""Live GitHub: real Actions logs in, a real draft PR out.

Opt-in (network + a token with repo scope). Point it at a sandbox repository whose workflow failed:

    SENTINEL_TEST_GITHUB_REPO=owner/incident-sentinel-sandbox
    SENTINEL_TEST_GITHUB_RUN_ID=<id of a failed workflow run>
    SENTINEL_GITHUB_TOKEN=...            # e.g. $(gh auth token)

The test fetches the run like the webhook would, triages it with GitHubCiLogSource (real logs),
approves, lets GitHubWriteBackend open a real draft PR, checks it, then closes the PR and deletes
the branch.
"""

from __future__ import annotations

import os

import httpx
import pytest
from pydantic import SecretStr

from api.container import open_container
from api.normalize import from_github_workflow_run
from core.schemas import ApprovalDecision, EvidenceKind, RunStatus
from llm.mock_provider import MockProvider
from tests.helpers import make_settings

REPO = os.environ.get("SENTINEL_TEST_GITHUB_REPO")
RUN_ID = os.environ.get("SENTINEL_TEST_GITHUB_RUN_ID")
TOKEN = os.environ.get("SENTINEL_GITHUB_TOKEN")

pytestmark = [
    pytest.mark.github,
    pytest.mark.skipif(not (REPO and RUN_ID and TOKEN), reason="live GitHub sandbox not configured"),
]


@pytest.mark.anyio
async def test_real_actions_logs_to_real_draft_pr() -> None:
    assert REPO and RUN_ID and TOKEN
    headers = {"Authorization": f"Bearer {TOKEN}", "Accept": "application/vnd.github+json"}
    async with httpx.AsyncClient(base_url="https://api.github.com", headers=headers, timeout=30) as gh:
        run = (await gh.get(f"/repos/{REPO}/actions/runs/{RUN_ID}")).raise_for_status().json()
        repository = (await gh.get(f"/repos/{REPO}")).raise_for_status().json()
        incident = from_github_workflow_run(
            {"action": "completed", "workflow_run": run, "repository": repository}
        )
        assert incident is not None, "the sandbox run must be a completed failure"

        settings = make_settings(github_token=SecretStr(TOKEN), write_backend="github")
        async with open_container(settings, mock=MockProvider()) as container:
            view = await container.service.start(incident)
            state = await container.service.state(view.run_id)
            ci_logs = [e for e in state["evidence"] if e["kind"] == EvidenceKind.CI_LOG.value]
            assert ci_logs and "soft_unicode" in ci_logs[0]["snippet"], (
                "logs must come from the real Actions API"
            )
            assert view.diagnosis is not None
            assert view.diagnosis.root_cause_category == "dependency_version_drift"
            assert (
                view.pending_approval is not None and view.pending_approval.action.tool == "create_draft_pr"
            )

            done = await container.service.decide(
                view.run_id, ApprovalDecision(approve=True), approver="alice"
            )
            assert done.status is RunStatus.COMPLETED, done.action_result
            assert done.action_result is not None
            url = done.action_result["data"]["reference"]

        number = int(url.rstrip("/").rsplit("/", 1)[-1])
        try:
            pull = (await gh.get(f"/repos/{REPO}/pulls/{number}")).raise_for_status().json()
            assert pull["draft"] is True and pull["state"] == "open"
            assert pull["head"]["ref"] == f"sentinel/{view.run_id}"
            assert pull["base"]["ref"] == repository["default_branch"]
        finally:
            await gh.patch(f"/repos/{REPO}/pulls/{number}", json={"state": "closed"})
            await gh.delete(f"/repos/{REPO}/git/refs/heads/sentinel/{view.run_id}")
