"""GitHub effector and CI-log source against a recorded fake of the REST API (httpx.MockTransport)."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from core.schemas import CiLogRecord, Severity
from mcp_server.backends import (
    FallbackCiLogSource,
    GitHubCiLogSource,
    GitHubWriteBackend,
    TransientBackendError,
)
from mcp_server.contracts import CreateDraftPrArgs, PostIncidentSummaryArgs, RequestMissingInfoArgs

Handler = Callable[[httpx.Request], httpx.Response]


class FakeGitHub:
    """Routes requests by (method, path) and records them in order."""

    def __init__(self, routes: dict[tuple[str, str], Callable[[httpx.Request], httpx.Response]]) -> None:
        self.routes = routes
        self.calls: list[tuple[str, str, dict[str, Any] | None]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        self.calls.append((request.method, request.url.path, body))
        handler = self.routes.get((request.method, request.url.path))
        if handler is None:
            return httpx.Response(404, json={"message": "Not Found"})
        return handler(request)

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(base_url="https://api.github.test", transport=httpx.MockTransport(self))


def ok(payload: Any, status: int = 200) -> Callable[[httpx.Request], httpx.Response]:
    return lambda request: httpx.Response(status, json=payload)


PR_ARGS = CreateDraftPrArgs(
    run_id="run-abc123",
    repo="acme/web-app",
    title="Pin markupsafe below 2.1",
    body="MarkupSafe 2.1 removed soft_unicode.",
    suggested_patch="-markupsafe\n+markupsafe<2.1",
)


@pytest.mark.anyio
async def test_draft_pr_flow_writes_only_to_a_sentinel_branch() -> None:
    fake = FakeGitHub(
        {
            ("GET", "/repos/acme/web-app"): ok({"default_branch": "main"}),
            ("GET", "/repos/acme/web-app/git/ref/heads/main"): ok({"object": {"sha": "abc123sha"}}),
            ("POST", "/repos/acme/web-app/git/refs"): ok({}, 201),
            ("PUT", "/repos/acme/web-app/contents/.sentinel/remediations/run-abc123.md"): ok({}, 201),
            ("POST", "/repos/acme/web-app/pulls"): ok(
                {"html_url": "https://github.com/acme/web-app/pull/7"}, 201
            ),
        }
    )
    async with fake.client() as client:
        result = await GitHubWriteBackend(client).create_draft_pr(PR_ARGS)

    assert result.reference == "https://github.com/acme/web-app/pull/7" and result.backend == "github"
    methods = [(m, p) for m, p, _ in fake.calls]
    assert methods == [
        ("GET", "/repos/acme/web-app"),
        ("GET", "/repos/acme/web-app/git/ref/heads/main"),
        ("POST", "/repos/acme/web-app/git/refs"),
        ("PUT", "/repos/acme/web-app/contents/.sentinel/remediations/run-abc123.md"),
        ("POST", "/repos/acme/web-app/pulls"),
    ]
    _, _, ref = fake.calls[2]
    assert ref == {"ref": "refs/heads/sentinel/run-abc123", "sha": "abc123sha"}
    _, _, commit = fake.calls[3]
    assert commit is not None and commit["branch"] == "sentinel/run-abc123"
    document = base64.b64decode(commit["content"]).decode()
    assert "# Pin markupsafe below 2.1" in document and "```diff" in document
    _, _, pull = fake.calls[4]
    assert pull == {
        "title": PR_ARGS.title,
        "head": "sentinel/run-abc123",
        "base": "main",
        "body": PR_ARGS.body,
        "draft": True,
    }
    assert not any("merge" in path for _, path, _ in fake.calls)


@pytest.mark.anyio
@pytest.mark.parametrize("status", [500, 502, 503, 429])
async def test_upstream_5xx_and_429_are_transient(status: int) -> None:
    fake = FakeGitHub({("GET", "/repos/acme/web-app"): ok({"message": "boom"}, status)})
    async with fake.client() as client:
        with pytest.raises(TransientBackendError):
            await GitHubWriteBackend(client).create_draft_pr(PR_ARGS)


@pytest.mark.anyio
async def test_client_errors_are_permanent() -> None:
    fake = FakeGitHub({("GET", "/repos/acme/web-app"): ok({"message": "Bad credentials"}, 401)})
    async with fake.client() as client:
        with pytest.raises(httpx.HTTPStatusError):
            await GitHubWriteBackend(client).create_draft_pr(PR_ARGS)


@pytest.mark.anyio
async def test_summary_and_info_requests_open_labelled_issues() -> None:
    fake = FakeGitHub(
        {
            ("POST", "/repos/acme/web-app/issues"): ok(
                {"html_url": "https://github.com/acme/web-app/issues/9"}, 201
            )
        }
    )
    async with fake.client() as client:
        backend = GitHubWriteBackend(client)
        summary = await backend.post_incident_summary(
            PostIncidentSummaryArgs(
                run_id="r",
                incident_id="inc-1",
                channel="#inc",
                severity=Severity.SEV2,
                summary="pool",
                repo="acme/web-app",
            )
        )
        info = await backend.request_missing_info(
            RequestMissingInfoArgs(
                run_id="r",
                incident_id="inc-2",
                recipient="@sam",
                questions=["Which version?"],
                repo="acme/web-app",
            )
        )
        with pytest.raises(ValueError, match="needs a repo"):
            await backend.request_missing_info(
                RequestMissingInfoArgs(run_id="r", incident_id="inc-3", recipient="sam", questions=["?"])
            )
    assert summary.reference.endswith("/issues/9") and info.tool == "request_missing_info"
    bodies = [body for _, _, body in fake.calls]
    assert bodies[0] is not None and bodies[0]["labels"] == ["incident"] and "[sev2]" in bodies[0]["title"]
    assert bodies[1] is not None and bodies[1]["labels"] == ["needs-info"]
    assert "@sam incident-sentinel needs more information" in bodies[1]["body"]
    assert "- [ ] Which version?" in bodies[1]["body"]


def _logs_routes() -> dict[tuple[str, str], Callable[[httpx.Request], httpx.Response]]:
    return {
        ("GET", "/repos/acme/web-app/actions/runs/42"): ok({"name": "test", "conclusion": "failure"}),
        ("GET", "/repos/acme/web-app/actions/runs/42/jobs"): ok(
            {
                "jobs": [
                    {"id": 1, "name": "lint", "conclusion": "success"},
                    {"id": 2, "name": "pytest", "conclusion": "failure"},
                ]
            }
        ),
        # The logs endpoint answers with a redirect to blob storage, which the client must follow.
        ("GET", "/repos/acme/web-app/actions/jobs/2/logs"): lambda request: httpx.Response(
            302, headers={"Location": "https://api.github.test/blob/job-2.txt"}
        ),
        ("GET", "/blob/job-2.txt"): lambda request: httpx.Response(
            200, text="E   ImportError: cannot import name 'x'"
        ),
    }


@pytest.mark.anyio
async def test_ci_logs_fetch_only_failed_jobs_and_follow_the_redirect() -> None:
    fake = FakeGitHub(_logs_routes())
    async with fake.client() as client:
        record = await GitHubCiLogSource(client).get("acme/web-app/42")
    assert record is not None
    assert record.job == "pytest" and record.conclusion == "failure" and record.workflow == "test"
    assert "### job: pytest" in record.log_text and "cannot import name" in record.log_text
    assert (
        "GET",
        "/repos/acme/web-app/actions/jobs/1/logs",
        None,
    ) not in fake.calls  # successful job skipped


@pytest.mark.anyio
async def test_unknown_or_malformed_runs_return_none() -> None:
    fake = FakeGitHub(_logs_routes())
    async with fake.client() as client:
        source = GitHubCiLogSource(client)
        assert await source.get("acme/web-app/999") is None
        assert await source.get("not-a-run-id") is None
        assert await source.get("acme/web-app/abc") is None


class _Static:
    def __init__(self, record: CiLogRecord | None) -> None:
        self.record = record
        self.asked = 0

    async def get(self, ci_run_id: str) -> CiLogRecord | None:
        self.asked += 1
        return self.record


@pytest.mark.anyio
async def test_fallback_source_prefers_the_first_that_knows_the_run() -> None:
    record = CiLogRecord(ci_run_id="r", repo="a/b", workflow="w", job="j", conclusion="failure", log_text="x")
    empty, known, never = _Static(None), _Static(record), _Static(record)
    assert await FallbackCiLogSource(empty, known, never).get("r") == record
    assert (empty.asked, known.asked, never.asked) == (1, 1, 0)
