"""Data sources for Tier 0 tools and effectors for Tier 1 tools.

The GitHub write backend is the *only* code holding a write credential, and its surface is limited
on purpose: create a ``sentinel/*`` branch, commit one remediation file to it, open a DRAFT pull
request, open an issue. There is no merge, no push to an existing branch, no protection change.
Recommended token: fine-grained PAT with Contents: write + Pull requests: write + Issues: write on
the target repos, with branch protection requiring review on the default branch.
"""

from __future__ import annotations

import base64
import re
from typing import Literal, Protocol

import httpx

from core.schemas import CiLogRecord
from core.store import OperationalStore
from mcp_server.contracts import (
    CreateDraftPrArgs,
    PostIncidentSummaryArgs,
    RequestMissingInfoArgs,
    WriteResult,
)

_ERROR_LINE_RE = re.compile(
    r"(?i)(error|exception|traceback|failed|failure|fatal|killed|panic|denied|refused|timed? ?out|exit code|"
    r"no space|not found|cannot|unable)"
)


def excerpt_log(log_text: str, max_lines: int) -> str:
    """Keep error lines with two lines of context, then fill with the tail, preserving order."""
    lines = log_text.splitlines()
    if len(lines) <= max_lines:
        return log_text
    keep: set[int] = set()
    for i, line in enumerate(lines):
        if _ERROR_LINE_RE.search(line):
            keep.update(range(max(0, i - 2), min(len(lines), i + 3)))
    tail = max_lines - len(keep)
    if tail > 0:
        keep.update(range(max(0, len(lines) - tail), len(lines)))
    chosen = sorted(keep)[-max_lines:]
    out: list[str] = []
    previous = -1
    for i in chosen:
        if previous != -1 and i != previous + 1:
            out.append("…")
        out.append(lines[i])
        previous = i
    return "\n".join(out)


class TransientBackendError(RuntimeError):
    """Upstream failure worth retrying (5xx, timeouts, rate limiting)."""


class CiLogSource(Protocol):
    async def get(self, ci_run_id: str) -> CiLogRecord | None: ...


class StoreCiLogSource:
    def __init__(self, store: OperationalStore) -> None:
        self._store = store

    async def get(self, ci_run_id: str) -> CiLogRecord | None:
        return await self._store.get_ci_log(ci_run_id)


def _raise_for_status(response: httpx.Response) -> None:
    if response.status_code >= 500 or response.status_code == 429:
        raise TransientBackendError(
            f"GitHub {response.request.method} {response.request.url.path}: {response.status_code}"
        )
    response.raise_for_status()


class GitHubCiLogSource:
    """Reads failed-job logs via the Actions API. ``ci_run_id`` is ``owner/repo/run_id``."""

    def __init__(self, client: httpx.AsyncClient) -> None:
        self._client = client

    async def get(self, ci_run_id: str) -> CiLogRecord | None:
        parts = ci_run_id.split("/")
        if len(parts) != 3 or not parts[2].isdigit():
            return None
        owner, repo, run_id = parts
        runs = await self._client.get(f"/repos/{owner}/{repo}/actions/runs/{run_id}")
        if runs.status_code == 404:
            return None
        _raise_for_status(runs)
        jobs = await self._client.get(
            f"/repos/{owner}/{repo}/actions/runs/{run_id}/jobs", params={"filter": "latest"}
        )
        _raise_for_status(jobs)
        failed = [j for j in jobs.json().get("jobs", []) if j.get("conclusion") == "failure"]
        chunks: list[str] = []
        for job in failed[:3]:
            log = await self._client.get(
                f"/repos/{owner}/{repo}/actions/jobs/{job['id']}/logs", follow_redirects=True
            )
            _raise_for_status(log)
            chunks.append(f"### job: {job.get('name')}\n{log.text}")
        run = runs.json()
        return CiLogRecord(
            ci_run_id=ci_run_id,
            repo=f"{owner}/{repo}",
            workflow=str(run.get("name", "")),
            job=", ".join(str(j.get("name")) for j in failed[:3]),
            conclusion=str(run.get("conclusion") or "unknown"),
            log_text="\n".join(chunks),
        )


class FallbackCiLogSource:
    """Try sources in order; the first that knows the run wins."""

    def __init__(self, *sources: CiLogSource) -> None:
        self._sources = sources

    async def get(self, ci_run_id: str) -> CiLogRecord | None:
        for source in self._sources:
            record = await source.get(ci_run_id)
            if record is not None:
                return record
        return None


class WriteBackend(Protocol):
    name: Literal["outbox", "github"]

    async def create_draft_pr(self, args: CreateDraftPrArgs) -> WriteResult: ...

    async def post_incident_summary(self, args: PostIncidentSummaryArgs) -> WriteResult: ...

    async def request_missing_info(self, args: RequestMissingInfoArgs) -> WriteResult: ...


class OutboxWriteBackend:
    """Offline effector: persists the exact payload that would have been sent."""

    name: Literal["outbox", "github"] = "outbox"

    def __init__(self, store: OperationalStore) -> None:
        self._store = store

    async def _put(self, tool: str, run_id: str, payload: dict[str, object]) -> WriteResult:
        outbox_id = await self._store.outbox_put(run_id=run_id, tool=tool, payload=payload)
        return WriteResult(tool=tool, backend="outbox", reference=f"outbox:{outbox_id}")

    async def create_draft_pr(self, args: CreateDraftPrArgs) -> WriteResult:
        return await self._put("create_draft_pr", args.run_id, args.model_dump(mode="json"))

    async def post_incident_summary(self, args: PostIncidentSummaryArgs) -> WriteResult:
        return await self._put("post_incident_summary", args.run_id, args.model_dump(mode="json"))

    async def request_missing_info(self, args: RequestMissingInfoArgs) -> WriteResult:
        return await self._put("request_missing_info", args.run_id, args.model_dump(mode="json"))


BRANCH_PREFIX = "sentinel/"


class GitHubWriteBackend:
    name: Literal["outbox", "github"] = "github"

    def __init__(self, client: httpx.AsyncClient) -> None:
        self._client = client

    async def create_draft_pr(self, args: CreateDraftPrArgs) -> WriteResult:
        repo = await self._client.get(f"/repos/{args.repo}")
        _raise_for_status(repo)
        base = str(repo.json()["default_branch"])
        branch = f"{BRANCH_PREFIX}{re.sub(r'[^A-Za-z0-9._-]', '-', args.run_id)}"
        if branch == base or not branch.startswith(BRANCH_PREFIX):
            raise ValueError("refusing to write outside a sentinel/* branch")
        ref = await self._client.get(f"/repos/{args.repo}/git/ref/heads/{base}")
        _raise_for_status(ref)
        created = await self._client.post(
            f"/repos/{args.repo}/git/refs",
            json={"ref": f"refs/heads/{branch}", "sha": ref.json()["object"]["sha"]},
        )
        _raise_for_status(created)
        document = f"# {args.title}\n\n{args.body}\n"
        if args.suggested_patch:
            document += f"\n## Suggested patch\n\n```diff\n{args.suggested_patch}\n```\n"
        committed = await self._client.put(
            f"/repos/{args.repo}/contents/.sentinel/remediations/{args.run_id}.md",
            json={
                "message": f"incident-sentinel: remediation plan for {args.run_id}",
                "content": base64.b64encode(document.encode()).decode(),
                "branch": branch,
            },
        )
        _raise_for_status(committed)
        pull = await self._client.post(
            f"/repos/{args.repo}/pulls",
            json={"title": args.title, "head": branch, "base": base, "body": args.body, "draft": True},
        )
        _raise_for_status(pull)
        return WriteResult(tool="create_draft_pr", backend="github", reference=str(pull.json()["html_url"]))

    async def _issue(
        self, tool: str, repo: str | None, title: str, body: str, labels: list[str]
    ) -> WriteResult:
        if not repo:
            raise ValueError(f"{tool} needs a repo when the GitHub backend is active")
        issue = await self._client.post(
            f"/repos/{repo}/issues", json={"title": title, "body": body, "labels": labels}
        )
        _raise_for_status(issue)
        return WriteResult(tool=tool, backend="github", reference=str(issue.json()["html_url"]))

    async def post_incident_summary(self, args: PostIncidentSummaryArgs) -> WriteResult:
        body = f"**Severity:** {args.severity.value}  \n**Channel:** {args.channel}\n\n{args.summary}"
        return await self._issue(
            "post_incident_summary",
            args.repo,
            f"[{args.severity.value}] {args.incident_id}",
            body,
            ["incident"],
        )

    async def request_missing_info(self, args: RequestMissingInfoArgs) -> WriteResult:
        questions = "\n".join(f"- [ ] {q}" for q in args.questions)
        body = f"@{args.recipient.lstrip('@')} incident-sentinel needs more information:\n\n{questions}"
        return await self._issue(
            "request_missing_info", args.repo, f"Info needed: {args.incident_id}", body, ["needs-info"]
        )


def github_client(api_url: str, token: str) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        base_url=api_url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        timeout=httpx.Timeout(15.0),
    )
