"""Typed contracts for MCP tool inputs and outputs, shared by the server and the agent.

The agent validates a proposed Tier 1 action against these models *before* asking a human to
approve it, so reviewers approve exactly what will run.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from core.schemas import Evidence, Severity


class EvidenceResult(BaseModel):
    evidence: list[Evidence] = Field(default_factory=list)


class WriteResult(BaseModel):
    tool: str
    backend: Literal["outbox", "github"]
    reference: str
    detail: str = ""


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CreateDraftPrArgs(_Args):
    run_id: str = Field(min_length=1, max_length=128)
    repo: str = Field(pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=20_000)
    suggested_patch: str = Field(default="", max_length=50_000)


class PostIncidentSummaryArgs(_Args):
    run_id: str = Field(min_length=1, max_length=128)
    incident_id: str = Field(min_length=1, max_length=128)
    channel: str = Field(min_length=1, max_length=100)
    severity: Severity
    summary: str = Field(min_length=1, max_length=10_000)
    repo: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class RequestMissingInfoArgs(_Args):
    run_id: str = Field(min_length=1, max_length=128)
    incident_id: str = Field(min_length=1, max_length=128)
    recipient: str = Field(min_length=1, max_length=200)
    questions: list[str] = Field(min_length=1, max_length=10)
    repo: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


TIER1_ARG_MODELS: dict[str, type[_Args]] = {
    "create_draft_pr": CreateDraftPrArgs,
    "post_incident_summary": PostIncidentSummaryArgs,
    "request_missing_info": RequestMissingInfoArgs,
}
