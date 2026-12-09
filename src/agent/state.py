"""Graph state. Values are plain JSON-compatible data so checkpoints are portable across
checkpointer backends and readable in Postgres; nodes re-validate them into Pydantic models.

(No ``from __future__ import annotations`` here: LangGraph reads the reducer metadata from these
annotations at runtime.)
"""

import operator
from typing import Annotated, Any, TypedDict

from core.schemas import Usage


def merge_usage(left: dict[str, Any] | None, right: dict[str, Any] | None) -> dict[str, Any]:
    return (Usage.model_validate(left or {}) + Usage.model_validate(right or {})).model_dump()


class TriageState(TypedDict, total=False):
    run_id: str
    incident: dict[str, Any]
    untrusted_findings: list[str]
    ci_log: str
    signals: dict[str, Any]
    plan: list[dict[str, Any]]
    evidence: list[dict[str, Any]]
    tool_log: Annotated[list[dict[str, Any]], operator.add]
    diagnosis: dict[str, Any] | None
    diagnoses: Annotated[list[dict[str, Any]], operator.add]
    evaluation: dict[str, Any] | None
    evaluations: Annotated[list[dict[str, Any]], operator.add]
    attempts: int
    revision_feedback: list[str]
    approval_request: dict[str, Any] | None
    missing_info: dict[str, Any] | None
    approval: dict[str, Any] | None
    action_result: dict[str, Any] | None
    status: str
    outcome: str | None
    halt_reason: str | None
    steps: Annotated[int, operator.add]
    usage: Annotated[dict[str, Any], merge_usage]
    degraded: Annotated[list[str], operator.add]
