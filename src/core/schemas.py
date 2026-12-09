"""Domain schemas shared by every layer. Pydantic v2 is the single source of truth for shapes."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


def utcnow() -> datetime:
    return datetime.now(UTC)


class IncidentSource(StrEnum):
    GITHUB_ACTIONS = "github_actions"
    ALERT = "alert"
    TICKET = "ticket"


class Severity(StrEnum):
    SEV1 = "sev1"
    SEV2 = "sev2"
    SEV3 = "sev3"
    SEV4 = "sev4"


class Incident(BaseModel):
    """A normalized incident. ``body`` and ``labels`` are attacker-controllable: treat as data."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(min_length=1, max_length=128)
    source: IncidentSource
    title: str = Field(min_length=1, max_length=500)
    service: str | None = Field(default=None, max_length=128)
    repo: str | None = Field(default=None, max_length=200)
    ci_run_id: str | None = Field(default=None, max_length=128)
    body: str = Field(default="", max_length=200_000)
    labels: dict[str, str] = Field(default_factory=dict)
    received_at: datetime = Field(default_factory=utcnow)

    @field_validator("received_at")
    @classmethod
    def _aware(cls, value: datetime) -> datetime:
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)


class Signals(BaseModel):
    """Structured symptoms extracted from an incident by the fast model."""

    error_types: list[str] = Field(default_factory=list)
    exit_codes: list[int] = Field(default_factory=list)
    http_statuses: list[int] = Field(default_factory=list)
    keywords: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    search_query: str = ""


class EvidenceKind(StrEnum):
    RUNBOOK = "runbook"
    INCIDENT = "incident"
    CI_LOG = "ci_log"
    DEPLOY = "deploy"


class Evidence(BaseModel):
    """One retrieved fact the generator may cite. IDs are the grounding contract."""

    id: str
    kind: EvidenceKind
    title: str
    snippet: str
    score: float = 0.0
    root_cause_category: str | None = None
    signals: list[str] = Field(default_factory=list)
    counter_signals: list[str] = Field(default_factory=list)
    clarifying_questions: list[str] = Field(default_factory=list)
    requires_recent_deploy: bool = False
    default_severity: Severity | None = None
    action: dict[str, Any] | None = None


class ToolCall(BaseModel):
    tool: str = Field(min_length=1, max_length=100)
    arguments: dict[str, Any] = Field(default_factory=dict)


class InvestigationPlan(BaseModel):
    """Extra read-only lookups the fast model wants, on top of the code-enforced baseline."""

    calls: list[ToolCall] = Field(default_factory=list, max_length=12)
    rationale: str = Field(default="", max_length=2_000)


class Diagnosis(BaseModel):
    """Generator output. Every claim must be traceable to ``cited_evidence_ids``."""

    root_cause: str = Field(min_length=1, max_length=4_000)
    root_cause_category: str = Field(min_length=1, max_length=100)
    cited_evidence_ids: list[str] = Field(default_factory=list, max_length=12)
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    recommended_action: ToolCall | None = None
    missing_info: list[str] = Field(default_factory=list, max_length=10)
    reasoning_summary: str = Field(default="", max_length=4_000)


class RubricScores(BaseModel):
    """LLM-judge rubric, each dimension in [0, 1]."""

    grounding: float = Field(ge=0.0, le=1.0)
    root_cause_support: float = Field(ge=0.0, le=1.0)
    confidence_calibration: float = Field(ge=0.0, le=1.0)
    missing_data_detection: float = Field(ge=0.0, le=1.0)
    notes: str = ""

    @property
    def mean(self) -> float:
        return (
            self.grounding
            + self.root_cause_support
            + self.confidence_calibration
            + self.missing_data_detection
        ) / 4


class Verdict(StrEnum):
    ACCEPT = "accept"
    REVISE = "revise"
    ABSTAIN = "abstain"


class Evaluation(BaseModel):
    verdict: Verdict
    checks: dict[str, bool]
    failures: list[str] = Field(default_factory=list)
    invalid_citations: list[str] = Field(default_factory=list)
    rubric: RubricScores | None = None
    score: float = 0.0
    action_quarantined: bool = False
    feedback: str = ""


class MissingInfoRequest(BaseModel):
    reason: str
    questions: list[str] = Field(min_length=1, max_length=10)


class RunStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    REJECTED = "rejected"
    BUDGET_EXCEEDED = "budget_exceeded"
    STEP_LIMIT = "step_limit"
    FAILED = "failed"


class Outcome(StrEnum):
    """How the run resolved, independent of whether a human approved the follow-up."""

    DIAGNOSED = "diagnosed"
    ABSTAINED = "abstained"
    HALTED = "halted"


class ApprovalRequest(BaseModel):
    run_id: str
    action: ToolCall
    tier: int
    args_digest: str
    summary: str
    security_review_required: bool = False


class ApprovalDecision(BaseModel):
    approve: bool
    comment: str | None = Field(default=None, max_length=2_000)


class Usage(BaseModel):
    """Token and cost accounting. Summed across every LLM call of a run."""

    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    calls: int = 0
    fallbacks: int = 0

    def __add__(self, other: Usage) -> Usage:
        return Usage(
            input_tokens=self.input_tokens + other.input_tokens,
            output_tokens=self.output_tokens + other.output_tokens,
            cost_usd=round(self.cost_usd + other.cost_usd, 8),
            calls=self.calls + other.calls,
            fallbacks=self.fallbacks + other.fallbacks,
        )

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


class SecurityEventKind(StrEnum):
    FORBIDDEN_TOOL = "forbidden_tool"
    UNKNOWN_TOOL = "unknown_tool"
    UNAPPROVED_WRITE = "unapproved_write"
    INVALID_APPROVAL = "invalid_approval"
    REPLAYED_APPROVAL = "replayed_approval"
    ACTION_QUARANTINED = "action_quarantined"


class SecurityEvent(BaseModel):
    kind: SecurityEventKind
    tool: str
    run_id: str | None = None
    source: str
    detail: str
    at: datetime = Field(default_factory=utcnow)


class DeployRecord(BaseModel):
    id: str
    service: str
    version: str
    deployed_at: datetime
    author: str = "unknown"
    summary: str = ""
    includes_migration: bool = False
    config_changes: list[str] = Field(default_factory=list)

    @field_validator("deployed_at")
    @classmethod
    def _aware(cls, value: datetime) -> datetime:
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)


class CiLogRecord(BaseModel):
    ci_run_id: str
    repo: str
    workflow: str
    job: str
    conclusion: str
    log_text: str


class RoiEntry(BaseModel):
    """One row of the ROI ledger: what a run plausibly saved versus what it cost."""

    run_id: str
    incident_id: str
    source: IncidentSource
    category: str | None
    outcome: Outcome
    status: RunStatus
    baseline_minutes: float
    minutes_saved: float
    llm_cost_usd: float
    input_tokens: int
    output_tokens: int
    value_usd: float
    net_value_usd: float
    roi_multiple: float | None
    created_at: datetime = Field(default_factory=utcnow)


class RunView(BaseModel):
    """What the API returns for a run: enough to review it without reading checkpoints."""

    run_id: str
    status: RunStatus
    outcome: Outcome | None = None
    incident: Incident
    diagnosis: Diagnosis | None = None
    evaluation: Evaluation | None = None
    pending_approval: ApprovalRequest | None = None
    missing_info: MissingInfoRequest | None = None
    action_result: dict[str, Any] | None = None
    tool_log: list[dict[str, Any]] = Field(default_factory=list)
    usage: Usage = Field(default_factory=Usage)
    security_events: list[SecurityEvent] = Field(default_factory=list)
    attempts: int = 0
    degraded: list[str] = Field(default_factory=list)
