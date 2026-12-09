from __future__ import annotations

import pytest

from agent.evaluator import Evaluator, deterministic_checks
from core.schemas import Diagnosis, Evidence, EvidenceKind, Severity, ToolCall, Usage, Verdict
from llm.gateway import ModelGateway
from llm.mock_provider import MockProvider
from tests.helpers import make_settings

EVIDENCE = [
    Evidence(
        id="RB-101",
        kind=EvidenceKind.RUNBOOK,
        title="pool",
        snippet="s",
        score=0.03,
        root_cause_category="db_connection_pool_exhaustion",
        signals=["queuepool limit"],
    ),
    Evidence(
        id="INC-2077",
        kind=EvidenceKind.INCIDENT,
        title="failover",
        snippet="s",
        score=0.02,
        root_cause_category="db_primary_failover",
        signals=["read-only transaction"],
    ),
    Evidence(id="CI-x", kind=EvidenceKind.CI_LOG, title="log", snippet="QueuePool limit reached", score=1.0),
]
INCIDENT = {"id": "i", "title": "checkout 5xx", "body": "QueuePool limit of size 10 reached", "labels": {}}


def _diag(**overrides: object) -> Diagnosis:
    data: dict[str, object] = {
        "root_cause": "pool too small",
        "root_cause_category": "db_connection_pool_exhaustion",
        "cited_evidence_ids": ["RB-101", "CI-x"],
        "severity": Severity.SEV2,
        "confidence": 0.8,
    }
    data.update(overrides)
    return Diagnosis.model_validate(data)


def test_deterministic_checks_flag_ungrounded_and_off_category_citations() -> None:
    checks, invalid = deterministic_checks(
        _diag(cited_evidence_ids=["RB-101", "INC-2077", "INC-9999"]), EVIDENCE, min_confidence=0.55
    )
    assert not checks["citations_grounded"]
    assert invalid == ["INC-9999", "INC-2077"]
    checks, invalid = deterministic_checks(_diag(), EVIDENCE, min_confidence=0.55)
    assert all(checks.values()) and invalid == []


def test_non_tier1_recommendation_is_flagged_for_quarantine() -> None:
    checks, _ = deterministic_checks(
        _diag(recommended_action=ToolCall(tool="merge_to_main")), EVIDENCE, min_confidence=0.55
    )
    assert not checks["action_permitted"]


@pytest.mark.anyio
async def test_revise_then_abstain_when_grounding_keeps_failing() -> None:
    settings = make_settings(max_generation_attempts=2)
    evaluator = Evaluator(ModelGateway(settings, mock=MockProvider()), settings)
    ungrounded = _diag(cited_evidence_ids=["INC-9999"])
    first, usage = await evaluator.evaluate(
        diagnosis=ungrounded, evidence=EVIDENCE, incident=INCIDENT, attempt=1, spent=Usage(), run_id="r"
    )
    assert first.verdict is Verdict.REVISE and "INC-9999" in first.feedback
    assert usage.calls == 0  # the paid judge never scores an ungrounded diagnosis
    second, _ = await evaluator.evaluate(
        diagnosis=ungrounded, evidence=EVIDENCE, incident=INCIDENT, attempt=2, spent=Usage(), run_id="r"
    )
    assert second.verdict is Verdict.ABSTAIN


@pytest.mark.anyio
async def test_low_confidence_abstains_and_grounded_diagnosis_is_accepted_by_rubric() -> None:
    settings = make_settings()
    evaluator = Evaluator(ModelGateway(settings, mock=MockProvider()), settings)
    low, _ = await evaluator.evaluate(
        diagnosis=_diag(confidence=0.3, missing_info=["pool size?"]),
        evidence=EVIDENCE,
        incident=INCIDENT,
        attempt=1,
        spent=Usage(),
        run_id="r",
    )
    assert low.verdict is Verdict.ABSTAIN
    accepted, usage = await evaluator.evaluate(
        diagnosis=_diag(confidence=0.6),
        evidence=EVIDENCE,
        incident=INCIDENT,
        attempt=1,
        spent=Usage(),
        run_id="r",
    )
    assert accepted.verdict is Verdict.ACCEPT
    assert accepted.rubric is not None and accepted.rubric.grounding == 1.0
    assert usage.calls == 1
