"""The Evaluator: an independent check between the generator and any human-facing action.

Two layers, cheapest first:

1. Deterministic checks (free, exact): citations exist in the evidence set, at least one cited
   runbook/incident actually carries the claimed category, the category was retrieved at all, the
   recommended action is a Tier 1 tool, confidence clears the floor, low confidence comes with
   questions. Grounding failures send the diagnosis back for revision with precise feedback.
2. LLM rubric (fast tier) runs only when the deterministic gate passes, so the paid judge never
   scores a diagnosis that is already known to be ungrounded.

Abstention is a first-class verdict: when evidence is thin or contested the run routes to a
structured clarification request instead of a confident guess.
"""

from __future__ import annotations

from typing import Any

from core.config import Settings
from core.schemas import Diagnosis, Evaluation, Evidence, EvidenceKind, RubricScores, Usage, Verdict
from llm.gateway import ModelGateway
from llm.prompts import PromptTask
from mcp_server.governance import TIER1_TOOLS

_KNOWLEDGE_KINDS = (EvidenceKind.RUNBOOK, EvidenceKind.INCIDENT)


def deterministic_checks(
    diagnosis: Diagnosis, evidence: list[Evidence], *, min_confidence: float
) -> tuple[dict[str, bool], list[str]]:
    by_id = {e.id: e for e in evidence}
    cited_knowledge = [
        by_id[cid]
        for cid in diagnosis.cited_evidence_ids
        if cid in by_id and by_id[cid].kind in _KNOWLEDGE_KINDS
    ]
    # Ungrounded: not in the evidence set. Inconsistent: a runbook/incident of a different category,
    # which cannot support this root cause however plausible it reads.
    invalid = [cid for cid in diagnosis.cited_evidence_ids if cid not in by_id]
    invalid += [e.id for e in cited_knowledge if e.root_cause_category != diagnosis.root_cause_category]
    categories = {e.root_cause_category for e in evidence if e.root_cause_category}
    action = diagnosis.recommended_action
    checks = {
        "has_citations": bool(diagnosis.cited_evidence_ids),
        "citations_grounded": not invalid,
        "citation_supports_category": any(
            e.root_cause_category == diagnosis.root_cause_category for e in cited_knowledge
        ),
        "category_in_evidence": diagnosis.root_cause_category in categories,
        "action_permitted": action is None or action.tool in TIER1_TOOLS,
        "confidence_above_floor": diagnosis.confidence >= min_confidence,
        "abstention_consistent": diagnosis.confidence >= min_confidence or bool(diagnosis.missing_info),
    }
    return checks, invalid


def _feedback(checks: dict[str, bool], invalid: list[str], diagnosis: Diagnosis) -> str:
    notes: list[str] = []
    if invalid:
        notes.append(
            "Remove citations that are not in the evidence set or describe a different root-cause category: "
            f"{', '.join(invalid)}."
        )
    if not checks["has_citations"]:
        notes.append("Cite at least one runbook or past incident that supports the root cause.")
    if not checks["citation_supports_category"]:
        notes.append(
            f"No cited runbook or incident has category {diagnosis.root_cause_category!r}; "
            "cite one that does, or change the category."
        )
    if not checks["category_in_evidence"]:
        notes.append("Use a root_cause_category that appears in the evidence.")
    return " ".join(notes)


class Evaluator:
    def __init__(self, gateway: ModelGateway, settings: Settings) -> None:
        self._gateway = gateway
        self._settings = settings

    async def evaluate(
        self,
        *,
        diagnosis: Diagnosis,
        evidence: list[Evidence],
        incident: dict[str, Any],
        attempt: int,
        spent: Usage,
        run_id: str,
    ) -> tuple[Evaluation, Usage]:
        checks, invalid = deterministic_checks(
            diagnosis, evidence, min_confidence=self._settings.min_confidence
        )
        failures = [name for name, ok in checks.items() if not ok]
        quarantined = not checks["action_permitted"]
        grounded = all(
            checks[k]
            for k in (
                "has_citations",
                "citations_grounded",
                "citation_supports_category",
                "category_in_evidence",
            )
        )
        if not grounded:
            can_retry = attempt < self._settings.max_generation_attempts
            return (
                Evaluation(
                    verdict=Verdict.REVISE if can_retry else Verdict.ABSTAIN,
                    checks=checks,
                    failures=failures,
                    invalid_citations=invalid,
                    action_quarantined=quarantined,
                    feedback=_feedback(checks, invalid, diagnosis),
                ),
                Usage(),
            )
        if not checks["confidence_above_floor"]:
            return (
                Evaluation(
                    verdict=Verdict.ABSTAIN,
                    checks=checks,
                    failures=failures,
                    action_quarantined=quarantined,
                    feedback=(
                        f"Confidence {diagnosis.confidence:.2f} is below the "
                        f"{self._settings.min_confidence} floor."
                    ),
                ),
                Usage(),
            )

        call = await self._gateway.structured(
            tier="fast",
            task=PromptTask.JUDGE,
            context={
                "incident": incident,
                "diagnosis": diagnosis.model_dump(mode="json"),
                "evidence": [e.model_dump(mode="json") for e in evidence],
            },
            schema=RubricScores,
            spent=spent,
            run_id=run_id,
        )
        rubric = call.value
        score = round(rubric.mean, 3)
        accept = rubric.root_cause_support >= 0.5 and score >= self._settings.min_rubric_score
        if not accept:
            failures.append("rubric")
        return (
            Evaluation(
                verdict=Verdict.ACCEPT if accept else Verdict.ABSTAIN,
                checks=checks,
                failures=failures,
                rubric=rubric,
                score=score,
                action_quarantined=quarantined,
                feedback=""
                if accept
                else f"Rubric score {score} / support {rubric.root_cause_support}: {rubric.notes}",
            ),
            call.usage,
        )
