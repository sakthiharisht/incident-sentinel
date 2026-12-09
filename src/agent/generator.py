"""The Generator: proposes a structured diagnosis from evidence it is handed.

It has no tool access and never retrieves. Retrieval happened earlier, in code, through the MCP
server; the generator can only reason over (and cite) what it was given. That separation is what
makes grounding checkable: a citation either names an evidence item in this context or it is wrong.
"""

from __future__ import annotations

from typing import Any

from core.schemas import Diagnosis, Evidence, Signals, Usage
from llm.gateway import LLMCall, ModelGateway
from llm.prompts import PromptTask

MAX_EVIDENCE_ITEMS = 16


def rank_evidence(evidence: list[Evidence]) -> list[Evidence]:
    """CI logs and deploys first (facts about *this* incident), then knowledge by fused score."""
    facts = [e for e in evidence if e.kind.value in ("ci_log", "deploy")]
    knowledge = sorted((e for e in evidence if e not in facts), key=lambda e: (-e.score, e.id))
    return (facts + knowledge)[:MAX_EVIDENCE_ITEMS]


class Generator:
    def __init__(self, gateway: ModelGateway) -> None:
        self._gateway = gateway

    async def generate(
        self,
        *,
        incident: dict[str, Any],
        signals: Signals,
        evidence: list[Evidence],
        feedback: list[str],
        attempt: int,
        spent: Usage,
        run_id: str,
    ) -> LLMCall[Diagnosis]:
        context = {
            "incident": incident,
            "signals": signals.model_dump(),
            "evidence": [e.model_dump(mode="json") for e in rank_evidence(evidence)],
            "revision_feedback": feedback,
            "attempt": attempt,
        }
        return await self._gateway.structured(
            tier="strong",
            task=PromptTask.DIAGNOSE,
            context=context,
            schema=Diagnosis,
            spent=spent,
            run_id=run_id,
        )
