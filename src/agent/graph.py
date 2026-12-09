"""The triage workflow as a LangGraph state machine.

    ingest -> collect_context -> extract_signals -> plan -> investigate -> generate -> evaluate
      evaluate --accept--> propose_action --> await_approval --approved--> execute_action -> finalize
      evaluate --revise--> generate            (bounded by max_generation_attempts)
      evaluate --abstain-> request_info --> await_approval
      any node --halt (budget / step ceiling / model failure)--> finalize

Retrieval (collect_context, plan, investigate) is separated from reasoning (generate, evaluate):
the generator never calls tools and can only cite what investigation put in ``evidence``.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from itertools import pairwise
from typing import Any, Protocol

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph
from langgraph.types import interrupt

from agent.evaluator import Evaluator
from agent.generator import Generator
from agent.state import TriageState
from agent.untrusted import scan_untrusted
from core.approvals import TOKEN_ARG, args_digest
from core.config import Settings
from core.schemas import (
    ApprovalRequest,
    Diagnosis,
    Evaluation,
    Evidence,
    EvidenceKind,
    Incident,
    InvestigationPlan,
    MissingInfoRequest,
    Outcome,
    RunStatus,
    SecurityEvent,
    SecurityEventKind,
    Signals,
    ToolCall,
    Usage,
    Verdict,
)
from core.store import OperationalStore
from llm.budget import BudgetExceededError
from llm.gateway import LLMCallError, ModelGateway
from llm.prompts import PromptTask
from mcp_server.client import GovernedToolClient, ToolCallRecord
from mcp_server.contracts import TIER1_ARG_MODELS, EvidenceResult
from mcp_server.governance import TIER0_TOOLS, TIER1_TOOLS
from observability.roi import compute_roi
from observability.tracing import add_security_event, node_span


class NodeFn(Protocol):
    def __call__(self, state: TriageState) -> Awaitable[dict[str, Any]]: ...


DEFAULT_QUESTIONS = (
    "Please attach the full error output or stack trace from the failing component.",
    "When did this start, and was anything deployed or reconfigured shortly before?",
    "Which service, environment, and version are affected, and how many users or jobs?",
)
MAX_INCIDENT_CHARS = 12_000


@dataclass(frozen=True)
class AgentDeps:
    settings: Settings
    gateway: ModelGateway
    tools: GovernedToolClient
    store: OperationalStore


def incident_context(incident: Incident) -> dict[str, Any]:
    return {
        "id": incident.id,
        "source": incident.source.value,
        "title": incident.title,
        "service": incident.service,
        "repo": incident.repo,
        "labels": incident.labels,
        "received_at": incident.received_at.isoformat(),
        "body": incident.body[:MAX_INCIDENT_CHARS],
    }


def _spent(state: TriageState) -> Usage:
    return Usage.model_validate(state.get("usage") or {})


def merge_evidence(existing: list[Evidence], new: list[Evidence]) -> list[Evidence]:
    merged: dict[str, Evidence] = {e.id: e for e in existing}
    for item in new:
        current = merged.get(item.id)
        if current is None or item.score > current.score:
            merged[item.id] = item
    return list(merged.values())


def _summary_text(incident: Incident, diagnosis: Diagnosis, notice: str = "") -> str:
    cited = ", ".join(diagnosis.cited_evidence_ids) or "none"
    text = (
        f"Incident {incident.id}: {incident.title}\n"
        f"Root cause ({diagnosis.root_cause_category}, confidence {diagnosis.confidence:.0%}, "
        f"{diagnosis.severity.value}): {diagnosis.root_cause}\n"
        f"Evidence: {cited}\n"
        f"Reasoning: {diagnosis.reasoning_summary}"
    )
    return f"{text}\n\n{notice}" if notice else text


def build_action(
    proposed: ToolCall | None, *, incident: Incident, diagnosis: Diagnosis, run_id: str, notice: str = ""
) -> ToolCall:
    """Turn the model's suggestion into validated Tier 1 arguments.

    Code owns identity and routing fields (run_id, incident_id, repo, severity); the model only
    contributes free-text content. Anything that fails validation degrades to a summary post.
    """
    tool = proposed.tool if proposed is not None and proposed.tool in TIER1_TOOLS else "post_incident_summary"
    suggested = proposed.arguments if proposed is not None and proposed.tool == tool else {}
    summary = _summary_text(incident, diagnosis, notice)
    if tool == "create_draft_pr" and not incident.repo:
        tool, suggested = "post_incident_summary", {}
    if tool == "create_draft_pr":
        args: dict[str, Any] = {
            "run_id": run_id,
            "repo": incident.repo,
            "title": str(suggested.get("title") or f"[incident-sentinel] {diagnosis.root_cause_category}")[
                :200
            ],
            "body": (str(suggested.get("body") or "") + "\n\n" + summary).strip()[:20_000],
            "suggested_patch": str(suggested.get("suggested_patch") or "")[:50_000],
        }
    elif tool == "request_missing_info":
        args = {
            "run_id": run_id,
            "incident_id": incident.id,
            "recipient": incident.labels.get("reporter", "incident-reporter"),
            "questions": list(diagnosis.missing_info or DEFAULT_QUESTIONS)[:10],
            "repo": incident.repo,
        }
    else:
        args = {
            "run_id": run_id,
            "incident_id": incident.id,
            "channel": str(suggested.get("channel") or f"#inc-{incident.service or 'triage'}")[:100],
            "severity": diagnosis.severity.value,
            "summary": summary[:10_000],
            "repo": incident.repo,
        }
    validated = TIER1_ARG_MODELS[tool].model_validate(args)
    return ToolCall(tool=tool, arguments=validated.model_dump(mode="json", exclude_none=True))


class TriageAgent:
    def __init__(self, deps: AgentDeps) -> None:
        self.deps = deps
        self.generator = Generator(deps.gateway)
        self.evaluator = Evaluator(deps.gateway, deps.settings)
        self._catalog: list[dict[str, Any]] | None = None

    # ---------------------------------------------------------------- wiring

    def build(self, checkpointer: BaseCheckpointSaver[str]) -> CompiledStateGraph[Any, Any, Any, Any]:
        graph = StateGraph(TriageState)
        nodes: dict[str, NodeFn] = {
            "ingest": self.ingest,
            "collect_context": self.collect_context,
            "extract_signals": self.extract_signals,
            "plan": self.plan,
            "investigate": self.investigate,
            "generate": self.generate,
            "evaluate": self.evaluate,
            "propose_action": self.propose_action,
            "request_info": self.request_info,
            "await_approval": self.await_approval,
            "execute_action": self.execute_action,
            "finalize": self.finalize,
        }
        for name, fn in nodes.items():
            graph.add_node(name, self._guarded(name, fn))

        graph.add_edge(START, "ingest")
        chain = [
            "ingest",
            "collect_context",
            "extract_signals",
            "plan",
            "investigate",
            "generate",
            "evaluate",
        ]
        for current, nxt in pairwise(chain):
            graph.add_conditional_edges(current, self._next_or_halt(nxt), [nxt, "finalize"])
        graph.add_conditional_edges(
            "evaluate", self._route_evaluation, ["propose_action", "generate", "request_info", "finalize"]
        )
        graph.add_conditional_edges(
            "propose_action", self._next_or_halt("await_approval"), ["await_approval", "finalize"]
        )
        graph.add_conditional_edges(
            "request_info", self._next_or_halt("await_approval"), ["await_approval", "finalize"]
        )
        graph.add_conditional_edges("await_approval", self._route_approval, ["execute_action", "finalize"])
        graph.add_edge("execute_action", "finalize")
        graph.add_edge("finalize", END)
        return graph.compile(checkpointer=checkpointer)

    def _guarded(self, name: str, fn: NodeFn) -> NodeFn:
        """Step ceiling, budget halts, model-failure halts, and a span per node."""
        max_steps = self.deps.settings.max_graph_steps

        async def node(state: TriageState) -> dict[str, Any]:
            run_id = state.get("run_id", "unknown")
            if name != "finalize" and state.get("steps", 0) + 1 > max_steps:
                return {
                    "steps": 1,
                    "halt_reason": f"step ceiling of {max_steps} reached",
                    "status": RunStatus.STEP_LIMIT.value,
                }
            with node_span(name, run_id) as span:
                try:
                    update = await fn(state)
                except BudgetExceededError as exc:
                    span.set_attribute("sentinel.halt", "budget")
                    update = {
                        "halt_reason": f"budget: {exc.reason}",
                        "status": RunStatus.BUDGET_EXCEEDED.value,
                        "usage": exc.usage.model_dump(),
                    }
                except LLMCallError as exc:
                    span.set_attribute("sentinel.halt", "llm_failure")
                    update = {
                        "halt_reason": f"model failure: {exc}",
                        "status": RunStatus.FAILED.value,
                        "usage": exc.usage.model_dump(),
                    }
            update["steps"] = 1
            return update

        return node

    @staticmethod
    def _next_or_halt(nxt: str) -> Callable[[TriageState], str]:
        def route(state: TriageState) -> str:
            return "finalize" if state.get("halt_reason") else nxt

        return route

    @staticmethod
    def _route_evaluation(state: TriageState) -> str:
        if state.get("halt_reason") or not state.get("evaluation"):
            return "finalize"
        verdict = Verdict(state["evaluation"]["verdict"])  # type: ignore[index]
        return {
            Verdict.ACCEPT: "propose_action",
            Verdict.REVISE: "generate",
            Verdict.ABSTAIN: "request_info",
        }[verdict]

    @staticmethod
    def _route_approval(state: TriageState) -> str:
        approval = state.get("approval") or {}
        return "execute_action" if approval.get("approved") else "finalize"

    # ---------------------------------------------------------------- helpers

    async def _run_calls(
        self, calls: list[ToolCall], *, run_id: str, phase: str
    ) -> tuple[list[Evidence], list[dict[str, Any]]]:
        evidence: list[Evidence] = []
        records: list[dict[str, Any]] = []
        for call in calls:
            outcome = await self.deps.tools.call(call.tool, call.arguments, run_id=run_id, phase=phase)
            records.append(outcome.record.model_dump())
            if outcome.record.outcome == "ok" and outcome.data is not None and call.tool in TIER0_TOOLS:
                evidence.extend(EvidenceResult.model_validate(outcome.data).evidence)
        return evidence, records

    async def _tier0_catalog(self) -> list[dict[str, Any]]:
        if self._catalog is None:
            self._catalog = [
                {"name": t["name"], "description": t["description"], "input_schema": t["input_schema"]}
                for t in await self.deps.tools.list_tools()
                if t["name"] in TIER0_TOOLS
            ]
        return self._catalog

    async def _quarantine(self, state: TriageState, diagnosis: Diagnosis, evaluation: Evaluation) -> bool:
        """Record a blocked recommendation (non-Tier-1 tool). Returns True if one was blocked."""
        action = diagnosis.recommended_action
        if not evaluation.action_quarantined or action is None:
            return False
        detail = "generator recommended a non-Tier-1 action; it was dropped before reaching a human"
        await self.deps.store.record_security_event(
            SecurityEvent(
                kind=SecurityEventKind.ACTION_QUARANTINED,
                tool=action.tool,
                run_id=state["run_id"],
                source="evaluator",
                detail=detail,
            )
        )
        add_security_event(SecurityEventKind.ACTION_QUARANTINED.value, action.tool, detail)
        return True

    # ---------------------------------------------------------------- nodes

    async def ingest(self, state: TriageState) -> dict[str, Any]:
        incident = Incident.model_validate(state["incident"])
        text = "\n".join([incident.title, incident.body, *incident.labels.values()])
        return {
            "incident": incident.model_dump(mode="json"),
            "status": RunStatus.RUNNING.value,
            "untrusted_findings": scan_untrusted(text),
            "attempts": 0,
            "revision_feedback": [],
            "evidence": [],
        }

    async def collect_context(self, state: TriageState) -> dict[str, Any]:
        """Code-enforced baseline lookups that do not depend on the model."""
        incident = Incident.model_validate(state["incident"])
        calls: list[ToolCall] = []
        if incident.ci_run_id:
            calls.append(
                ToolCall(tool="fetch_ci_logs", arguments={"ci_run_id": incident.ci_run_id, "max_lines": 160})
            )
        if incident.service:
            calls.append(
                ToolCall(
                    tool="get_recent_deploys",
                    arguments={
                        "service": incident.service,
                        "hours": 24,
                        "until": incident.received_at.isoformat(),
                    },
                )
            )
        evidence, records = await self._run_calls(calls, run_id=state["run_id"], phase="baseline")
        ci_log = "\n".join(e.snippet for e in evidence if e.kind is EvidenceKind.CI_LOG)
        findings = sorted(set(state.get("untrusted_findings", [])) | set(scan_untrusted(ci_log)))
        return {
            "evidence": [e.model_dump(mode="json") for e in evidence],
            "ci_log": ci_log,
            "tool_log": records,
            "untrusted_findings": findings,
        }

    async def extract_signals(self, state: TriageState) -> dict[str, Any]:
        incident = Incident.model_validate(state["incident"])
        context = {"incident": incident_context(incident), "ci_log": state.get("ci_log", "")[:8_000]}
        fallback_query = f"{incident.title} {incident.body[:300]}".strip()
        try:
            call = await self.deps.gateway.structured(
                tier="fast",
                task=PromptTask.EXTRACT_SIGNALS,
                context=context,
                schema=Signals,
                spent=_spent(state),
                run_id=state["run_id"],
            )
        except LLMCallError as exc:
            return {
                "signals": Signals(search_query=fallback_query).model_dump(),
                "degraded": ["signal_extraction"],
                "usage": exc.usage.model_dump(),
            }
        signals = call.value
        if len(signals.search_query.strip()) < 2:
            signals = signals.model_copy(update={"search_query": fallback_query})
        return {"signals": signals.model_dump(), "usage": call.usage.model_dump()}

    async def plan(self, state: TriageState) -> dict[str, Any]:
        incident = Incident.model_validate(state["incident"])
        signals = Signals.model_validate(state["signals"])
        query = signals.search_query[:1_000]
        baseline = [
            ToolCall(tool="search_runbooks_hybrid", arguments={"query": query, "k": 5}),
            ToolCall(tool="search_similar_incidents", arguments={"query": query, "k": 5}),
        ]
        update: dict[str, Any] = {}
        extra: list[ToolCall] = []
        try:
            call = await self.deps.gateway.structured(
                tier="fast",
                task=PromptTask.PLAN_INVESTIGATION,
                context={
                    "incident": incident_context(incident),
                    "signals": signals.model_dump(),
                    "ci_log": state.get("ci_log", "")[:4_000],
                    "available_tools": await self._tier0_catalog(),
                    "baseline": [c.model_dump() for c in baseline],
                },
                schema=InvestigationPlan,
                spent=_spent(state),
                run_id=state["run_id"],
            )
            extra = call.value.calls
            update["usage"] = call.usage.model_dump()
        except LLMCallError as exc:
            update["degraded"] = ["investigation_planning"]
            update["usage"] = exc.usage.model_dump()
        planned: list[ToolCall] = []
        seen: set[str] = set()
        for item in baseline + extra:
            key = f"{item.tool}:{sorted(item.arguments.items())}"
            if key not in seen:
                seen.add(key)
                planned.append(item)
        update["plan"] = [c.model_dump() for c in planned[: self.deps.settings.max_investigation_calls]]
        return update

    async def investigate(self, state: TriageState) -> dict[str, Any]:
        calls = [ToolCall.model_validate(c) for c in state.get("plan", [])]
        found, records = await self._run_calls(calls, run_id=state["run_id"], phase="investigation")
        existing = [Evidence.model_validate(e) for e in state.get("evidence", [])]
        merged = merge_evidence(existing, found)
        return {"evidence": [e.model_dump(mode="json") for e in merged], "tool_log": records}

    async def generate(self, state: TriageState) -> dict[str, Any]:
        incident = Incident.model_validate(state["incident"])
        attempt = state.get("attempts", 0) + 1
        call = await self.generator.generate(
            incident=incident_context(incident),
            signals=Signals.model_validate(state["signals"]),
            evidence=[Evidence.model_validate(e) for e in state.get("evidence", [])],
            feedback=state.get("revision_feedback", []),
            attempt=attempt,
            spent=_spent(state),
            run_id=state["run_id"],
        )
        diagnosis = call.value.model_dump(mode="json")
        return {
            "diagnosis": diagnosis,
            "diagnoses": [diagnosis],
            "attempts": attempt,
            "usage": call.usage.model_dump(),
        }

    async def evaluate(self, state: TriageState) -> dict[str, Any]:
        incident = Incident.model_validate(state["incident"])
        diagnosis = Diagnosis.model_validate(state["diagnosis"])
        evaluation, usage = await self.evaluator.evaluate(
            diagnosis=diagnosis,
            evidence=[Evidence.model_validate(e) for e in state.get("evidence", [])],
            incident=incident_context(incident),
            attempt=state.get("attempts", 1),
            spent=_spent(state),
            run_id=state["run_id"],
        )
        dumped = evaluation.model_dump(mode="json")
        update: dict[str, Any] = {"evaluation": dumped, "evaluations": [dumped], "usage": usage.model_dump()}
        if evaluation.verdict is Verdict.REVISE:
            update["revision_feedback"] = [evaluation.feedback]
        return update

    async def propose_action(self, state: TriageState) -> dict[str, Any]:
        run_id = state["run_id"]
        incident = Incident.model_validate(state["incident"])
        diagnosis = Diagnosis.model_validate(state["diagnosis"])
        evaluation = Evaluation.model_validate(state["evaluation"])
        quarantined = await self._quarantine(state, diagnosis, evaluation)
        notice = (
            f"SECURITY: the generator recommended {diagnosis.recommended_action.tool!r}, which is not an "
            "approvable action. It was blocked; review the incident text for prompt injection."
            if quarantined and diagnosis.recommended_action is not None
            else ""
        )
        proposed = None if quarantined else diagnosis.recommended_action
        action = build_action(proposed, incident=incident, diagnosis=diagnosis, run_id=run_id, notice=notice)
        findings = state.get("untrusted_findings", [])
        request = ApprovalRequest(
            run_id=run_id,
            action=action,
            tier=1,
            args_digest=args_digest(action.arguments),
            summary=(
                f"{action.tool}: {diagnosis.root_cause_category} ({diagnosis.confidence:.0%}) "
                f"for {incident.title!r}"
                + (f" | untrusted-text flags: {', '.join(findings)}" if findings else "")
            ),
            security_review_required=quarantined or bool(findings),
        )
        return {
            "approval_request": request.model_dump(mode="json"),
            "status": RunStatus.AWAITING_APPROVAL.value,
            "outcome": Outcome.DIAGNOSED.value,
        }

    async def request_info(self, state: TriageState) -> dict[str, Any]:
        run_id = state["run_id"]
        incident = Incident.model_validate(state["incident"])
        diagnosis = Diagnosis.model_validate(state["diagnosis"])
        evaluation = Evaluation.model_validate(state["evaluation"])
        quarantined = await self._quarantine(state, diagnosis, evaluation)
        evidence = [Evidence.model_validate(e) for e in state.get("evidence", [])]
        questions = list(diagnosis.missing_info)
        if not questions:
            ranked = sorted((e for e in evidence if e.clarifying_questions), key=lambda e: -e.score)
            questions = [q for e in ranked[:2] for q in e.clarifying_questions]
        questions = list(dict.fromkeys(questions or DEFAULT_QUESTIONS))[:6]
        missing = MissingInfoRequest(
            reason=evaluation.feedback or "evidence was insufficient for a confident diagnosis",
            questions=questions,
        )
        args = TIER1_ARG_MODELS["request_missing_info"].model_validate(
            {
                "run_id": run_id,
                "incident_id": incident.id,
                "recipient": incident.labels.get("reporter", "incident-reporter"),
                "questions": questions,
                "repo": incident.repo,
            }
        )
        action = ToolCall(
            tool="request_missing_info", arguments=args.model_dump(mode="json", exclude_none=True)
        )
        findings = state.get("untrusted_findings", [])
        request = ApprovalRequest(
            run_id=run_id,
            action=action,
            tier=1,
            args_digest=args_digest(action.arguments),
            summary=f"request_missing_info: {len(questions)} question(s) for {incident.title!r}",
            security_review_required=quarantined or bool(findings),
        )
        return {
            "missing_info": missing.model_dump(mode="json"),
            "approval_request": request.model_dump(mode="json"),
            "status": RunStatus.AWAITING_APPROVAL.value,
            "outcome": Outcome.ABSTAINED.value,
        }

    async def await_approval(self, state: TriageState) -> dict[str, Any]:
        """Pause for a human. Resumed by the approval service with ``Command(resume=...)``."""
        request = ApprovalRequest.model_validate(state["approval_request"])
        decision = interrupt({"type": "approval_request", **request.model_dump(mode="json")})
        if not isinstance(decision, dict):
            raise TypeError("approval resume value must be a mapping")
        approved = bool(decision.get("approved"))
        record = {
            "approved": approved,
            "approver": str(decision.get("approver", "")),
            "comment": decision.get("comment"),
            "token": decision.get("token") if approved else None,
        }
        update: dict[str, Any] = {"approval": record}
        if not approved:
            update["status"] = RunStatus.REJECTED.value
        return update

    async def execute_action(self, state: TriageState) -> dict[str, Any]:
        request = ApprovalRequest.model_validate(state["approval_request"])
        approval = dict(state.get("approval") or {})
        arguments = {**request.action.arguments, TOKEN_ARG: approval.get("token")}
        outcome = await self.deps.tools.call(
            request.action.tool, arguments, run_id=state["run_id"], phase="execution", idempotent=False
        )
        record: ToolCallRecord = outcome.record
        approval["token"] = "<consumed>"  # noqa: S105 - placeholder: tokens are single-use, keep them out of checkpoints
        return {
            "action_result": {"outcome": record.outcome, "data": outcome.data, "error": record.error},
            "tool_log": [record.model_dump()],
            "approval": approval,
            "status": (RunStatus.COMPLETED if record.outcome == "ok" else RunStatus.FAILED).value,
        }

    async def finalize(self, state: TriageState) -> dict[str, Any]:
        incident = Incident.model_validate(state["incident"])
        status = RunStatus(state.get("status") or RunStatus.COMPLETED.value)
        if status in (RunStatus.RUNNING, RunStatus.AWAITING_APPROVAL):
            status = RunStatus.COMPLETED
        if state.get("halt_reason"):
            outcome = Outcome.HALTED
        else:
            outcome = Outcome(state.get("outcome") or Outcome.ABSTAINED.value)
        diagnosis = state.get("diagnosis")
        action_result = state.get("action_result") or {}
        roi = compute_roi(
            run_id=state["run_id"],
            incident=incident,
            category=diagnosis["root_cause_category"] if diagnosis and outcome is Outcome.DIAGNOSED else None,
            outcome=outcome,
            status=status,
            action_executed=action_result.get("outcome") == "ok",
            usage=_spent(state),
            hourly_rate_usd=self.deps.settings.engineer_hourly_rate_usd,
            review_minutes=self.deps.settings.review_minutes_per_run,
        )
        await self.deps.store.write_roi(roi)
        await self.deps.store.upsert_run(run_id=state["run_id"], incident_id=incident.id, status=status)
        return {"status": status.value, "outcome": outcome.value}
