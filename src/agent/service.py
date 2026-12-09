"""Run lifecycle: start, inspect, approve/reject (HITL), and crash recovery.

This is also the approval gate: the only component that holds the signing key. It re-checks the
pending request against the checkpointed state, mints a token bound to the exact arguments, audits
the human decision, and resumes the graph. The agent never sees the key, only the token.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from langchain_core.runnables import RunnableConfig
from langgraph.errors import GraphRecursionError
from langgraph.graph.state import CompiledStateGraph
from langgraph.types import Command

from core.approvals import ApprovalSigner, args_digest, unverified_jti
from core.config import Settings
from core.schemas import (
    ApprovalDecision,
    ApprovalRequest,
    Diagnosis,
    Evaluation,
    Incident,
    MissingInfoRequest,
    Outcome,
    RunStatus,
    RunView,
    Usage,
)
from core.store import OperationalStore
from mcp_server.governance import TIER1_TOOLS
from observability.tracing import agent_run_span

log = logging.getLogger("incident_sentinel.service")
MAX_JOB_ATTEMPTS = 3


class RunNotFoundError(LookupError):
    """No checkpointed thread exists for the requested run id."""


class ApprovalGateError(RuntimeError):
    """The approval gate refused a decision (nothing pending, state mismatch, or no signing key)."""


class TriageService:
    def __init__(
        self,
        *,
        graph: CompiledStateGraph[Any, Any, Any, Any],
        store: OperationalStore,
        signer: ApprovalSigner | None,
        settings: Settings,
    ) -> None:
        self._graph = graph
        self._store = store
        self._signer = signer
        self._settings = settings

    @property
    def graph(self) -> CompiledStateGraph[Any, Any, Any, Any]:
        return self._graph

    def _config(self, run_id: str) -> RunnableConfig:
        return {"configurable": {"thread_id": run_id}, "recursion_limit": self._settings.max_graph_steps + 10}

    async def _invoke(self, payload: Any, run_id: str, phase: str) -> None:
        with agent_run_span(run_id, phase):
            try:
                await self._graph.ainvoke(payload, self._config(run_id), durability="sync")
            except GraphRecursionError:
                snapshot = await self._graph.aget_state(self._config(run_id))
                incident_id = (snapshot.values.get("incident") or {}).get("id", "unknown")
                await self._store.upsert_run(
                    run_id=run_id, incident_id=incident_id, status=RunStatus.STEP_LIMIT
                )
                return
        snapshot = await self._graph.aget_state(self._config(run_id))
        if snapshot.interrupts:
            await self._store.upsert_run(
                run_id=run_id,
                incident_id=snapshot.values["incident"]["id"],
                status=RunStatus.AWAITING_APPROVAL,
            )

    # --- admission ------------------------------------------------------------------------------

    async def admit(self, incident: Incident) -> tuple[str, bool]:
        """Bind the incident to a new run, or return the run it already has (redelivered webhook,
        re-notified alert). Returns (run_id, created)."""
        run_id = f"run-{uuid.uuid4().hex[:12]}"
        existing = await self._store.claim_incident(incident_id=incident.id, run_id=run_id)
        return (existing, False) if existing else (run_id, True)

    async def enqueue(self, incident: Incident) -> tuple[str, bool]:
        """Admit and queue for a worker. Returns (run_id, created)."""
        run_id, created = await self.admit(incident)
        if created:
            await self._store.enqueue_job(run_id=run_id, incident=incident.model_dump(mode="json"))
            await self._store.upsert_run(run_id=run_id, incident_id=incident.id, status=RunStatus.QUEUED)
        return run_id, created

    async def start(self, incident: Incident, *, run_id: str | None = None) -> RunView:
        """Synchronous triage. Without an explicit run id the incident is de-duplicated first."""
        if run_id is None:
            run_id, created = await self.admit(incident)
            if not created:
                return await self.get(run_id)
        async with self._store.run_lock(run_id):
            await self._run(incident, run_id)
        return await self.get(run_id)

    async def _run(self, incident: Incident, run_id: str) -> None:
        await self._store.upsert_run(run_id=run_id, incident_id=incident.id, status=RunStatus.RUNNING)
        await self._invoke({"run_id": run_id, "incident": incident.model_dump(mode="json")}, run_id, "triage")

    async def process_next_job(self, worker_id: str) -> str | None:
        """Claim and run one queued job. Returns its run id, or None when the queue is empty.

        A job whose run already has checkpoints (a worker died mid-run) resumes instead of restarting.
        Failures are retried up to ``MAX_JOB_ATTEMPTS`` times, each resuming from the last checkpoint.
        """
        job = await self._store.claim_job(worker_id=worker_id)
        if job is None:
            return None
        incident = Incident.model_validate(job.incident)
        try:
            async with self._store.run_lock(job.run_id):
                snapshot = await self._graph.aget_state(self._config(job.run_id))
                if not snapshot.values:
                    await self._run(incident, job.run_id)
                elif snapshot.next and not snapshot.interrupts:
                    await self._invoke(None, job.run_id, "recovery")
        except Exception as exc:
            final = job.attempts >= MAX_JOB_ATTEMPTS
            log.exception("job %s for %s failed (attempt %d)", job.id, job.run_id, job.attempts)
            await self._store.finish_job(
                job.id, status="failed" if final else "queued", error=f"{type(exc).__name__}: {exc}"[:2000]
            )
            if final:
                await self._store.upsert_run(
                    run_id=job.run_id, incident_id=incident.id, status=RunStatus.FAILED
                )
        else:
            await self._store.finish_job(job.id, status="done")
        return job.run_id

    # --- inspection -----------------------------------------------------------------------------

    async def get(self, run_id: str) -> RunView:
        snapshot = await self._graph.aget_state(self._config(run_id))
        values: dict[str, Any] = dict(snapshot.values or {})
        if not values.get("incident"):
            job = await self._store.get_job(run_id)
            if job is None:
                raise RunNotFoundError(run_id)
            status = RunStatus.FAILED if job["status"] == "failed" else RunStatus.QUEUED
            return RunView(run_id=run_id, status=status, incident=Incident.model_validate(job["incident"]))
        pending = None
        if snapshot.interrupts:
            payload = {k: v for k, v in dict(snapshot.interrupts[0].value).items() if k != "type"}
            pending = ApprovalRequest.model_validate(payload)
        status = (
            RunStatus.AWAITING_APPROVAL
            if pending
            else RunStatus(values.get("status") or RunStatus.RUNNING.value)
        )
        if not pending and snapshot.next and status is RunStatus.AWAITING_APPROVAL:
            status = RunStatus.RUNNING
        return RunView(
            run_id=run_id,
            status=status,
            outcome=Outcome(values["outcome"]) if values.get("outcome") else None,
            incident=Incident.model_validate(values["incident"]),
            diagnosis=Diagnosis.model_validate(values["diagnosis"]) if values.get("diagnosis") else None,
            evaluation=Evaluation.model_validate(values["evaluation"]) if values.get("evaluation") else None,
            pending_approval=pending,
            missing_info=MissingInfoRequest.model_validate(values["missing_info"])
            if values.get("missing_info")
            else None,
            action_result=values.get("action_result"),
            tool_log=list(values.get("tool_log") or []),
            usage=Usage.model_validate(values.get("usage") or {}),
            security_events=await self._store.list_security_events(run_id),
            attempts=int(values.get("attempts") or 0),
            degraded=list(values.get("degraded") or []),
        )

    async def state(self, run_id: str) -> dict[str, Any]:
        """Raw checkpointed values (used by evals and debugging)."""
        snapshot = await self._graph.aget_state(self._config(run_id))
        return dict(snapshot.values or {})

    async def decide(self, run_id: str, decision: ApprovalDecision, *, approver: str) -> RunView:
        async with self._store.run_lock(run_id):
            snapshot = await self._graph.aget_state(self._config(run_id))
            if not snapshot.values:
                raise RunNotFoundError(run_id)
            if not snapshot.interrupts:
                raise ApprovalGateError("this run has no pending approval")
            payload = {k: v for k, v in dict(snapshot.interrupts[0].value).items() if k != "type"}
            request = ApprovalRequest.model_validate(payload)
            in_state = ApprovalRequest.model_validate(snapshot.values.get("approval_request") or {})
            if request != in_state or request.args_digest != args_digest(request.action.arguments):
                raise ApprovalGateError("approval request does not match the checkpointed state")
            if request.action.tool not in TIER1_TOOLS:
                raise ApprovalGateError(f"{request.action.tool!r} is not human-approvable")

            interrupt_id = str(snapshot.interrupts[0].id)
            if not await self._store.record_decision(
                run_id=run_id, interrupt_id=interrupt_id, approver=approver, approved=decision.approve
            ):
                raise ApprovalGateError("this approval request has already been decided")
            resume: dict[str, Any] = {
                "approved": decision.approve,
                "approver": approver,
                "comment": decision.comment,
            }
            jti = None
            if decision.approve:
                if self._signer is None:
                    raise ApprovalGateError("this process holds no approval signing key")
                token = self._signer.issue(
                    run_id=run_id,
                    tool=request.action.tool,
                    arguments=request.action.arguments,
                    approver=approver,
                )
                resume["token"] = token
                jti = unverified_jti(token)
            await self._store.append_audit(
                actor=f"human:{approver}",
                action="approval_granted" if decision.approve else "approval_rejected",
                outcome="recorded",
                run_id=run_id,
                tool=request.action.tool,
                tier=request.tier,
                args_digest=request.args_digest,
                approval_jti=jti,
                detail={
                    "comment": decision.comment,
                    "security_review_required": request.security_review_required,
                },
            )
            await self._invoke(Command(resume=resume), run_id, "approval")
        return await self.get(run_id)

    async def resume(self, run_id: str) -> RunView:
        """Crash recovery: continue a thread from its last checkpoint (no-op if paused for a human)."""
        async with self._store.run_lock(run_id):
            await self._resume_locked(run_id)
        return await self.get(run_id)

    async def _resume_locked(self, run_id: str) -> None:
        snapshot = await self._graph.aget_state(self._config(run_id))
        if not snapshot.values:
            raise RunNotFoundError(run_id)
        if snapshot.next and not snapshot.interrupts:
            await self._invoke(None, run_id, "recovery")

    async def requeue_stale_jobs(self) -> int:
        return await self._store.requeue_stale_jobs(lease_s=self._settings.job_lease_s)

    async def recover_incomplete(self) -> list[str]:
        """Startup recovery: re-queue jobs whose worker died, and resume synchronous runs left
        ``running`` by a crash. A run another live process holds (its lock is taken) is skipped."""
        await self.requeue_stale_jobs()
        recovered = []
        for row in await self._store.list_runs(RunStatus.RUNNING):
            run_id = str(row["run_id"])
            if await self._store.get_job(run_id) is not None:
                continue  # queue-managed: the lease/reaper owns its recovery
            async with self._store.try_run_lock(run_id) as acquired:
                if not acquired:
                    continue
                try:
                    await self._resume_locked(run_id)
                except RunNotFoundError:
                    continue
            recovered.append(run_id)
        return recovered
