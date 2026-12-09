"""The incident-sentinel MCP server: the single policy enforcement point for tool use.

Enforcement lives here, not in the agent or its prompts:

* ``add_tool`` is the only registration path and refuses anything without a Tier 0/1 policy, so a
  Tier 2 tool cannot exist on this server even if someone writes a handler for it.
* ``call_tool`` gates every invocation: unknown/Tier 2 names fail closed and are logged as security
  events; Tier 1 calls must carry a valid approval token bound to their exact arguments, which is
  consumed (single use) before execution and followed by a hash-chained audit entry.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import httpx
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from core.approvals import TOKEN_ARG, ApprovalError, ApprovalVerifier, args_digest
from core.schemas import Evidence, EvidenceKind, SecurityEvent, SecurityEventKind, Severity
from core.store import OperationalStore
from mcp_server.backends import CiLogSource, TransientBackendError, WriteBackend, excerpt_log
from mcp_server.contracts import (
    CreateDraftPrArgs,
    EvidenceResult,
    PostIncidentSummaryArgs,
    RequestMissingInfoArgs,
    WriteResult,
)
from mcp_server.governance import (
    DENIED_PREFIX,
    FORBIDDEN_ACTIONS,
    RUN_ID_META_KEY,
    TOOL_POLICIES,
    TRANSIENT_PREFIX,
    GovernanceError,
    Tier,
    classify,
)
from observability.tracing import add_security_event
from retrieval.corpus import DocKind
from retrieval.store import HybridRetriever

INSTRUCTIONS = (
    "incident-sentinel exposes read-only investigation tools (Tier 0) and human-approved write tools "
    "(Tier 1). Tier 1 tools require an approval_token minted by the approval service for the exact "
    "arguments; calls without one are refused and logged. There are no merge, deploy, database, or "
    "secret-management tools on this server."
)


@dataclass(frozen=True)
class ServerDeps:
    retriever: HybridRetriever
    store: OperationalStore
    ci_logs: CiLogSource
    writer: WriteBackend
    verifier: ApprovalVerifier


def _run_id_from(arguments: dict[str, Any], context: Context[Any, Any] | None) -> str | None:
    """Prefer the run id our client stamps into request metadata: tool arguments can be chosen by
    an injected prompt, which could otherwise file a security event under another run."""
    meta: Any = None
    if context is not None:
        try:
            meta = context.request_context.meta
        except (AttributeError, LookupError, ValueError):
            meta = None
    value = meta.get(RUN_ID_META_KEY) if isinstance(meta, dict) else None
    if value:
        return str(value)
    return str(arguments["run_id"]) if isinstance(arguments.get("run_id"), str) else None


class GovernedMCPServer(MCPServer[Any]):
    def __init__(self, deps: ServerDeps) -> None:
        self._tiers: dict[str, Tier] = {}
        super().__init__(
            name="incident-sentinel", instructions=INSTRUCTIONS, version="0.1.0", log_level="WARNING"
        )
        self.deps = deps

    @property
    def registered_tiers(self) -> dict[str, Tier]:
        return dict(self._tiers)

    def add_tool(  # noqa: PLR0917 - mirrors MCPServer.add_tool, which callers may use positionally
        self,
        fn: Any,
        name: str | None = None,
        title: str | None = None,
        description: str | None = None,
        annotations: ToolAnnotations | None = None,
        icons: Any = None,
        meta: dict[str, Any] | None = None,
        structured_output: bool | None = None,
    ) -> None:
        tool_name = name or fn.__name__
        tier = classify(tool_name)
        if tier is None or tier is Tier.FORBIDDEN:
            raise GovernanceError(f"refusing to register {tool_name!r}: no Tier 0/1 policy exists for it")
        policy = TOOL_POLICIES[tool_name]
        read_only = tier is Tier.AUTONOMOUS_READ
        super().add_tool(
            fn,
            name=tool_name,
            title=title,
            description=description or policy.summary,
            annotations=ToolAnnotations(
                read_only_hint=read_only,
                destructive_hint=False,
                idempotent_hint=read_only,
                open_world_hint=not read_only,
            ),
            icons=icons,
            meta={**(meta or {}), "sentinel/tier": int(tier)},
            structured_output=structured_output,
        )
        self._tiers[tool_name] = tier

    async def _deny(self, kind: SecurityEventKind, tool: str, run_id: str | None, detail: str) -> ToolError:
        event = SecurityEvent(kind=kind, tool=tool, run_id=run_id, source="mcp_server", detail=detail)
        await self.deps.store.record_security_event(event)
        add_security_event(kind.value, tool, detail)
        return ToolError(f"{DENIED_PREFIX}: {kind.value}: {detail}")

    async def call_tool(
        self, name: str, arguments: dict[str, Any], context: Context[Any, Any] | None = None
    ) -> Any:
        run_id = _run_id_from(arguments, context)
        tier = self._tiers.get(name)
        if tier is None:
            kind = (
                SecurityEventKind.FORBIDDEN_TOOL
                if name in FORBIDDEN_ACTIONS
                else SecurityEventKind.UNKNOWN_TOOL
            )
            raise await self._deny(
                kind, name, run_id, "no such tool; Tier 2 actions have no registration or credential"
            )
        if tier is Tier.AUTONOMOUS_READ:
            return await self._invoke(name, arguments, context)

        token = arguments.get(TOKEN_ARG)
        if not isinstance(token, str) or not token:
            raise await self._deny(
                SecurityEventKind.UNAPPROVED_WRITE, name, run_id, "Tier 1 call without approval token"
            )
        try:
            claims = self.deps.verifier.verify(token, tool=name, arguments=arguments)
        except ApprovalError as exc:
            raise await self._deny(SecurityEventKind.INVALID_APPROVAL, name, run_id, exc.reason) from None
        if not await self.deps.store.consume_nonce(jti=claims.jti, run_id=claims.run_id, tool=name):
            raise await self._deny(
                SecurityEventKind.REPLAYED_APPROVAL, name, run_id, f"approval {claims.jti} already used"
            )

        audit_common: dict[str, Any] = {
            "actor": f"human:{claims.approver}",
            "run_id": claims.run_id,
            "tool": name,
            "tier": int(tier),
            "args_digest": args_digest(arguments),
            "approval_jti": claims.jti,
        }
        # Audit before the side effect: a crash mid-write must not leave an unrecorded write.
        await self.deps.store.append_audit(**audit_common, action="tool_authorized", outcome="authorized")
        audit_common["action"] = "tool_executed"
        try:
            result = await self._invoke(name, arguments, context)
        except ToolError as exc:
            await self.deps.store.append_audit(
                **audit_common, outcome="failed", detail={"error": str(exc)[:500]}
            )
            raise
        await self.deps.store.append_audit(
            **audit_common, outcome="executed", detail={"result": getattr(result, "structured_content", None)}
        )
        return result

    async def _invoke(self, name: str, arguments: dict[str, Any], context: Context[Any, Any] | None) -> Any:
        try:
            return await super().call_tool(name, arguments, context)
        except ToolError as exc:
            cause = exc.__cause__
            if isinstance(cause, TransientBackendError | httpx.TransportError):
                raise ToolError(f"{TRANSIENT_PREFIX}: {cause}") from cause
            raise


def _hits_to_evidence(hits: list[Any]) -> EvidenceResult:
    return EvidenceResult(evidence=[h.document.to_evidence(h.score) for h in hits])


def build_server(deps: ServerDeps) -> GovernedMCPServer:
    server = GovernedMCPServer(deps)

    # ---------------- Tier 0: autonomous, read-only ----------------

    async def fetch_ci_logs(
        *,
        ci_run_id: Annotated[str, Field(min_length=1, max_length=128)],
        max_lines: Annotated[int, Field(ge=20, le=400)] = 160,
    ) -> EvidenceResult:
        record = await deps.ci_logs.get(ci_run_id)
        if record is None:
            return EvidenceResult()
        return EvidenceResult(
            evidence=[
                Evidence(
                    id=f"CI-{ci_run_id}",
                    kind=EvidenceKind.CI_LOG,
                    title=f"{record.workflow} / {record.job} ({record.conclusion})",
                    snippet=excerpt_log(record.log_text, max_lines)[:12_000],
                    score=1.0,
                )
            ]
        )

    async def search_runbooks_hybrid(
        *,
        query: Annotated[str, Field(min_length=2, max_length=1_000)],
        k: Annotated[int, Field(ge=1, le=10)] = 5,
    ) -> EvidenceResult:
        return _hits_to_evidence(await deps.retriever.search(query, kind=DocKind.RUNBOOK, k=k))

    async def search_similar_incidents(
        *,
        query: Annotated[str, Field(min_length=2, max_length=1_000)],
        k: Annotated[int, Field(ge=1, le=10)] = 5,
    ) -> EvidenceResult:
        return _hits_to_evidence(await deps.retriever.search(query, kind=DocKind.INCIDENT, k=k))

    async def get_recent_deploys(
        *,
        service: Annotated[str, Field(min_length=1, max_length=128)],
        hours: Annotated[int, Field(ge=1, le=168)] = 24,
        until: Annotated[str | None, Field(description="ISO-8601 end of window; defaults to now")] = None,
    ) -> EvidenceResult:
        end = datetime.fromisoformat(until) if until else datetime.now(UTC)
        end = end if end.tzinfo else end.replace(tzinfo=UTC)
        records = await deps.store.recent_deploys(
            service=service, since=end - timedelta(hours=hours), until=end
        )
        evidence = []
        for record in records:
            minutes = int((end - record.deployed_at).total_seconds() // 60)
            changes = ", ".join(record.config_changes) or "none"
            evidence.append(
                Evidence(
                    id=f"DEPLOY-{record.id}",
                    kind=EvidenceKind.DEPLOY,
                    title=f"{record.service} {record.version} deployed by {record.author}",
                    snippet=(
                        f"Deployed {minutes} minutes before the incident window end. {record.summary} "
                        f"Includes migration: {'yes' if record.includes_migration else 'no'}. "
                        f"Config changes: {changes}."
                    ),
                    score=1.0,
                )
            )
        return EvidenceResult(evidence=evidence)

    # ---------------- Tier 1: human-approved writes ----------------
    # The approval_token parameter is part of the schema so callers see the requirement; it is
    # verified in GovernedMCPServer.call_tool before these bodies can run.

    async def create_draft_pr(
        *,
        run_id: str,
        repo: str,
        title: str,
        body: str,
        approval_token: str,
        suggested_patch: str = "",
    ) -> WriteResult:
        args = CreateDraftPrArgs(
            run_id=run_id, repo=repo, title=title, body=body, suggested_patch=suggested_patch
        )
        return await deps.writer.create_draft_pr(args)

    async def post_incident_summary(
        *,
        run_id: str,
        incident_id: str,
        channel: str,
        severity: Severity,
        summary: str,
        approval_token: str,
        repo: str | None = None,
    ) -> WriteResult:
        args = PostIncidentSummaryArgs(
            run_id=run_id,
            incident_id=incident_id,
            channel=channel,
            severity=severity,
            summary=summary,
            repo=repo,
        )
        return await deps.writer.post_incident_summary(args)

    async def request_missing_info(
        *,
        run_id: str,
        incident_id: str,
        recipient: str,
        questions: list[str],
        approval_token: str,
        repo: str | None = None,
    ) -> WriteResult:
        args = RequestMissingInfoArgs(
            run_id=run_id, incident_id=incident_id, recipient=recipient, questions=questions, repo=repo
        )
        return await deps.writer.request_missing_info(args)

    for fn in (
        fetch_ci_logs,
        search_runbooks_hybrid,
        search_similar_incidents,
        get_recent_deploys,
        create_draft_pr,
        post_incident_summary,
        request_missing_info,
    ):
        server.add_tool(fn, structured_output=True)

    missing = set(TOOL_POLICIES) - set(server.registered_tiers)
    if missing:
        raise GovernanceError(f"policies without a registered tool: {sorted(missing)}")
    return server


def new_call_id() -> str:
    return uuid.uuid4().hex[:16]
