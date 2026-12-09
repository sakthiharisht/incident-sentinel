"""FastAPI: webhook ingestion, run inspection, the human approval API, and the approval console.

Access model:

* ingestion (``/webhooks/*``, ``POST /incidents``): GitHub HMAC or the ingest bearer token, plus a
  per-client rate limit;
* reads (``/runs``, ``/roi``, ``/security-events``, ``/audit/verify``, ``/me``): a viewer or approver
  bearer token, because run details contain incident text and logs;
* decisions (``/runs/{id}/approval``, ``/runs/{id}/resume``): an approver token;
* ``/healthz`` and the static console shell at ``/ui`` are public; the console calls the API with
  the token the operator enters.
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal, TypeAlias

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import FileResponse, Response

from agent.service import ApprovalGateError, RunNotFoundError
from agent.worker import WorkerPool
from api.container import Container, open_container
from api.normalize import (
    MAX_ALERTS_PER_PAYLOAD,
    TicketWebhook,
    from_alertmanager,
    from_github_workflow_run,
    from_ticket,
    verify_github_signature,
)
from api.ratelimit import TokenBucketLimiter, retry_after_header
from core.config import Settings, get_settings
from core.schemas import ApprovalDecision, DeployRecord, Incident, RunStatus, RunView, SecurityEvent

log = logging.getLogger("incident_sentinel.api")
router = APIRouter()
STATIC_DIR = Path(__file__).resolve().parent / "static"

_UI_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _container(request: Request) -> Container:
    container: Container = request.app.state.container
    return container


# A TypeAlias rather than a PEP 695 `type` statement: FastAPI needs the runtime Annotated object.
ContainerDep: TypeAlias = Annotated[Container, Depends(_container)]  # noqa: UP040


@dataclass(frozen=True, slots=True)
class Principal:
    name: str
    role: Literal["approver", "viewer"]


def _bearer(authorization: str | None) -> str | None:
    """The token after ``Bearer ``, verbatim. No stripping: whitespace-like bytes must never
    collapse to an empty string that could equal a misconfigured empty secret."""
    if authorization and authorization.startswith("Bearer "):
        token = authorization.removeprefix("Bearer ")
        return token or None
    return None


def _same(presented: str, secret: str) -> bool:
    # Bytes, not str: compare_digest raises on non-ASCII str (a 500 instead of a 401).
    return hmac.compare_digest(presented.encode(), secret.encode())


def _match(presented: str, tokens: dict[str, Any]) -> str | None:
    for name, secret in tokens.items():
        if _same(presented, secret.get_secret_value()):
            return str(name)
    return None


def require_viewer(
    container: ContainerDep, authorization: Annotated[str | None, Header()] = None
) -> Principal:
    """Read access: viewer or approver tokens. Run details contain untrusted incident text and logs."""
    presented = _bearer(authorization)
    if presented is not None:
        if name := _match(presented, container.settings.approver_tokens):
            return Principal(name, "approver")
        if name := _match(presented, container.settings.viewer_tokens):
            return Principal(name, "viewer")
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "viewer or approver token required")


def require_approver(container: ContainerDep, authorization: Annotated[str | None, Header()] = None) -> str:
    """Approvers authenticate with a personal bearer token; the name is what the audit log records."""
    presented = _bearer(authorization)
    if presented is not None and (name := _match(presented, container.settings.approver_tokens)):
        return name
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "approver authentication required")


def require_ingest_token(
    container: ContainerDep, authorization: Annotated[str | None, Header()] = None
) -> None:
    expected = container.settings.ingest_token
    if expected is None:
        return
    presented = _bearer(authorization)
    if presented is None or not _same(presented, expected.get_secret_value()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid ingest token")


def rate_limited(request: Request) -> None:
    limiter: TokenBucketLimiter = request.app.state.limiter
    client = request.client.host if request.client else "unknown"
    wait = limiter.check(f"{client}:{request.url.path}")
    if wait is not None:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS, "rate limit exceeded", headers=retry_after_header(wait)
        )


Viewer: TypeAlias = Annotated[Principal, Depends(require_viewer)]  # noqa: UP040
INGEST = [Depends(rate_limited), Depends(require_ingest_token)]


async def _enqueue(container: Container, incident: Incident) -> dict[str, Any]:
    run_id, created = await container.service.enqueue(incident)
    return {"run_id": run_id, "incident_id": incident.id, "duplicate": not created}


# ------------------------------------------------------------------------------------- ingestion


@router.get("/healthz")
async def healthz(container: ContainerDep) -> dict[str, str]:
    return {
        "status": "ok",
        "llm_mode": container.settings.llm_mode,
        "retrieval_backend": container.settings.retrieval_backend,
    }


@router.post("/webhooks/github", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(rate_limited)])
async def github_webhook(
    request: Request,
    container: ContainerDep,
    x_github_event: Annotated[str | None, Header()] = None,
    x_hub_signature_256: Annotated[str | None, Header()] = None,
    authorization: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    body = await request.body()
    secret = container.settings.github_webhook_secret
    if secret is not None:
        if not verify_github_signature(secret.get_secret_value(), body, x_hub_signature_256):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid webhook signature")
    else:
        # Without a webhook secret, fall back to the ingest token (prod requires both).
        require_ingest_token(container, authorization)
    if x_github_event != "workflow_run":
        return {"ignored": f"event {x_github_event!r} is not handled"}
    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "body is not JSON") from exc
    incident = from_github_workflow_run(payload)
    if incident is None:
        return {"ignored": "workflow_run is not a completed failure"}
    return await _enqueue(container, incident)


@router.post("/webhooks/alertmanager", status_code=status.HTTP_202_ACCEPTED, dependencies=INGEST)
async def alert_webhook(payload: dict[str, Any], container: ContainerDep) -> dict[str, Any]:
    if len(payload.get("alerts") or []) > MAX_ALERTS_PER_PAYLOAD:
        # One request must not fan out into an unbounded number of paid triage runs.
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, f"at most {MAX_ALERTS_PER_PAYLOAD} alerts")
    return {"runs": [await _enqueue(container, incident) for incident in from_alertmanager(payload)]}


@router.post("/webhooks/ticket", status_code=status.HTTP_202_ACCEPTED, dependencies=INGEST)
async def ticket_webhook(ticket: TicketWebhook, container: ContainerDep) -> dict[str, Any]:
    return await _enqueue(container, from_ticket(ticket))


@router.post("/webhooks/deploy", status_code=status.HTTP_201_CREATED, dependencies=INGEST)
async def deploy_webhook(record: DeployRecord, container: ContainerDep) -> dict[str, str]:
    await container.store.add_deploys([record])
    return {"recorded": record.id}


@router.post("/incidents", dependencies=INGEST)
async def create_incident(incident: Incident, container: ContainerDep) -> RunView:
    """Synchronous triage: returns once the run pauses for approval or finishes. Idempotent per
    incident id: re-posting the same incident returns the existing run."""
    return await container.service.start(incident)


# ------------------------------------------------------------------------------------------ reads


@router.get("/me")
async def me(principal: Viewer) -> dict[str, str]:
    return {"name": principal.name, "role": principal.role}


@router.get("/runs")
async def list_runs(
    container: ContainerDep,
    _: Viewer,
    run_status: Annotated[RunStatus | None, Query(alias="status")] = None,
) -> list[dict[str, Any]]:
    return await container.store.list_runs(run_status)


@router.get("/runs/{run_id}")
async def get_run(run_id: str, container: ContainerDep, _: Viewer) -> RunView:
    try:
        return await container.service.get(run_id)
    except RunNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found") from exc


@router.get("/roi")
async def roi(container: ContainerDep, _: Viewer) -> dict[str, Any]:
    return {"summary": await container.store.roi_summary(), "runs": await container.store.roi_rows()}


@router.get("/security-events")
async def security_events(
    container: ContainerDep, _: Viewer, run_id: str | None = None
) -> list[SecurityEvent]:
    return await container.store.list_security_events(run_id)


@router.get("/audit/verify")
async def verify_audit(container: ContainerDep, _: Viewer) -> dict[str, Any]:
    result = await container.store.verify_audit_chain()
    return {
        "valid": result.valid,
        "entries": result.entries,
        "first_bad_seq": result.first_bad_seq,
        "head_seq": result.head_seq,
        "head_hash": result.head_hash,
    }


# -------------------------------------------------------------------------------------- decisions


@router.post("/runs/{run_id}/approval")
async def decide(
    run_id: str,
    decision: ApprovalDecision,
    container: ContainerDep,
    approver: Annotated[str, Depends(require_approver)],
) -> RunView:
    try:
        return await container.service.decide(run_id, decision, approver=approver)
    except RunNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found") from exc
    except ApprovalGateError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc


@router.post("/runs/{run_id}/resume")
async def resume(
    run_id: str, container: ContainerDep, _: Annotated[str, Depends(require_approver)]
) -> RunView:
    try:
        return await container.service.resume(run_id)
    except RunNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found") from exc


# ---------------------------------------------------------------------------------------- console


@router.get("/ui", include_in_schema=False)
async def console() -> Response:
    return FileResponse(STATIC_DIR / "approvals.html", media_type="text/html", headers=_UI_HEADERS)


@router.get("/ui/app.js", include_in_schema=False)
async def console_js() -> Response:
    return FileResponse(STATIC_DIR / "approvals.js", media_type="text/javascript", headers=_UI_HEADERS)


@router.get("/ui/app.css", include_in_schema=False)
async def console_css() -> Response:
    return FileResponse(STATIC_DIR / "approvals.css", media_type="text/css", headers=_UI_HEADERS)


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.limiter = TokenBucketLimiter(per_minute=resolved.rate_limit_per_minute)
        if resolved.ingest_token is None and resolved.github_webhook_secret is None:
            log.warning("ingestion is unauthenticated: set SENTINEL_INGEST_TOKEN (required when env=prod)")
        async with open_container(resolved) as container:
            app.state.container = container
            recovered = await container.service.recover_incomplete()
            if recovered:
                log.warning(
                    "resumed %d run(s) interrupted by a previous crash: %s", len(recovered), recovered
                )
            workers: asyncio.Task[None] | None = None
            if resolved.run_workers:
                pool = WorkerPool(
                    container.service,
                    concurrency=resolved.worker_concurrency,
                    poll_interval_s=resolved.worker_poll_interval_s,
                    lease_s=resolved.job_lease_s,
                )
                workers = asyncio.create_task(pool.run(), name="triage-workers")
            try:
                yield
            finally:
                if workers is not None:
                    workers.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await workers

    app = FastAPI(
        title="incident-sentinel",
        version="0.1.0",
        description="Autonomous incident and CI-failure triage with human-approved actions.",
        lifespan=lifespan,
    )
    app.include_router(router)
    return app
