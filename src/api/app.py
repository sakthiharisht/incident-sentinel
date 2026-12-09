"""FastAPI: webhook ingestion, run inspection, and the human approval API."""

from __future__ import annotations

import hmac
import json
import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Any, TypeAlias

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    status,
)

from agent.service import ApprovalGateError, RunNotFoundError
from api.container import Container, open_container
from api.normalize import (
    TicketWebhook,
    from_alertmanager,
    from_github_workflow_run,
    from_ticket,
    verify_github_signature,
)
from core.config import Settings, get_settings
from core.schemas import ApprovalDecision, DeployRecord, Incident, RunStatus, RunView, SecurityEvent

log = logging.getLogger("incident_sentinel.api")
router = APIRouter()


def _container(request: Request) -> Container:
    container: Container = request.app.state.container
    return container


# A TypeAlias rather than a PEP 695 `type` statement: FastAPI needs the runtime Annotated object.
ContainerDep: TypeAlias = Annotated[Container, Depends(_container)]  # noqa: UP040


def _bearer(authorization: str | None) -> str | None:
    if authorization and authorization.startswith("Bearer "):
        return authorization.removeprefix("Bearer ").strip()
    return None


def require_ingest_token(
    container: ContainerDep, authorization: Annotated[str | None, Header()] = None
) -> None:
    expected = container.settings.ingest_token
    if expected is None:
        return
    presented = _bearer(authorization)
    if presented is None or not hmac.compare_digest(presented, expected.get_secret_value()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid ingest token")


def require_approver(container: ContainerDep, authorization: Annotated[str | None, Header()] = None) -> str:
    """Approvers authenticate with a personal bearer token; the name is what the audit log records."""
    presented = _bearer(authorization)
    if presented is not None:
        for name, secret in container.settings.approver_tokens.items():
            if hmac.compare_digest(presented, secret.get_secret_value()):
                return name
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "approver authentication required")


async def _triage(container: Container, incident: Incident, run_id: str) -> None:
    try:
        await container.service.start(incident, run_id=run_id)
    except Exception:
        log.exception("triage run %s failed", run_id)


@router.get("/healthz")
async def healthz(container: ContainerDep) -> dict[str, str]:
    return {
        "status": "ok",
        "llm_mode": container.settings.llm_mode,
        "retrieval_backend": container.settings.retrieval_backend,
    }


@router.post("/webhooks/github", status_code=status.HTTP_202_ACCEPTED)
async def github_webhook(
    request: Request,
    container: ContainerDep,
    background: BackgroundTasks,
    x_github_event: Annotated[str | None, Header()] = None,
    x_hub_signature_256: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    body = await request.body()
    secret = container.settings.github_webhook_secret
    if secret is not None and not verify_github_signature(
        secret.get_secret_value(), body, x_hub_signature_256
    ):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid webhook signature")
    if x_github_event != "workflow_run":
        return {"ignored": f"event {x_github_event!r} is not handled"}
    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "body is not JSON") from exc
    incident = from_github_workflow_run(payload)
    if incident is None:
        return {"ignored": "workflow_run is not a completed failure"}
    run_id = f"run-{uuid.uuid4().hex[:12]}"
    background.add_task(_triage, container, incident, run_id)
    return {"run_id": run_id, "incident_id": incident.id}


@router.post(
    "/webhooks/alertmanager",
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(require_ingest_token)],
)
async def alert_webhook(
    payload: dict[str, Any], container: ContainerDep, background: BackgroundTasks
) -> dict[str, Any]:
    runs = []
    for incident in from_alertmanager(payload):
        run_id = f"run-{uuid.uuid4().hex[:12]}"
        background.add_task(_triage, container, incident, run_id)
        runs.append({"run_id": run_id, "incident_id": incident.id})
    return {"runs": runs}


@router.post(
    "/webhooks/ticket", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(require_ingest_token)]
)
async def ticket_webhook(
    ticket: TicketWebhook, container: ContainerDep, background: BackgroundTasks
) -> dict[str, Any]:
    incident = from_ticket(ticket)
    run_id = f"run-{uuid.uuid4().hex[:12]}"
    background.add_task(_triage, container, incident, run_id)
    return {"run_id": run_id, "incident_id": incident.id}


@router.post(
    "/webhooks/deploy", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_ingest_token)]
)
async def deploy_webhook(record: DeployRecord, container: ContainerDep) -> dict[str, str]:
    await container.store.add_deploys([record])
    return {"recorded": record.id}


@router.post("/incidents", dependencies=[Depends(require_ingest_token)])
async def create_incident(incident: Incident, container: ContainerDep) -> RunView:
    """Synchronous triage: returns once the run pauses for approval or finishes."""
    return await container.service.start(incident)


@router.get("/runs")
async def list_runs(
    container: ContainerDep, run_status: Annotated[RunStatus | None, Query(alias="status")] = None
) -> list[dict[str, Any]]:
    return await container.store.list_runs(run_status)


@router.get("/runs/{run_id}")
async def get_run(run_id: str, container: ContainerDep) -> RunView:
    try:
        return await container.service.get(run_id)
    except RunNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found") from exc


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


@router.get("/roi")
async def roi(container: ContainerDep) -> dict[str, Any]:
    return {"summary": await container.store.roi_summary(), "runs": await container.store.roi_rows()}


@router.get("/security-events")
async def security_events(container: ContainerDep, run_id: str | None = None) -> list[SecurityEvent]:
    return await container.store.list_security_events(run_id)


@router.get("/audit/verify")
async def verify_audit(container: ContainerDep) -> dict[str, Any]:
    result = await container.store.verify_audit_chain()
    return {"valid": result.valid, "entries": result.entries, "first_bad_seq": result.first_bad_seq}


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async with open_container(resolved) as container:
            app.state.container = container
            recovered = await container.service.recover_incomplete()
            if recovered:
                log.warning(
                    "resumed %d run(s) interrupted by a previous crash: %s", len(recovered), recovered
                )
            yield

    app = FastAPI(
        title="incident-sentinel",
        version="0.1.0",
        description="Autonomous incident and CI-failure triage with human-approved actions.",
        lifespan=lifespan,
    )
    app.include_router(router)
    return app
