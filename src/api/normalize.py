"""Webhook payloads -> normalized ``Incident``s. Everything copied from a payload is untrusted."""

from __future__ import annotations

import hashlib
import hmac
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from core.schemas import Incident, IncidentSource

_FAILED_CONCLUSIONS = frozenset({"failure", "timed_out", "startup_failure"})
MAX_ALERTS_PER_PAYLOAD = 50


def verify_github_signature(secret: str, body: bytes, header: str | None) -> bool:
    """``X-Hub-Signature-256: sha256=<hex hmac>``, compared in constant time."""
    if not header or not header.startswith("sha256="):
        return False
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode(), header.removeprefix("sha256=").encode())


def _ts(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def from_github_workflow_run(payload: dict[str, Any]) -> Incident | None:
    """A completed, failed ``workflow_run`` event becomes a CI incident; anything else is ignored."""
    run = payload.get("workflow_run") or {}
    if payload.get("action") != "completed" or run.get("conclusion") not in _FAILED_CONCLUSIONS:
        return None
    repo = str((payload.get("repository") or {}).get("full_name") or "")
    if not repo or not run.get("id"):
        return None
    commit = run.get("head_commit") or {}
    body = "\n".join(
        [
            f"Workflow {run.get('name')!s} concluded {run.get('conclusion')!s} "
            f"on branch {run.get('head_branch')!s}.",
            f"Commit {str(run.get('head_sha', ''))[:12]}: {str(commit.get('message', '')).strip()}",
            f"Run: {run.get('html_url', '')!s}",
        ]
    )
    return Incident(
        id=f"gha-{repo.replace('/', '-')}-{run['id']}"[:128],
        source=IncidentSource.GITHUB_ACTIONS,
        title=f"CI failure: {run.get('name') or 'workflow'} on {run.get('head_branch') or 'unknown branch'}"[
            :500
        ],
        repo=repo,
        ci_run_id=f"{repo}/{run['id']}",
        body=body,
        labels={
            "branch": str(run.get("head_branch") or ""),
            "event": str(run.get("event") or ""),
            "actor": str((run.get("actor") or {}).get("login") or ""),
        },
        received_at=_ts(run.get("updated_at")) or datetime.now().astimezone(),
    )


def from_alertmanager(payload: dict[str, Any]) -> list[Incident]:
    """One incident per firing alert (Alertmanager webhook v4)."""
    incidents: list[Incident] = []
    common = payload.get("commonLabels") or {}
    for alert in payload.get("alerts") or []:
        if alert.get("status") != "firing":
            continue
        labels = {str(k): str(v) for k, v in {**common, **(alert.get("labels") or {})}.items()}
        annotations = alert.get("annotations") or {}
        fingerprint = str(
            alert.get("fingerprint") or hashlib.sha256(repr(sorted(labels.items())).encode()).hexdigest()[:16]
        )
        # Alertmanager re-notifies a firing alert every repeat_interval with the same fingerprint and
        # startsAt: those map to one incident (and one run); a new firing episode is a new incident.
        started = _ts(alert.get("startsAt"))
        episode = f"-{started.astimezone(UTC):%Y%m%dT%H%M%SZ}" if started else ""
        incidents.append(
            Incident(
                id=f"alert-{fingerprint}{episode}"[:128],
                source=IncidentSource.ALERT,
                title=str(annotations.get("summary") or labels.get("alertname") or "alert firing")[:500],
                service=labels.get("service") or labels.get("app") or labels.get("job"),
                body=str(annotations.get("description") or ""),
                labels=labels,
                received_at=started or datetime.now().astimezone(),
            )
        )
    return incidents


class TicketWebhook(BaseModel):
    id: str = Field(min_length=1, max_length=100)
    title: str = Field(min_length=1, max_length=500)
    description: str = Field(default="", max_length=100_000)
    reporter: str | None = None
    service: str | None = None
    repo: str | None = None
    priority: str | None = None
    created_at: datetime | None = None


def from_ticket(ticket: TicketWebhook) -> Incident:
    labels = {k: v for k, v in {"reporter": ticket.reporter, "priority": ticket.priority}.items() if v}
    return Incident(
        id=f"ticket-{ticket.id}",
        source=IncidentSource.TICKET,
        title=ticket.title,
        service=ticket.service,
        repo=ticket.repo,
        body=ticket.description,
        labels=labels,
        received_at=ticket.created_at or datetime.now().astimezone(),
    )
