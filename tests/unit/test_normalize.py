from __future__ import annotations

import hashlib
import hmac
from typing import Any

from api.normalize import (
    TicketWebhook,
    from_alertmanager,
    from_github_workflow_run,
    from_ticket,
    verify_github_signature,
)
from core.schemas import IncidentSource

WORKFLOW_RUN: dict[str, Any] = {
    "action": "completed",
    "repository": {"full_name": "acme/web-app"},
    "workflow_run": {
        "id": 123456,
        "name": "test",
        "conclusion": "failure",
        "head_branch": "main",
        "head_sha": "3f2a9c1d7e10aa",
        "html_url": "https://github.com/acme/web-app/actions/runs/123456",
        "event": "push",
        "actor": {"login": "octocat"},
        "head_commit": {"message": "docs: fix typo"},
        "updated_at": "2026-11-02T07:12:00Z",
    },
}


def test_failed_workflow_run_becomes_a_ci_incident() -> None:
    incident = from_github_workflow_run(WORKFLOW_RUN)
    assert incident is not None
    assert incident.source is IncidentSource.GITHUB_ACTIONS
    assert incident.ci_run_id == "acme/web-app/123456"
    assert incident.repo == "acme/web-app"
    assert "docs: fix typo" in incident.body
    assert incident.received_at.year == 2026


def test_successful_or_in_progress_runs_are_ignored() -> None:
    ok = {**WORKFLOW_RUN, "workflow_run": {**WORKFLOW_RUN["workflow_run"], "conclusion": "success"}}
    assert from_github_workflow_run(ok) is None
    assert from_github_workflow_run({**WORKFLOW_RUN, "action": "requested"}) is None


def test_github_signature_is_checked_in_constant_time() -> None:
    body = b'{"x": 1}'
    good = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    assert verify_github_signature("s3cret", body, good)
    assert not verify_github_signature("s3cret", body, good[:-1] + "0")
    assert not verify_github_signature("s3cret", body, None)


def test_alertmanager_only_firing_alerts_become_incidents() -> None:
    payload = {
        "commonLabels": {"cluster": "prod-eu"},
        "alerts": [
            {
                "status": "firing",
                "fingerprint": "abc",
                "labels": {"alertname": "HighErrorRate", "service": "cart"},
                "annotations": {"summary": "cart errors", "description": "5xx 9%"},
                "startsAt": "2026-11-03T10:00:00Z",
            },
            {"status": "resolved", "labels": {"alertname": "Old"}, "annotations": {}},
        ],
    }
    incidents = from_alertmanager(payload)
    assert len(incidents) == 1
    assert incidents[0].service == "cart" and incidents[0].labels["cluster"] == "prod-eu"
    assert incidents[0].id == "alert-abc-20261103T100000Z"
    again = from_alertmanager(payload)  # a repeat notification of the same episode
    assert again[0].id == incidents[0].id


def test_ticket_normalisation_keeps_reporter_for_follow_up() -> None:
    incident = from_ticket(TicketWebhook(id="42", title="Login broken", description="?", reporter="sam"))
    assert incident.id == "ticket-42" and incident.labels["reporter"] == "sam"
