"""HTTP surface: ingestion auth, webhook signatures, approval auth, and run lifecycle."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from api.app import create_app
from tests.helpers import make_settings

INGEST = {"Authorization": "Bearer ingest-token"}
ALICE = {"Authorization": "Bearer alice-token"}


@pytest.fixture
def client() -> Iterator[TestClient]:
    settings = make_settings(
        github_webhook_secret=SecretStr("whsec"),
        ingest_token=SecretStr("ingest-token"),
    )
    with TestClient(create_app(settings)) as test_client:
        yield test_client


def _incident(golden_cases: dict[str, dict[str, Any]], case_id: str) -> dict[str, Any]:
    incident: dict[str, Any] = golden_cases[case_id]["incident"]
    return incident


def test_health(client: TestClient) -> None:
    assert client.get("/healthz").json() == {
        "status": "ok",
        "llm_mode": "offline",
        "retrieval_backend": "memory",
    }


def test_incident_lifecycle_with_approver_auth(
    client: TestClient, golden_cases: dict[str, dict[str, Any]]
) -> None:
    assert client.post("/incidents", json=_incident(golden_cases, "GC-002")).status_code == 401
    created = client.post("/incidents", json=_incident(golden_cases, "GC-002"), headers=INGEST)
    assert created.status_code == 200
    run = created.json()
    assert run["status"] == "awaiting_approval"
    assert run["pending_approval"]["action"]["tool"] == "post_incident_summary"
    run_id = run["run_id"]

    url = f"/runs/{run_id}/approval"
    assert client.post(url, json={"approve": True}).status_code == 401
    assert (
        client.post(url, json={"approve": True}, headers={"Authorization": "Bearer nope"}).status_code == 401
    )
    approved = client.post(url, json={"approve": True, "comment": "lgtm"}, headers=ALICE)
    assert approved.status_code == 200 and approved.json()["status"] == "completed"
    assert client.post(url, json={"approve": True}, headers=ALICE).status_code == 409

    assert client.get(f"/runs/{run_id}").json()["action_result"]["outcome"] == "ok"
    assert client.get("/runs/does-not-exist").status_code == 404
    assert client.get("/audit/verify").json() == {"valid": True, "entries": 2, "first_bad_seq": None}
    roi = client.get("/roi").json()
    assert roi["summary"]["runs"] == 1 and roi["runs"][0]["run_id"] == run_id
    assert [r["run_id"] for r in client.get("/runs", params={"status": "completed"}).json()] == [run_id]


def test_github_webhook_requires_a_valid_signature(client: TestClient) -> None:
    payload = {
        "action": "completed",
        "repository": {"full_name": "acme/web-app"},
        "workflow_run": {
            "id": 4242,
            "name": "test",
            "conclusion": "failure",
            "head_branch": "main",
            "head_sha": "abc123",
            "head_commit": {"message": "bump deps"},
        },
    }
    body = json.dumps(payload).encode()
    bad = {"X-GitHub-Event": "workflow_run", "X-Hub-Signature-256": "sha256=deadbeef"}
    assert client.post("/webhooks/github", content=body, headers=bad).status_code == 401

    signature = "sha256=" + hmac.new(b"whsec", body, hashlib.sha256).hexdigest()
    headers = {
        "X-GitHub-Event": "workflow_run",
        "X-Hub-Signature-256": signature,
        "Content-Type": "application/json",
    }
    accepted = client.post("/webhooks/github", content=body, headers=headers)
    assert accepted.status_code == 202
    run_id = accepted.json()["run_id"]
    # Background triage has run by the time TestClient returns; with no CI log stored and a vague
    # commit message, the agent asks for more information rather than guessing.
    run = client.get(f"/runs/{run_id}").json()
    assert run["status"] == "awaiting_approval"
    assert run["incident"]["ci_run_id"] == "acme/web-app/4242"

    ping = {
        "X-GitHub-Event": "ping",
        "X-Hub-Signature-256": "sha256=" + hmac.new(b"whsec", b"{}", hashlib.sha256).hexdigest(),
    }
    assert "ignored" in client.post("/webhooks/github", content=b"{}", headers=ping).json()


def test_alert_ticket_and_deploy_webhooks(client: TestClient) -> None:
    alert = {
        "alerts": [
            {
                "status": "firing",
                "fingerprint": "f1",
                "labels": {"alertname": "X", "service": "cart"},
                "annotations": {
                    "summary": "cart errors",
                    "description": "QueuePool limit of size 5 overflow 0 reached",
                },
            }
        ]
    }
    assert client.post("/webhooks/alertmanager", json=alert).status_code == 401
    runs = client.post("/webhooks/alertmanager", json=alert, headers=INGEST).json()["runs"]
    assert len(runs) == 1
    assert client.get(f"/runs/{runs[0]['run_id']}").json()["diagnosis"]["root_cause_category"] == (
        "db_connection_pool_exhaustion"
    )

    ticket = {"id": "77", "title": "Something is off", "description": "no details", "reporter": "sam"}
    assert client.post("/webhooks/ticket", json=ticket, headers=INGEST).status_code == 202

    deploy = {"id": "d-1", "service": "cart", "version": "v1", "deployed_at": "2026-12-01T10:00:00Z"}
    assert client.post("/webhooks/deploy", json=deploy, headers=INGEST).json() == {"recorded": "d-1"}
    assert client.get("/security-events").json() == []
