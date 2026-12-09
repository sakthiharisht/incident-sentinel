"""HTTP surface: access model, webhook signatures, queue-backed ingestion, de-duplication, rate
limiting, and the approval console."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from api.app import create_app
from tests.helpers import ALICE_TOKEN, INGEST_TOKEN, VIEWER_TOKEN, WEBHOOK_SECRET, make_settings

INGEST = {"Authorization": f"Bearer {INGEST_TOKEN}"}
ALICE = {"Authorization": f"Bearer {ALICE_TOKEN}"}
VIEWER = {"Authorization": f"Bearer {VIEWER_TOKEN}"}


def _client(**overrides: Any) -> TestClient:
    options: dict[str, Any] = {
        "github_webhook_secret": SecretStr(WEBHOOK_SECRET),
        "ingest_token": SecretStr(INGEST_TOKEN),
        "viewer_tokens": {"dashboard": SecretStr(VIEWER_TOKEN)},
        "worker_poll_interval_s": 0.05,
    }
    options.update(overrides)
    return TestClient(create_app(make_settings(**options)))


@pytest.fixture
def client() -> Iterator[TestClient]:
    with _client() as test_client:
        yield test_client


def _wait(client: TestClient, run_id: str, timeout: float = 15.0) -> dict[str, Any]:
    """Queued runs are processed by background workers; poll until one leaves the queue."""
    deadline = time.monotonic() + timeout
    while True:
        run: dict[str, Any] = client.get(f"/runs/{run_id}", headers=VIEWER).json()
        if run["status"] not in ("queued", "running") or time.monotonic() > deadline:
            return run
        time.sleep(0.05)


def _incident(golden_cases: dict[str, dict[str, Any]], case_id: str) -> dict[str, Any]:
    incident: dict[str, Any] = golden_cases[case_id]["incident"]
    return incident


def test_health_and_console_are_public_and_hardened(client: TestClient) -> None:
    assert client.get("/healthz").json() == {
        "status": "ok",
        "llm_mode": "offline",
        "retrieval_backend": "memory",
    }
    page = client.get("/ui")
    assert page.status_code == 200 and "approval console" in page.text
    csp = page.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "frame-ancestors 'none'" in csp
    script = client.get("/ui/app.js")
    assert script.headers["content-type"].startswith("text/javascript")
    # Untrusted text is only ever rendered via textContent: no HTML sinks anywhere in the console.
    assert not re.search(r"\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML|document\.write", script.text)
    assert client.get("/ui/app.css").status_code == 200


@pytest.mark.parametrize("path", ["/runs", "/runs/x", "/roi", "/security-events", "/audit/verify", "/me"])
def test_reads_require_a_viewer_or_approver_token(client: TestClient, path: str) -> None:
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"Authorization": "Bearer nope"}).status_code == 401
    assert client.get(path, headers=INGEST).status_code == 401  # ingest tokens cannot read
    assert client.get(path, headers=VIEWER).status_code in (200, 404)


def test_viewers_read_but_cannot_decide(client: TestClient, golden_cases: dict[str, dict[str, Any]]) -> None:
    assert client.get("/me", headers=VIEWER).json() == {"name": "dashboard", "role": "viewer"}
    assert client.get("/me", headers=ALICE).json() == {"name": "alice", "role": "approver"}
    run = client.post("/incidents", json=_incident(golden_cases, "GC-002"), headers=INGEST).json()
    assert (
        client.post(f"/runs/{run['run_id']}/approval", json={"approve": True}, headers=VIEWER).status_code
        == 401
    )


def test_incident_lifecycle_and_idempotency(
    client: TestClient, golden_cases: dict[str, dict[str, Any]]
) -> None:
    incident = _incident(golden_cases, "GC-002")
    assert client.post("/incidents", json=incident).status_code == 401
    run = client.post("/incidents", json=incident, headers=INGEST).json()
    assert run["status"] == "awaiting_approval"
    assert run["pending_approval"]["action"]["tool"] == "post_incident_summary"
    run_id = run["run_id"]
    assert client.post("/incidents", json=incident, headers=INGEST).json()["run_id"] == run_id  # deduplicated

    url = f"/runs/{run_id}/approval"
    assert client.post(url, json={"approve": True}).status_code == 401
    approved = client.post(url, json={"approve": True, "comment": "lgtm"}, headers=ALICE)
    assert approved.status_code == 200 and approved.json()["status"] == "completed"
    assert client.post(url, json={"approve": True}, headers=ALICE).status_code == 409

    assert client.get(f"/runs/{run_id}", headers=VIEWER).json()["action_result"]["outcome"] == "ok"
    assert client.get("/runs/does-not-exist", headers=VIEWER).status_code == 404
    chain = client.get("/audit/verify", headers=VIEWER).json()
    assert chain["valid"] is True and chain["first_bad_seq"] is None
    assert chain["entries"] == 3 and chain["head_seq"] == 3 and len(chain["head_hash"]) == 64
    roi = client.get("/roi", headers=VIEWER).json()
    assert roi["summary"]["runs"] == 1 and roi["runs"][0]["run_id"] == run_id
    completed = client.get("/runs", params={"status": "completed"}, headers=VIEWER).json()
    assert [r["run_id"] for r in completed] == [run_id]


def _signed(payload: dict[str, Any], event: str = "workflow_run") -> tuple[bytes, dict[str, str]]:
    body = json.dumps(payload).encode()
    signature = "sha256=" + hmac.new(WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
    return body, {
        "X-GitHub-Event": event,
        "X-Hub-Signature-256": signature,
        "Content-Type": "application/json",
    }


WORKFLOW_RUN = {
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


def test_github_webhook_is_verified_queued_and_deduplicated(client: TestClient) -> None:
    body, headers = _signed(WORKFLOW_RUN)
    bad = {**headers, "X-Hub-Signature-256": "sha256=deadbeef"}
    assert client.post("/webhooks/github", content=body, headers=bad).status_code == 401

    accepted = client.post("/webhooks/github", content=body, headers=headers)
    assert accepted.status_code == 202 and accepted.json()["duplicate"] is False
    run_id = accepted.json()["run_id"]
    # GitHub redelivers on timeouts: the same workflow run maps onto the same triage run.
    redelivery = client.post("/webhooks/github", content=body, headers=headers).json()
    assert redelivery == {"run_id": run_id, "incident_id": accepted.json()["incident_id"], "duplicate": True}

    run = _wait(client, run_id)
    # No CI log stored and a vague commit message: the agent asks rather than guessing.
    assert run["status"] == "awaiting_approval"
    assert run["incident"]["ci_run_id"] == "acme/web-app/4242"

    ping_body, ping_headers = _signed({}, event="ping")
    assert "ignored" in client.post("/webhooks/github", content=ping_body, headers=ping_headers).json()


def test_alert_ticket_and_deploy_webhooks(client: TestClient) -> None:
    alert = {
        "alerts": [
            {
                "status": "firing",
                "fingerprint": "f1",
                "startsAt": "2026-12-01T10:00:00Z",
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
    renotified = client.post("/webhooks/alertmanager", json=alert, headers=INGEST).json()["runs"]
    assert renotified[0]["run_id"] == runs[0]["run_id"] and renotified[0]["duplicate"] is True
    run = _wait(client, runs[0]["run_id"])
    assert run["diagnosis"]["root_cause_category"] == "db_connection_pool_exhaustion"

    ticket = {"id": "77", "title": "Something is off", "description": "no details", "reporter": "sam"}
    assert client.post("/webhooks/ticket", json=ticket, headers=INGEST).status_code == 202

    deploy = {"id": "d-1", "service": "cart", "version": "v1", "deployed_at": "2026-12-01T10:00:00Z"}
    assert client.post("/webhooks/deploy", json=deploy, headers=INGEST).json() == {"recorded": "d-1"}
    assert client.get("/security-events", headers=VIEWER).json() == []


def test_ingestion_is_rate_limited_per_client() -> None:
    with _client(rate_limit_per_minute=3) as limited:
        statuses = [
            limited.post(
                "/webhooks/deploy",
                json={"id": f"d-{i}", "service": "s", "version": "v", "deployed_at": "2026-12-01T10:00:00Z"},
                headers=INGEST,
            )
            for i in range(4)
        ]
        assert [r.status_code for r in statuses] == [201, 201, 201, 429]
        assert int(statuses[-1].headers["retry-after"]) >= 1
        assert limited.get("/healthz").status_code == 200  # reads and health are not throttled


@pytest.mark.parametrize(
    "header",
    [b"Bearer ", b"Bearer \xa0", b"Bearer \xe9t\xe9", b"Bearer  " + ALICE_TOKEN.encode(), b"bearer x"],
)
def test_malformed_bearer_headers_are_401_never_500(client: TestClient, header: bytes) -> None:
    response = client.get("/runs", headers={b"Authorization": header})
    assert response.status_code == 401


def test_github_webhook_falls_back_to_the_ingest_token_without_a_secret() -> None:
    with _client(github_webhook_secret=None) as no_secret:
        body = json.dumps(WORKFLOW_RUN).encode()
        headers = {"X-GitHub-Event": "workflow_run", "Content-Type": "application/json"}
        assert no_secret.post("/webhooks/github", content=body, headers=headers).status_code == 401
        accepted = no_secret.post("/webhooks/github", content=body, headers={**headers, **INGEST})
        assert accepted.status_code == 202


def test_one_alert_payload_cannot_fan_out_without_bound(client: TestClient) -> None:
    alerts = [
        {"status": "firing", "fingerprint": f"f{i}", "labels": {}, "annotations": {}} for i in range(51)
    ]
    assert client.post("/webhooks/alertmanager", json={"alerts": alerts}, headers=INGEST).status_code == 413
