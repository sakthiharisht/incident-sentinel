"""Regression tests for the sharp-edges / insecure-defaults review findings."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import SecretStr, ValidationError

from api.cli import _approver_from_env
from core.approvals import generate_keypair, load_approval_keys
from core.config import Settings
from mcp_server.contracts import CreateDraftPrArgs
from tests.helpers import ALICE_TOKEN, INGEST_TOKEN, VIEWER_TOKEN, WEBHOOK_SECRET, make_settings


@pytest.mark.parametrize(
    "token",
    [
        "",  # empty would match a stripped/empty bearer
        "short-token",
        "change-me-alice-and-it-is-long-enough-now",  # the old .env.example placeholder
        "contains whitespace somewhere in the middle!!",
        "nön-ascii-token-0123456789abcdefghijklmn",
    ],
)
def test_weak_or_placeholder_tokens_are_rejected(token: str) -> None:
    with pytest.raises(ValidationError):
        make_settings(approver_tokens={"alice": SecretStr(token)})
    with pytest.raises(ValidationError):
        make_settings(viewer_tokens={"dash": SecretStr(token)})


def test_approver_and_viewer_tokens_must_be_distinct() -> None:
    with pytest.raises(ValidationError, match="distinct"):
        make_settings(viewer_tokens={"dash": SecretStr(ALICE_TOKEN)})


def _prod(**overrides: Any) -> Settings:
    signing, verify = generate_keypair()
    base: dict[str, Any] = {
        "env": "prod",
        "approval_signing_key": SecretStr(signing),
        "approval_verify_key": verify,
        "approver_tokens": {"alice": SecretStr(ALICE_TOKEN)},
        "viewer_tokens": {"dash": SecretStr(VIEWER_TOKEN)},
        "ingest_token": SecretStr(INGEST_TOKEN),
        "github_webhook_secret": SecretStr(WEBHOOK_SECRET),
    }
    base.update(overrides)
    return Settings(_env_file=None, **base)


def test_prod_requires_ingestion_secrets_and_a_rate_limit() -> None:
    assert _prod().env == "prod"
    with pytest.raises(ValidationError, match="SENTINEL_INGEST_TOKEN"):
        _prod(ingest_token=None)
    with pytest.raises(ValidationError, match="SENTINEL_GITHUB_WEBHOOK_SECRET"):
        _prod(github_webhook_secret=None)
    with pytest.raises(ValidationError, match="RATE_LIMIT"):
        _prod(rate_limit_per_minute=0)


def test_empty_keys_count_as_missing_and_never_fall_back_to_ephemeral() -> None:
    with pytest.raises(ValidationError, match="SENTINEL_APPROVAL_SIGNING_KEY"):
        _prod(approval_signing_key=SecretStr(""))
    with pytest.raises(ValidationError, match="SENTINEL_APPROVAL_VERIFY_KEY"):
        _prod(approval_verify_key="")


def test_verify_only_processes_never_load_the_private_key() -> None:
    signing, verify = generate_keypair()
    settings = make_settings(approval_signing_key=SecretStr(signing), approval_verify_key=verify)
    assert load_approval_keys(settings).signer_key is not None
    assert load_approval_keys(settings, with_signer=False).signer_key is None
    assert load_approval_keys(make_settings(), with_signer=False).signer_key is None


def test_approval_tokens_are_short_lived_by_default() -> None:
    assert make_settings().approval_ttl_s <= 120
    with pytest.raises(ValidationError):
        make_settings(approval_ttl_s=86_400)


@pytest.mark.parametrize("repo", ["acme/..", "../web-app", "acme/.", "acme/...", "acme", "a/b/c"])
def test_repo_arguments_cannot_walk_the_api_path(repo: str) -> None:
    with pytest.raises(ValidationError):
        CreateDraftPrArgs(run_id="r", repo=repo, title="t", body="b")
    assert CreateDraftPrArgs(run_id="r", repo="acme/.github", title="t", body="b").repo == "acme/.github"


def test_cli_approvals_authenticate_with_a_token(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = make_settings()
    monkeypatch.setenv("SENTINEL_APPROVER_TOKEN", ALICE_TOKEN)
    assert _approver_from_env(settings) == "alice"
    for wrong in ("", "nope", ALICE_TOKEN + "x"):
        monkeypatch.setenv("SENTINEL_APPROVER_TOKEN", wrong)
        with pytest.raises(SystemExit):
            _approver_from_env(settings)
