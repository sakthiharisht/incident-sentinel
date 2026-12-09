from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import SecretStr

from core.approvals import (
    ApprovalError,
    ApprovalSigner,
    ApprovalVerifier,
    args_digest,
    generate_keypair,
    load_approval_keys,
    unverified_jti,
)
from core.config import Settings
from mcp_server.governance import TIER1_TOOLS

ARGS = {"run_id": "run-1", "incident_id": "inc-1", "channel": "#inc", "severity": "sev2", "summary": "s"}


class Clock:
    def __init__(self, now: float) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def _pair(clock: Clock) -> tuple[ApprovalSigner, ApprovalVerifier]:
    key = Ed25519PrivateKey.generate()
    signer = ApprovalSigner(key, allowed_tools=TIER1_TOOLS, ttl_s=60, clock=clock)
    return signer, ApprovalVerifier(key.public_key(), clock=clock)


def test_round_trip_binds_tool_args_and_run() -> None:
    clock = Clock(1_000_000)
    signer, verifier = _pair(clock)
    token = signer.issue(run_id="run-1", tool="post_incident_summary", arguments=ARGS, approver="alice")
    claims = verifier.verify(token, tool="post_incident_summary", arguments={**ARGS, "approval_token": token})
    assert claims.approver == "alice"
    assert claims.args_digest == args_digest(ARGS)
    assert unverified_jti(token) == claims.jti


@pytest.mark.parametrize(
    ("tool", "arguments", "reason"),
    [
        ("create_draft_pr", ARGS, "tool_mismatch"),
        ("post_incident_summary", {**ARGS, "summary": "all clear"}, "args_mismatch"),
        ("post_incident_summary", {**ARGS, "run_id": "run-2"}, "args_mismatch"),
    ],
)
def test_any_change_after_approval_invalidates_it(tool: str, arguments: dict[str, str], reason: str) -> None:
    signer, verifier = _pair(Clock(1_000_000))
    token = signer.issue(run_id="run-1", tool="post_incident_summary", arguments=ARGS, approver="alice")
    with pytest.raises(ApprovalError) as err:
        verifier.verify(token, tool=tool, arguments=arguments)
    assert err.value.reason == reason


def test_expired_and_foreign_and_malformed_tokens_fail_closed() -> None:
    clock = Clock(1_000_000)
    signer, verifier = _pair(clock)
    token = signer.issue(run_id="run-1", tool="post_incident_summary", arguments=ARGS, approver="alice")
    clock.now += 61
    with pytest.raises(ApprovalError, match="expired"):
        verifier.verify(token, tool="post_incident_summary", arguments=ARGS)

    other_signer, _ = _pair(Clock(1_000_000))
    forged = other_signer.issue(
        run_id="run-1", tool="post_incident_summary", arguments=ARGS, approver="mallory"
    )
    with pytest.raises(ApprovalError, match="bad_signature"):
        verifier.verify(forged, tool="post_incident_summary", arguments=ARGS)

    for junk in ("", "a.b", "not.a.jwt", "eyJhbGciOiJub25lIn0.eyJ0b29sIjoieCJ9."):
        with pytest.raises(ApprovalError):
            verifier.verify(junk, tool="post_incident_summary", arguments=ARGS)


def test_signer_refuses_tools_that_are_not_human_approvable() -> None:
    signer, _ = _pair(Clock(1_000_000))
    for tool in ("merge_to_main", "search_runbooks_hybrid"):
        with pytest.raises(ApprovalError, match="tool_not_approvable"):
            signer.issue(run_id="run-1", tool=tool, arguments=ARGS, approver="alice")


def test_configured_keys_must_match_and_ephemeral_keys_are_flagged() -> None:
    seed, public = generate_keypair()
    keys = load_approval_keys(
        Settings(_env_file=None, approval_signing_key=SecretStr(seed), approval_verify_key=public)
    )
    assert keys.signer_key is not None and not keys.ephemeral

    verify_only = load_approval_keys(Settings(_env_file=None, approval_verify_key=public))
    assert verify_only.signer_key is None

    _, other_public = generate_keypair()
    with pytest.raises(ValueError, match="does not match"):
        load_approval_keys(
            Settings(_env_file=None, approval_signing_key=SecretStr(seed), approval_verify_key=other_public)
        )

    assert load_approval_keys(Settings(_env_file=None)).ephemeral


def test_prod_refuses_to_start_without_keys_and_approvers() -> None:
    with pytest.raises(ValueError, match="SENTINEL_APPROVAL_SIGNING_KEY"):
        Settings(_env_file=None, env="prod")
