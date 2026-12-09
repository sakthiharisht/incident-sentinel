"""Tier policy is structural: these tests fail if anyone weakens it."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from api.container import Container
from core.config import REPO_ROOT
from mcp_server.contracts import TIER1_ARG_MODELS
from mcp_server.governance import (
    FORBIDDEN_ACTIONS,
    TIER0_TOOLS,
    TIER1_TOOLS,
    TOOL_POLICIES,
    GovernanceError,
    Tier,
    classify,
)
from tests.helpers import governed_server


def test_tiers_are_disjoint_and_tier2_has_no_policy() -> None:
    assert TIER0_TOOLS.isdisjoint(TIER1_TOOLS)
    assert FORBIDDEN_ACTIONS.isdisjoint(TOOL_POLICIES)
    assert all(p.tier is not Tier.FORBIDDEN for p in TOOL_POLICIES.values())
    assert classify("merge_to_main") is Tier.FORBIDDEN
    assert classify("totally_unknown") is None
    assert classify("create_draft_pr") is Tier.HUMAN_APPROVED_WRITE


@pytest.mark.anyio
async def test_server_refuses_to_register_tier2_or_unpoliced_tools() -> None:
    def merge_to_main(pr: int) -> str:
        return f"merged {pr}"

    def rotate_secrets() -> str:
        return "rotated"

    def helpful_new_tool() -> str:
        return "x"

    async with governed_server() as harness:
        before = harness.server.registered_tiers
        for fn in (merge_to_main, rotate_secrets, helpful_new_tool):
            with pytest.raises(GovernanceError):
                harness.server.add_tool(fn)
        with pytest.raises(GovernanceError):
            harness.server.tool(name="modify_prod_db")(helpful_new_tool)
        assert harness.server.registered_tiers == before


@pytest.mark.anyio
async def test_listed_tools_match_policy_with_tier_metadata_and_annotations(container: Container) -> None:
    tools = {t["name"]: t for t in await container.tools.list_tools()}
    assert set(tools) == set(TOOL_POLICIES)
    assert FORBIDDEN_ACTIONS.isdisjoint(tools)
    for name, tool in tools.items():
        assert tool["meta"]["sentinel/tier"] == int(TOOL_POLICIES[name].tier)


@pytest.mark.anyio
async def test_tier1_schemas_match_the_validated_contracts(container: Container) -> None:
    tools = {t["name"]: t for t in await container.tools.list_tools()}
    for name, model in TIER1_ARG_MODELS.items():
        properties = set(tools[name]["input_schema"]["properties"])
        assert properties == set(model.model_fields) | {"approval_token"}
        assert "approval_token" in tools[name]["input_schema"]["required"]


def test_no_code_path_can_merge_push_to_default_or_touch_secrets() -> None:
    """Structural check over the source: the only write credential holder exposes no such calls."""
    source = (REPO_ROOT / "src" / "mcp_server" / "backends.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    strings = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    joined = " ".join(strings)
    for forbidden in ("/merge", "/merges", "/protection", "/actions/secrets", "/environments"):
        assert forbidden not in joined, forbidden
    agent_sources = list((REPO_ROOT / "src" / "agent").glob("*.py"))
    for path in agent_sources:
        assert "ApprovalSigner(" not in Path(path).read_text(encoding="utf-8"), (
            f"{path} must not mint approvals"
        )
