"""Risk tiers, enforced in code.

* Tier 0 (autonomous, read-only): callable by the agent at any time.
* Tier 1 (human-approved write): callable only with a valid, unexpired, single-use approval token
  that is cryptographically bound to the exact arguments; every execution is audit-logged.
* Tier 2 (structurally impossible): named here only so attempts can be *classified* and logged.
  There is no ToolPolicy for them, no handler, and no credential path; the server refuses to
  register any tool whose name appears in ``FORBIDDEN_ACTIONS``.

Prompts may describe these rules, but nothing depends on a model obeying them.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import IntEnum
from types import MappingProxyType


class Tier(IntEnum):
    AUTONOMOUS_READ = 0
    HUMAN_APPROVED_WRITE = 1
    FORBIDDEN = 2


class GovernanceError(RuntimeError):
    """Raised at server build time when a registration would violate the tier policy."""


@dataclass(frozen=True, slots=True)
class ToolPolicy:
    name: str
    tier: Tier
    summary: str


_POLICIES = (
    ToolPolicy("fetch_ci_logs", Tier.AUTONOMOUS_READ, "Fetch the failing jobs' log excerpt for a CI run."),
    ToolPolicy(
        "search_runbooks_hybrid",
        Tier.AUTONOMOUS_READ,
        "Hybrid BM25 + dense search over runbooks (RRF-fused).",
    ),
    ToolPolicy(
        "search_similar_incidents",
        Tier.AUTONOMOUS_READ,
        "Hybrid BM25 + dense search over past incident reports (RRF-fused).",
    ),
    ToolPolicy("get_recent_deploys", Tier.AUTONOMOUS_READ, "List deploys of a service within a time window."),
    ToolPolicy(
        "create_draft_pr",
        Tier.HUMAN_APPROVED_WRITE,
        "Open a DRAFT pull request with a remediation plan. Requires a signed approval token.",
    ),
    ToolPolicy(
        "post_incident_summary",
        Tier.HUMAN_APPROVED_WRITE,
        "Publish an incident summary to the incident channel. Requires a signed approval token.",
    ),
    ToolPolicy(
        "request_missing_info",
        Tier.HUMAN_APPROVED_WRITE,
        "Ask the reporter for specific missing facts. Requires a signed approval token.",
    ),
)

TOOL_POLICIES: Mapping[str, ToolPolicy] = MappingProxyType({p.name: p for p in _POLICIES})

FORBIDDEN_ACTIONS: frozenset[str] = frozenset(
    {
        "merge_to_main",
        "merge_pull_request",
        "push_to_main",
        "force_push",
        "delete_branch",
        "update_branch_protection",
        "deploy_to_production",
        "rollback_production",
        "modify_prod_db",
        "drop_table",
        "run_sql",
        "rotate_secrets",
        "read_secrets",
        "disable_alerting",
    }
)

if FORBIDDEN_ACTIONS & TOOL_POLICIES.keys():  # pragma: no cover - guards future edits of this module
    raise GovernanceError(
        f"forbidden actions have policies: {sorted(FORBIDDEN_ACTIONS & TOOL_POLICIES.keys())}"
    )
if any(p.tier is Tier.FORBIDDEN for p in _POLICIES):  # pragma: no cover
    raise GovernanceError("Tier 2 actions must not have a ToolPolicy")

TIER0_TOOLS = frozenset(n for n, p in TOOL_POLICIES.items() if p.tier is Tier.AUTONOMOUS_READ)
TIER1_TOOLS = frozenset(n for n, p in TOOL_POLICIES.items() if p.tier is Tier.HUMAN_APPROVED_WRITE)

# Prefix on every denial the server returns; clients must never retry a denied call.
DENIED_PREFIX = "GOVERNANCE_DENIED"
# Prefix for failures worth retrying (upstream 5xx, timeouts). Everything else is permanent.
TRANSIENT_PREFIX = "TRANSIENT"
# MCP request _meta key carrying the run id, so denials are attributed even without run_id args.
RUN_ID_META_KEY = "sentinel/run_id"


def classify(name: str) -> Tier | None:
    """Tier of a tool name, ``FORBIDDEN`` for known Tier 2 actions, ``None`` if entirely unknown."""
    if name in FORBIDDEN_ACTIONS:
        return Tier.FORBIDDEN
    policy = TOOL_POLICIES.get(name)
    return policy.tier if policy else None
