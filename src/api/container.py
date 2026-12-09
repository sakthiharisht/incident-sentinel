"""Composition root: builds every component from settings, in dependency order."""

from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

from agent.checkpoint import open_checkpointer
from agent.graph import AgentDeps, TriageAgent
from agent.service import TriageService
from core.approvals import ApprovalSigner, load_approval_keys
from core.config import Settings
from core.schemas import CiLogRecord
from core.store import OperationalStore
from llm.gateway import ModelGateway
from llm.mock_provider import MockProvider
from mcp_server.client import GovernedToolClient, connect_inprocess, connect_stdio
from mcp_server.factory import open_server_deps
from mcp_server.governance import TIER1_TOOLS
from mcp_server.server import build_server
from observability.tracing import Telemetry, configure_tracing
from retrieval.corpus import load_deploys


@dataclass(frozen=True)
class Container:
    settings: Settings
    store: OperationalStore
    service: TriageService
    gateway: ModelGateway
    tools: GovernedToolClient
    telemetry: Telemetry


async def seed_operational_data(store: OperationalStore, seed_dir: Path) -> tuple[int, int]:
    """Load deploy history and recorded CI logs (offline stand-ins for the GitHub API)."""
    deploys = load_deploys(seed_dir)
    await store.add_deploys(deploys)
    logs_path = seed_dir / "ci_logs.jsonl"
    count = 0
    if logs_path.exists():
        for line in logs_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                await store.put_ci_log(CiLogRecord.model_validate(json.loads(line)))
                count += 1
    return len(deploys), count


def _stdio_env() -> dict[str, str]:
    """The MCP server process gets the verify key but never the signing key."""
    return {k: v for k, v in os.environ.items() if k != "SENTINEL_APPROVAL_SIGNING_KEY"}


@asynccontextmanager
async def open_container(
    settings: Settings, *, mock: MockProvider | None = None, in_memory_traces: bool = False
) -> AsyncIterator[Container]:
    telemetry = configure_tracing(settings, in_memory=in_memory_traces)
    store = OperationalStore.from_url(settings.database_url)
    await store.init()
    keys = load_approval_keys(settings)
    signer = (
        ApprovalSigner(keys.signer_key, allowed_tools=TIER1_TOOLS, ttl_s=settings.approval_ttl_s)
        if keys.signer_key is not None
        else None
    )
    gateway = ModelGateway(settings, mock=mock)
    try:
        async with AsyncExitStack() as stack:
            tools: GovernedToolClient
            if settings.mcp_transport == "stdio":
                if keys.ephemeral:
                    raise ValueError("mcp_transport=stdio needs configured approval keys (`sentinel keygen`)")
                tools = await stack.enter_async_context(
                    connect_stdio(
                        _stdio_env(),
                        max_retries=settings.tool_max_retries,
                        base_delay_s=settings.tool_retry_base_delay_s,
                    )
                )
            else:
                deps = await stack.enter_async_context(open_server_deps(settings, store, keys.verifier))
                tools = await stack.enter_async_context(
                    connect_inprocess(
                        build_server(deps),
                        max_retries=settings.tool_max_retries,
                        base_delay_s=settings.tool_retry_base_delay_s,
                    )
                )
            checkpointer = await stack.enter_async_context(open_checkpointer(settings.checkpoint_url))
            agent = TriageAgent(AgentDeps(settings=settings, gateway=gateway, tools=tools, store=store))
            service = TriageService(
                graph=agent.build(checkpointer), store=store, signer=signer, settings=settings
            )
            yield Container(
                settings=settings,
                store=store,
                service=service,
                gateway=gateway,
                tools=tools,
                telemetry=telemetry,
            )
    finally:
        await store.close()
        telemetry.shutdown()
