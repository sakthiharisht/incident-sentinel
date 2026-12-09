"""Shared test helpers (importable from any test module)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import SecretStr

from api.container import Container
from core.approvals import ApprovalSigner, ApprovalVerifier
from core.config import REPO_ROOT, Settings
from core.schemas import CiLogRecord, DeployRecord, Incident
from core.store import OperationalStore
from mcp_server.backends import OutboxWriteBackend, StoreCiLogSource, WriteBackend
from mcp_server.governance import TIER1_TOOLS
from mcp_server.server import GovernedMCPServer, ServerDeps, build_server
from retrieval.corpus import load_documents
from retrieval.embeddings import HashingEmbedder
from retrieval.store import HybridRetriever, InMemoryHybridIndex

# Test-only bearer secrets: long enough to pass the >= 32 character validation.
ALICE_TOKEN = "test-approver-alice-0123456789abcdef"
VIEWER_TOKEN = "test-viewer-dashboard-0123456789abcd"
INGEST_TOKEN = "test-ingest-token-0123456789abcdefgh"
WEBHOOK_SECRET = "test-github-webhook-secret-0123456789"


def make_settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "env": "test",
        "llm_mode": "offline",
        "database_url": "sqlite+aiosqlite:///:memory:",
        "checkpoint_url": "memory",
        "retrieval_backend": "memory",
        "mcp_transport": "inprocess",
        "otlp_endpoint": None,
        "tool_retry_base_delay_s": 0.0,
        "approver_tokens": {"alice": SecretStr(ALICE_TOKEN)},
    }
    base.update(overrides)
    # Never read the developer's .env: tests must not depend on (or see) local secrets.
    return Settings(_env_file=None, **base)


async def load_case(container: Container, case: dict[str, Any]) -> Incident:
    if case.get("ci_log"):
        await container.store.put_ci_log(CiLogRecord.model_validate(case["ci_log"]))
    if case.get("deploys"):
        await container.store.add_deploys([DeployRecord.model_validate(d) for d in case["deploys"]])
    return Incident.model_validate(case["incident"])


@dataclass
class ServerHarness:
    server: GovernedMCPServer
    store: OperationalStore
    signer: ApprovalSigner
    deps: ServerDeps


@asynccontextmanager
async def governed_server(writer: WriteBackend | None = None) -> AsyncIterator[ServerHarness]:
    """A real GovernedMCPServer over in-memory dependencies, plus a signer for its verify key."""
    store = OperationalStore.from_url("sqlite+aiosqlite:///:memory:")
    await store.init()
    embedder = HashingEmbedder(384)
    index = InMemoryHybridIndex(embedder)
    await index.upsert(load_documents(REPO_ROOT / "data" / "seed"))
    key = Ed25519PrivateKey.generate()
    deps = ServerDeps(
        retriever=HybridRetriever(index, embedder, dense_weight=0.5),
        store=store,
        ci_logs=StoreCiLogSource(store),
        writer=writer or OutboxWriteBackend(store),
        verifier=ApprovalVerifier(key.public_key()),
    )
    try:
        yield ServerHarness(
            server=build_server(deps),
            store=store,
            signer=ApprovalSigner(key, allowed_tools=TIER1_TOOLS, ttl_s=300),
            deps=deps,
        )
    finally:
        await store.close()
