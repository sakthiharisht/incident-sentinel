"""Build the MCP server's dependencies from settings (shared by the API and ``python -m mcp_server``)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager

from psycopg_pool import AsyncConnectionPool

from core.approvals import ApprovalVerifier
from core.config import Settings
from core.store import OperationalStore
from mcp_server.backends import (
    CiLogSource,
    FallbackCiLogSource,
    GitHubCiLogSource,
    GitHubWriteBackend,
    OutboxWriteBackend,
    StoreCiLogSource,
    WriteBackend,
    github_client,
)
from mcp_server.server import ServerDeps
from retrieval.corpus import load_documents
from retrieval.embeddings import Embedder, HashingEmbedder, LiteLLMEmbedder
from retrieval.store import HybridIndex, HybridRetriever, InMemoryHybridIndex, PgVectorHybridIndex


def build_embedder(settings: Settings) -> Embedder:
    if settings.embedding_model:
        return LiteLLMEmbedder(settings.embedding_model, settings.embedding_dim)
    return HashingEmbedder(settings.embedding_dim)


@asynccontextmanager
async def open_retriever(settings: Settings) -> AsyncIterator[HybridRetriever]:
    """In-memory index seeded from the corpus, or the pgvector index (seeded by ``sentinel seed``)."""
    embedder = build_embedder(settings)
    index: HybridIndex
    if settings.retrieval_backend == "pgvector":
        assert settings.pg_dsn is not None  # enforced by Settings validation
        async with AsyncConnectionPool(settings.pg_dsn, min_size=1, max_size=8, open=False) as pool:
            await pool.open(wait=True)
            pg_index = PgVectorHybridIndex(pool, embedder)
            await pg_index.init_schema()
            if await pg_index.count() == 0:
                await pg_index.upsert(load_documents(settings.seed_dir))
            yield HybridRetriever(pg_index, embedder, dense_weight=settings.retrieval_dense_weight)
        return
    index = InMemoryHybridIndex(embedder)
    await index.upsert(load_documents(settings.seed_dir))
    yield HybridRetriever(index, embedder, dense_weight=settings.retrieval_dense_weight)


@asynccontextmanager
async def open_server_deps(
    settings: Settings, store: OperationalStore, verifier: ApprovalVerifier
) -> AsyncIterator[ServerDeps]:
    async with AsyncExitStack() as stack:
        retriever = await stack.enter_async_context(open_retriever(settings))
        ci_logs: CiLogSource = StoreCiLogSource(store)
        writer: WriteBackend = OutboxWriteBackend(store)
        if settings.github_token is not None:
            client = await stack.enter_async_context(
                github_client(settings.github_api_url, settings.github_token.get_secret_value())
            )
            ci_logs = FallbackCiLogSource(StoreCiLogSource(store), GitHubCiLogSource(client))
            if settings.write_backend == "github":
                writer = GitHubWriteBackend(client)
        elif settings.write_backend == "github":
            raise ValueError("SENTINEL_WRITE_BACKEND=github requires SENTINEL_GITHUB_TOKEN")
        yield ServerDeps(retriever=retriever, store=store, ci_logs=ci_logs, writer=writer, verifier=verifier)
