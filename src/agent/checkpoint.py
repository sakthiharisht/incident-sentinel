"""Checkpointer factory: PostgreSQL in production, SQLite or in-memory for local runs and tests.

Each super-step is persisted before the next one starts (``durability="sync"``), so a crash loses
at most the node that was running; re-invoking the thread resumes from the last checkpoint.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver


@asynccontextmanager
async def open_checkpointer(url: str) -> AsyncIterator[BaseCheckpointSaver[str]]:
    if url == "memory":
        yield InMemorySaver()
    elif url.startswith("sqlite:///"):
        path = url.removeprefix("sqlite:///")
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        async with AsyncSqliteSaver.from_conn_string(path) as saver:
            yield saver
    elif url.startswith(("postgresql://", "postgres://")):
        async with AsyncPostgresSaver.from_conn_string(url) as saver:
            await saver.setup()
            yield saver
    else:
        raise ValueError(f"unsupported SENTINEL_CHECKPOINT_URL: {url!r}")
