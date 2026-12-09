from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import pytest

from api.container import Container, open_container, seed_operational_data
from core.config import REPO_ROOT, Settings
from core.schemas import Incident
from llm.mock_provider import MockProvider
from tests.helpers import load_case, make_settings

GOLDEN = REPO_ROOT / "evals" / "golden" / "cases.jsonl"


@pytest.fixture
def anyio_backend() -> Any:
    # psycopg's async driver needs a selector loop; Windows defaults to Proactor.
    if sys.platform == "win32":
        return ("asyncio", {"loop_factory": asyncio.SelectorEventLoop})
    return "asyncio"


@pytest.fixture
def settings() -> Settings:
    return make_settings()


@pytest.fixture
def golden_cases() -> dict[str, dict[str, Any]]:
    rows = [json.loads(line) for line in GOLDEN.read_text(encoding="utf-8").splitlines() if line.strip()]
    return {row["id"]: row for row in rows}


@pytest.fixture
async def container(settings: Settings) -> AsyncIterator[Container]:
    async with open_container(settings, mock=MockProvider(), in_memory_traces=True) as built:
        await seed_operational_data(built.store, settings.seed_dir)
        yield built


@pytest.fixture
def case_loader(golden_cases: dict[str, dict[str, Any]]) -> Callable[[Container, str], Any]:
    async def _load(container: Container, case_id: str) -> Incident:
        return await load_case(container, golden_cases[case_id])

    return _load


@pytest.fixture
def seed_dir() -> Path:
    return REPO_ROOT / "data" / "seed"
