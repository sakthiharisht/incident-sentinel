"""Agent-side MCP client with bounded retries.

The client deliberately holds no policy: the server decides what is allowed. The client's job is
reliability without retry storms: transient failures are retried with capped exponential backoff,
governance denials and validation errors are never retried.
"""

from __future__ import annotations

import asyncio
import random
import sys
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, Literal, cast

import anyio
from mcp import Client, MCPError, StdioServerParameters
from mcp.server.mcpserver import MCPServer
from mcp_types import RequestParamsMeta
from pydantic import BaseModel

from core.approvals import TOKEN_ARG
from mcp_server.governance import DENIED_PREFIX, RUN_ID_META_KEY, TRANSIENT_PREFIX
from mcp_server.server import new_call_id
from observability.tracing import add_security_event, tool_span

_TRANSPORT_ERRORS = (anyio.BrokenResourceError, anyio.ClosedResourceError, TimeoutError, ConnectionError)


class ToolCallRecord(BaseModel):
    call_id: str
    tool: str
    phase: str
    outcome: Literal["ok", "denied", "error"]
    attempts: int
    latency_ms: float
    arguments: dict[str, Any]
    error: str | None = None


class ToolOutcome(BaseModel):
    record: ToolCallRecord
    data: dict[str, Any] | None = None


def _redact(arguments: dict[str, Any]) -> dict[str, Any]:
    return {k: ("<redacted>" if k == TOKEN_ARG else v) for k, v in arguments.items()}


def _error_text(result: Any) -> str:
    parts = [getattr(c, "text", "") for c in getattr(result, "content", []) or []]
    return " ".join(p for p in parts if p) or "tool returned an error without text"


class GovernedToolClient:
    def __init__(self, client: Client, *, max_retries: int, base_delay_s: float) -> None:
        self._client = client
        self._max_retries = max_retries
        self._base_delay = base_delay_s

    async def list_tool_names(self) -> list[str]:
        return [t.name for t in (await self._client.list_tools()).tools]

    async def list_tools(self) -> list[dict[str, Any]]:
        return [
            {"name": t.name, "description": t.description, "input_schema": t.input_schema, "meta": t.meta}
            for t in (await self._client.list_tools()).tools
        ]

    async def call(
        self, tool: str, arguments: dict[str, Any], *, run_id: str, phase: str, idempotent: bool = True
    ) -> ToolOutcome:
        """Invoke a tool. Only idempotent calls are retried: an approved write spends its single-use
        token on the first attempt, so it executes at most once and a failure needs a fresh approval."""
        call_id = new_call_id()
        started = time.perf_counter()
        attempts = 0
        last_error = ""
        with tool_span(tool, run_id=run_id, call_id=call_id, phase=phase) as span:
            while True:
                attempts += 1
                retryable = False
                meta = cast(RequestParamsMeta, {RUN_ID_META_KEY: run_id})
                try:
                    result = await self._client.call_tool(tool, arguments, meta=meta)
                except (MCPError, *_TRANSPORT_ERRORS) as exc:
                    last_error, retryable = f"transport: {exc}", True
                else:
                    if not result.is_error:
                        span.set_attribute("sentinel.tool.outcome", "ok")
                        span.set_attribute("sentinel.tool.attempts", attempts)
                        return ToolOutcome(
                            record=self._record(
                                call_id=call_id,
                                tool=tool,
                                phase=phase,
                                outcome="ok",
                                attempts=attempts,
                                started=started,
                                arguments=arguments,
                            ),
                            data=result.structured_content,
                        )
                    last_error = _error_text(result)
                    if last_error.startswith(DENIED_PREFIX):
                        span.set_attribute("sentinel.tool.outcome", "denied")
                        kind = last_error.removeprefix(f"{DENIED_PREFIX}: ").split(":", 1)[0]
                        add_security_event(kind, tool, last_error)
                        return ToolOutcome(
                            record=self._record(
                                call_id=call_id,
                                tool=tool,
                                phase=phase,
                                outcome="denied",
                                attempts=attempts,
                                started=started,
                                arguments=arguments,
                                error=last_error,
                            )
                        )
                    retryable = last_error.startswith(TRANSIENT_PREFIX)
                if not retryable or not idempotent or attempts > self._max_retries:
                    span.set_attribute("sentinel.tool.outcome", "error")
                    span.set_attribute("sentinel.tool.attempts", attempts)
                    return ToolOutcome(
                        record=self._record(
                            call_id=call_id,
                            tool=tool,
                            phase=phase,
                            outcome="error",
                            attempts=attempts,
                            started=started,
                            arguments=arguments,
                            error=last_error,
                        )
                    )
                delay = self._base_delay * (2 ** (attempts - 1))
                await asyncio.sleep(delay + random.uniform(0, delay / 2))  # noqa: S311 - jitter, not crypto

    @staticmethod
    def _record(
        *,
        call_id: str,
        tool: str,
        phase: str,
        outcome: Literal["ok", "denied", "error"],
        attempts: int,
        started: float,
        arguments: dict[str, Any],
        error: str | None = None,
    ) -> ToolCallRecord:
        return ToolCallRecord(
            call_id=call_id,
            tool=tool,
            phase=phase,
            outcome=outcome,
            attempts=attempts,
            latency_ms=round((time.perf_counter() - started) * 1000, 2),
            arguments=_redact(arguments),
            error=error[:500] if error else None,
        )


@asynccontextmanager
async def connect_inprocess(
    server: MCPServer[Any], *, max_retries: int, base_delay_s: float
) -> AsyncIterator[GovernedToolClient]:
    """Real MCP protocol, in-process transport. The server object is the trust boundary."""
    async with Client(server) as client:
        yield GovernedToolClient(client, max_retries=max_retries, base_delay_s=base_delay_s)


@asynccontextmanager
async def connect_stdio(
    env: dict[str, str], *, max_retries: int, base_delay_s: float
) -> AsyncIterator[GovernedToolClient]:
    """Run the MCP server as a separate process (``python -m mcp_server``) over stdio.

    Process isolation means the agent process holds neither the write credentials nor the
    approval signing key; only the server process has the former, only the API has the latter.
    """
    params = StdioServerParameters(command=sys.executable, args=["-m", "mcp_server"], env=env)
    async with Client(params) as client:
        yield GovernedToolClient(client, max_retries=max_retries, base_delay_s=base_delay_s)
