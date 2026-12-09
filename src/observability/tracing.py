"""OpenTelemetry tracing with GenAI semantic conventions.

Spans carry both the OpenTelemetry GenAI attributes (``gen_ai.*``) and OpenInference attributes
(``openinference.span.kind``, ``llm.token_count.*``) so they render natively in Arize Phoenix while
staying portable to any OTLP backend. Prompt/response bodies are only attached when
``SENTINEL_CAPTURE_PROMPTS=true`` because incident text can contain customer data.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from langgraph.errors import GraphBubbleUp
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import Span, Status, StatusCode, Tracer

from core.config import Settings

AGENT_NAME = "incident-sentinel"
_MAX_ATTR_CHARS = 8_000


@dataclass
class _TelemetryState:
    tracer: Tracer
    capture_prompts: bool = False


_state = _TelemetryState(tracer=trace.get_tracer(AGENT_NAME))


@dataclass(frozen=True)
class Telemetry:
    provider: TracerProvider
    memory: InMemorySpanExporter | None

    def finished_spans(self) -> Sequence[ReadableSpan]:
        return self.memory.get_finished_spans() if self.memory else ()

    def shutdown(self) -> None:
        self.provider.force_flush()
        self.provider.shutdown()


def configure_tracing(settings: Settings, *, in_memory: bool = False) -> Telemetry:
    """Build a provider, export to OTLP (Phoenix) when configured, and make it current."""
    provider = TracerProvider(
        resource=Resource.create(
            {
                "service.name": settings.service_name,
                "service.version": "0.1.0",
                "deployment.environment.name": settings.env,
            }
        )
    )
    if settings.otlp_endpoint:
        headers = {k: v.get_secret_value() for k, v in settings.otlp_headers.items()}
        exporter = OTLPSpanExporter(endpoint=settings.otlp_endpoint, headers=headers or None)
        provider.add_span_processor(BatchSpanProcessor(exporter))
    memory = InMemorySpanExporter() if in_memory else None
    if memory is not None:
        provider.add_span_processor(SimpleSpanProcessor(memory))
    _state.tracer = provider.get_tracer(AGENT_NAME)
    _state.capture_prompts = settings.capture_prompts
    return Telemetry(provider=provider, memory=memory)


def tracer() -> Tracer:
    return _state.tracer


def _clip(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return text if len(text) <= _MAX_ATTR_CHARS else text[:_MAX_ATTR_CHARS] + "…"


@contextmanager
def _span(name: str, attributes: dict[str, Any]) -> Iterator[Span]:
    with _state.tracer.start_as_current_span(
        name, attributes=attributes, record_exception=False, set_status_on_exception=False
    ) as span:
        try:
            yield span
        except GraphBubbleUp:
            span.set_attribute("sentinel.interrupted", True)  # HITL pause is control flow, not an error
            raise
        except BaseException as exc:
            span.record_exception(exc)
            span.set_attribute("error.type", type(exc).__name__)
            span.set_status(Status(StatusCode.ERROR, str(exc)[:500]))
            raise


@contextmanager
def agent_run_span(run_id: str, phase: str) -> Iterator[Span]:
    with _span(
        f"invoke_agent {AGENT_NAME}",
        {
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": AGENT_NAME,
            "gen_ai.conversation.id": run_id,
            "openinference.span.kind": "AGENT",
            "sentinel.run_id": run_id,
            "sentinel.phase": phase,
        },
    ) as span:
        yield span


@contextmanager
def node_span(node: str, run_id: str) -> Iterator[Span]:
    with _span(
        f"node {node}",
        {"openinference.span.kind": "CHAIN", "sentinel.node": node, "sentinel.run_id": run_id},
    ) as span:
        yield span


@contextmanager
def llm_span(
    *, deployment_group: str, task: str, request_model: str, max_tokens: int, run_id: str | None
) -> Iterator[Span]:
    provider = request_model.split("/", 1)[0] if "/" in request_model else "unknown"
    attributes: dict[str, Any] = {
        "gen_ai.operation.name": "chat",
        "gen_ai.provider.name": provider,
        "gen_ai.request.model": request_model,
        "gen_ai.request.max_tokens": max_tokens,
        "openinference.span.kind": "LLM",
        "llm.model_name": request_model,
        "sentinel.llm.tier": deployment_group,
        "sentinel.llm.task": task,
    }
    if run_id:
        attributes["gen_ai.conversation.id"] = run_id
    with _span(f"chat {request_model}", attributes) as span:
        yield span


def record_llm_result(
    span: Span,
    *,
    response_model: str,
    input_tokens: int,
    output_tokens: int,
    cost_usd: float,
    fallback_used: bool,
    messages: list[dict[str, str]],
    output: str,
) -> None:
    span.set_attribute("gen_ai.response.model", response_model)
    span.set_attribute("gen_ai.usage.input_tokens", input_tokens)
    span.set_attribute("gen_ai.usage.output_tokens", output_tokens)
    span.set_attribute("llm.token_count.prompt", input_tokens)
    span.set_attribute("llm.token_count.completion", output_tokens)
    span.set_attribute("llm.token_count.total", input_tokens + output_tokens)
    span.set_attribute("sentinel.cost_usd", round(cost_usd, 8))
    span.set_attribute("sentinel.llm.fallback_used", fallback_used)
    if _state.capture_prompts:
        span.set_attribute("gen_ai.input.messages", _clip(messages))
        span.set_attribute("input.value", _clip(messages[-1]["content"]))
        span.set_attribute("gen_ai.output.messages", _clip([{"role": "assistant", "content": output}]))
        span.set_attribute("output.value", _clip(output))


@contextmanager
def tool_span(tool: str, *, run_id: str | None, call_id: str, phase: str) -> Iterator[Span]:
    with _span(
        f"execute_tool {tool}",
        {
            "gen_ai.operation.name": "execute_tool",
            "gen_ai.tool.name": tool,
            "gen_ai.tool.type": "function",
            "gen_ai.tool.call.id": call_id,
            "openinference.span.kind": "TOOL",
            "tool.name": tool,
            "sentinel.tool.phase": phase,
            "sentinel.run_id": run_id or "",
        },
    ) as span:
        yield span


@contextmanager
def retrieval_span(*, query: str, kind: str, k: int) -> Iterator[Span]:
    attributes: dict[str, Any] = {
        "openinference.span.kind": "RETRIEVER",
        "sentinel.retrieval.kind": kind,
        "sentinel.retrieval.k": k,
    }
    if _state.capture_prompts:
        attributes["input.value"] = _clip(query)
    with _span(f"retrieve {kind}", attributes) as span:
        yield span


def record_retrieval(span: Span, hits: Sequence[tuple[str, float, int | None, int | None]]) -> None:
    """hits: (document id, fused score, lexical rank, dense rank)."""
    for i, (doc_id, score, lexical_rank, dense_rank) in enumerate(hits):
        span.set_attribute(f"retrieval.documents.{i}.document.id", doc_id)
        span.set_attribute(f"retrieval.documents.{i}.document.score", round(score, 6))
        span.set_attribute(
            f"sentinel.retrieval.{i}.lexical_rank", -1 if lexical_rank is None else lexical_rank
        )
        span.set_attribute(f"sentinel.retrieval.{i}.dense_rank", -1 if dense_rank is None else dense_rank)


def add_security_event(kind: str, tool: str, detail: str) -> None:
    trace.get_current_span().add_event(
        "sentinel.security_event",
        {"sentinel.security.kind": kind, "gen_ai.tool.name": tool, "detail": detail[:500]},
    )


def _text(value: object) -> str:
    return value.decode(errors="replace") if isinstance(value, bytes) else str(value)


def render_trace(spans: Sequence[ReadableSpan]) -> str:
    """Render finished spans as an indented tree with durations and the most useful attributes."""
    by_parent: dict[int | None, list[ReadableSpan]] = {}
    ids = {s.context.span_id for s in spans if s.context is not None}
    for s in spans:
        parent = s.parent.span_id if s.parent is not None and s.parent.span_id in ids else None
        by_parent.setdefault(parent, []).append(s)
    for children in by_parent.values():
        children.sort(key=lambda s: s.start_time or 0)

    keys = (
        "sentinel.llm.tier",
        "gen_ai.usage.input_tokens",
        "gen_ai.usage.output_tokens",
        "sentinel.cost_usd",
        "sentinel.llm.fallback_used",
        "sentinel.tool.outcome",
        "sentinel.tool.tier",
        "sentinel.retrieval.returned",
        "sentinel.verdict",
    )
    lines: list[str] = []

    def walk(parent: int | None, depth: int) -> None:
        for s in by_parent.get(parent, []):
            duration_ms = ((s.end_time or 0) - (s.start_time or 0)) / 1e6
            attrs = s.attributes or {}
            extras = " ".join(f"{k.split('.')[-1]}={_text(attrs[k])}" for k in keys if k in attrs)
            status = " ✗" if s.status.status_code is StatusCode.ERROR else ""
            lines.append(
                f"{'  ' * depth}{s.name:<{max(1, 46 - 2 * depth)}} {duration_ms:8.1f} ms {extras}{status}"
            )
            for event in s.events:
                if event.name == "sentinel.security_event":
                    ev = event.attributes or {}
                    lines.append(
                        f"{'  ' * (depth + 1)}! security_event {_text(ev.get('sentinel.security.kind'))} "
                        f"tool={_text(ev.get('gen_ai.tool.name'))}"
                    )
            if s.context is not None:
                walk(s.context.span_id, depth + 1)

    walk(None, 0)
    return "\n".join(lines)
