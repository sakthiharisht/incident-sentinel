"""Offline LiteLLM provider. Registered as ``sentinel-mock/<deployment>`` so the full gateway path
(Router, fallbacks, retries, usage accounting) runs unchanged with zero API keys.

Fault injection lets tests exercise fallback and repair paths through the real LiteLLM Router.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from typing import Any

import litellm
from litellm.llms.custom_llm import CustomLLM
from litellm.types.utils import ModelResponse

from llm import offline_reasoner
from llm.prompts import parse_context, parse_task

PROVIDER = "sentinel-mock"


class Fault(StrEnum):
    UNAVAILABLE = "unavailable"
    MALFORMED_ONCE = "malformed_once"


class MockProvider(CustomLLM):  # type: ignore[misc]
    def __init__(self, faults: Mapping[str, Fault] | None = None) -> None:
        super().__init__()
        self.faults: dict[str, Fault] = dict(faults or {})
        self.calls: list[str] = []
        self._malformed_served: set[str] = set()

    def _respond(self, model: str, messages: list[dict[str, Any]]) -> ModelResponse:
        deployment = model.rsplit("/", 1)[-1]
        self.calls.append(deployment)
        fault = self.faults.get(deployment)
        if fault is Fault.UNAVAILABLE:
            raise litellm.exceptions.ServiceUnavailableError(
                message=f"{deployment} unavailable (injected fault)", llm_provider=PROVIDER, model=model
            )
        task = parse_task(messages)
        if fault is Fault.MALFORMED_ONCE and deployment not in self._malformed_served:
            self._malformed_served.add(deployment)
            content = '{"truncated": '
        else:
            content = offline_reasoner.respond(task, parse_context(messages))
        prompt_tokens = int(litellm.token_counter(model="gpt-4o", messages=messages))
        completion_tokens = int(litellm.token_counter(model="gpt-4o", text=content))
        response = ModelResponse()
        response.choices[0].message.content = content
        response.model = f"{PROVIDER}/{deployment}"
        response.usage = litellm.Usage(
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=prompt_tokens + completion_tokens,
        )
        return response

    def completion(self, *args: Any, **kwargs: Any) -> ModelResponse:
        return self._respond(str(kwargs["model"]), list(kwargs["messages"]))

    async def acompletion(self, *args: Any, **kwargs: Any) -> ModelResponse:
        return self._respond(str(kwargs["model"]), list(kwargs["messages"]))


def register(provider: MockProvider) -> None:
    """Install the provider in LiteLLM's custom-provider map (replacing a previous instance)."""
    existing: list[Mapping[str, Any]] = [
        entry for entry in (litellm.custom_provider_map or []) if entry.get("provider") != PROVIDER
    ]
    litellm.custom_provider_map = [*existing, {"provider": PROVIDER, "custom_handler": provider}]
    from litellm.utils import custom_llm_setup

    custom_llm_setup()
