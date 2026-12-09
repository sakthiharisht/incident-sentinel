"""Model gateway: LiteLLM Router with tiered routing, fallback, budget guard, and typed outputs.

* ``fast``  tier: signal extraction, investigation planning, rubric scoring.
* ``strong`` tier: root-cause synthesis.
* Both fall back to the ``fallback`` deployment on provider errors (LiteLLM Router ``fallbacks``).

Every call is pre-flighted against the run's hard token/cost ceiling, validated against a Pydantic
schema (one repair round-trip on invalid JSON), priced, and traced. Usage is returned even when a
call fails so the caller can record what was spent: budget accounting never loses a token.
"""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ValidationError

os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")  # never fetch the price map at import

import litellm
from litellm.router import Router

from core.config import Settings
from core.schemas import Usage
from llm.budget import BudgetExceededError, BudgetGuard
from llm.mock_provider import PROVIDER, MockProvider, register
from llm.pricing import Price, price_for
from llm.prompts import PromptTask, extract_json_object, render, repair_message
from observability.tracing import llm_span, record_llm_result

Tier = Literal["fast", "strong"]
_DEPLOYMENTS = ("fast", "strong", "fallback")

litellm.suppress_debug_info = True
for _name in ("LiteLLM", "LiteLLM Router", "LiteLLM Proxy"):
    logging.getLogger(_name).setLevel(logging.WARNING)


class LLMCallError(RuntimeError):
    """The model could not produce a valid object. Carries the usage spent trying."""

    def __init__(self, message: str, usage: Usage) -> None:
        super().__init__(message)
        self.usage = usage


@dataclass(frozen=True, slots=True)
class LLMCall[T: BaseModel]:
    value: T
    usage: Usage
    deployment: str
    priced_as: str
    latency_ms: float
    repaired: bool


class ModelGateway:
    def __init__(self, settings: Settings, *, mock: MockProvider | None = None) -> None:
        self.settings = settings
        self.offline = settings.llm_mode == "offline"
        self.priced_as = {
            "fast": settings.fast_model,
            "strong": settings.strong_model,
            "fallback": settings.fallback_model,
        }
        if self.offline:
            self.mock: MockProvider | None = mock or MockProvider()
            register(self.mock)
            targets = {d: f"{PROVIDER}/{d}" for d in _DEPLOYMENTS}
        else:
            self.mock = None
            targets = dict(self.priced_as)
        self._router = Router(
            model_list=[
                {
                    "model_name": deployment,
                    "litellm_params": self._params(model),
                    "model_info": {"id": deployment},
                }
                for deployment, model in targets.items()
            ],
            fallbacks=[{"strong": ["fallback"]}, {"fast": ["fallback"]}],
            num_retries=settings.llm_num_retries,
            timeout=settings.llm_timeout_s,
        )
        self._targets = targets
        self._budget = BudgetGuard(max_tokens=settings.max_run_tokens, max_cost_usd=settings.max_run_cost_usd)
        # Load the tokenizer now so the first triage does not pay a multi-second cold start.
        litellm.token_counter(model="gpt-4o", text="warm-up")

    def _params(self, model: str) -> dict[str, Any]:
        params: dict[str, Any] = {"model": model, "timeout": self.settings.llm_timeout_s}
        key = self.settings.anthropic_api_key
        if key is not None and model.startswith("anthropic/"):
            params["api_key"] = key.get_secret_value()
        return params

    def _worst_case_price(self, tier: Tier) -> Price:
        candidates = [price_for(self.priced_as[tier]), price_for(self.priced_as["fallback"])]
        return max(candidates, key=lambda p: (p.output_per_mtok, p.input_per_mtok))

    async def structured[T: BaseModel](
        self,
        *,
        tier: Tier,
        task: PromptTask,
        context: dict[str, Any],
        schema: type[T],
        spent: Usage,
        run_id: str | None = None,
    ) -> LLMCall[T]:
        messages = render(task, context, schema)
        used = Usage()
        max_out = self.settings.llm_max_output_tokens
        worst_price = self._worst_case_price(tier)
        last_error = ""
        for attempt in range(2):
            est_input = int(litellm.token_counter(model="gpt-4o", messages=messages))
            try:
                self._budget.preflight(
                    spent=spent + used,
                    est_input_tokens=est_input,
                    max_output_tokens=max_out,
                    price=worst_price,
                )
            except BudgetExceededError as exc:
                raise BudgetExceededError(exc.reason, usage=used) from None
            started = time.perf_counter()
            content, usage, deployment = await self._complete(tier, task, messages, run_id)
            latency_ms = (time.perf_counter() - started) * 1000
            used = used + usage
            try:
                value = schema.model_validate_json(extract_json_object(content))
            except ValidationError as exc:
                last_error = str(exc)
                messages = [*messages, {"role": "assistant", "content": content}, repair_message(last_error)]
                continue
            return LLMCall(
                value=value,
                usage=used,
                deployment=deployment,
                priced_as=self.priced_as[deployment],
                latency_ms=latency_ms,
                repaired=attempt > 0,
            )
        raise LLMCallError(f"{task.value}: model output failed validation twice: {last_error[:300]}", used)

    async def _complete(
        self, tier: Tier, task: PromptTask, messages: list[dict[str, str]], run_id: str | None
    ) -> tuple[str, Usage, str]:
        with llm_span(
            deployment_group=tier,
            task=task.value,
            request_model=self._targets[tier],
            max_tokens=self.settings.llm_max_output_tokens,
            run_id=run_id,
        ) as span:
            try:
                response = await self._router.acompletion(
                    model=tier, messages=messages, max_tokens=self.settings.llm_max_output_tokens
                )
            except Exception as exc:
                raise LLMCallError(f"{task.value}: all deployments failed: {exc}", Usage()) from exc
            deployment = str((getattr(response, "_hidden_params", None) or {}).get("model_id") or tier)
            if deployment not in self.priced_as:
                deployment = tier
            content = str(response.choices[0].message.content or "")
            input_tokens = int(getattr(response.usage, "prompt_tokens", 0) or 0)
            output_tokens = int(getattr(response.usage, "completion_tokens", 0) or 0)
            cost = price_for(self.priced_as[deployment]).cost(input_tokens, output_tokens)
            fallback_used = deployment != tier
            record_llm_result(
                span,
                response_model=str(getattr(response, "model", self._targets[deployment])),
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                cost_usd=cost,
                fallback_used=fallback_used,
                messages=messages,
                output=content,
            )
        usage = Usage(
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=cost,
            calls=1,
            fallbacks=1 if fallback_used else 0,
        )
        return content, usage, deployment
