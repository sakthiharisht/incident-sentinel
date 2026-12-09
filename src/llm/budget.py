"""Hard per-run token and cost ceilings.

The budget is derived from usage already recorded in the run's checkpointed state, so it survives
crashes and resumes: a resumed run cannot "forget" what it spent and overshoot its cap.
"""

from __future__ import annotations

from dataclasses import dataclass

from core.schemas import Usage
from llm.pricing import Price


class BudgetExceededError(RuntimeError):
    """Raised before a call that could cross a ceiling. ``usage`` is what was spent before refusing."""

    def __init__(self, reason: str, usage: Usage | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.usage = usage or Usage()


@dataclass(frozen=True, slots=True)
class BudgetGuard:
    max_tokens: int
    max_cost_usd: float

    def preflight(self, *, spent: Usage, est_input_tokens: int, max_output_tokens: int, price: Price) -> None:
        """Refuse a call whose worst case (full ``max_output_tokens``) would cross a ceiling."""
        projected_tokens = spent.total_tokens + est_input_tokens + max_output_tokens
        if projected_tokens > self.max_tokens:
            raise BudgetExceededError(
                f"token ceiling: {spent.total_tokens} spent + {est_input_tokens + max_output_tokens} "
                f"worst-case > {self.max_tokens}"
            )
        projected_cost = spent.cost_usd + price.cost(est_input_tokens, max_output_tokens)
        if projected_cost > self.max_cost_usd:
            raise BudgetExceededError(
                f"cost ceiling: ${spent.cost_usd:.4f} spent, worst-case ${projected_cost:.4f} "
                f"> ${self.max_cost_usd:.2f}"
            )
