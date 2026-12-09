"""List prices (USD per 1M tokens) used for cost accounting and budget pre-flight checks.

Anthropic first-party rates as of 2026-11. Claude Haiku 5.5 is $0.50/$2.50 above 100K input tokens;
prompts here stay far below that, so the base rate applies. Offline mock deployments are priced as
the production model they stand in for ("shadow cost"), so Cost/Run in offline evals reflects the
real token footprint of the exact prompts priced at production rates.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Price:
    input_per_mtok: float
    output_per_mtok: float

    def cost(self, input_tokens: int, output_tokens: int) -> float:
        return (input_tokens * self.input_per_mtok + output_tokens * self.output_per_mtok) / 1_000_000


PRICES: dict[str, Price] = {
    "claude-opus-5-5": Price(4.00, 20.00),
    "claude-sonnet-5-5": Price(2.00, 10.00),
    "claude-haiku-5-5": Price(0.10, 0.50),
    "claude-fable-5-2": Price(8.00, 40.00),
}

# Unknown models are priced conservatively so a misconfiguration cannot silently bypass the budget.
UNKNOWN_MODEL_PRICE = Price(10.00, 50.00)


def price_for(model: str) -> Price:
    """Resolve ``provider/model`` or bare model ids, e.g. ``anthropic/claude-opus-5-5``."""
    bare = model.rsplit("/", 1)[-1]
    return PRICES.get(bare, UNKNOWN_MODEL_PRICE)
