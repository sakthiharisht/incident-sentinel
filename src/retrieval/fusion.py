"""Reciprocal Rank Fusion (Cormack et al., 2009).

RRF combines rankings rather than raw scores, so BM25 scores (unbounded) and cosine similarities
([-1, 1]) never need calibrating against each other. ``k=60`` is the paper's default; it damps the
advantage of a single list's top rank so agreement between lists wins.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

RRF_K = 60


@dataclass(frozen=True, slots=True)
class FusedResult:
    doc_id: str
    score: float
    ranks: tuple[int | None, ...]


def reciprocal_rank_fusion(
    rankings: Sequence[Sequence[str]], *, k: int = RRF_K, weights: Sequence[float] | None = None
) -> list[FusedResult]:
    """Fuse ranked id lists (best first). Ranks in the result are 1-based, ``None`` if absent.

    ``weights`` scale each list's contribution (weighted RRF); equal weights reproduce plain RRF.
    """
    w = list(weights) if weights is not None else [1.0] * len(rankings)
    if len(w) != len(rankings):
        raise ValueError("one weight per ranking is required")
    positions: list[dict[str, int]] = [{doc: i + 1 for i, doc in enumerate(r)} for r in rankings]
    all_ids = {doc for ranking in rankings for doc in ranking}
    fused = [
        FusedResult(
            doc_id=doc,
            score=sum(
                weight / (k + pos[doc]) for weight, pos in zip(w, positions, strict=True) if doc in pos
            ),
            ranks=tuple(pos.get(doc) for pos in positions),
        )
        for doc in all_ids
    ]
    fused.sort(key=lambda r: (-r.score, r.doc_id))
    return fused
