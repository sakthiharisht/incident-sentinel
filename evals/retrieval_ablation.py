"""Retrieval ablation: lexical vs dense vs hybrid (RRF) on the golden incidents.

Each answerable golden case becomes a query (the signal-extraction ``search_query`` for its incident
and CI log); a runbook is relevant if it carries the case's expected root-cause category. Reports
MRR, Recall@1 and Recall@5 over runbooks for each leg and for weighted RRF.

    python -m evals.retrieval_ablation
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from core.config import REPO_ROOT
from llm.offline_reasoner import extract_signals
from retrieval.corpus import DocKind, load_documents
from retrieval.embeddings import HashingEmbedder
from retrieval.fusion import reciprocal_rank_fusion
from retrieval.store import CANDIDATES_PER_LEG, InMemoryHybridIndex

EVAL_DIR = Path(__file__).resolve().parent
WEIGHTS = (1.0, 0.75, 0.5, 0.25)


def _metrics(
    rankings: Sequence[tuple[list[str], str]], category_of: dict[str, str]
) -> tuple[float, float, float]:
    mrr = r1 = r5 = 0.0
    for ranking, expected in rankings:
        position = next((i for i, doc in enumerate(ranking) if category_of[doc] == expected), None)
        if position is not None:
            mrr += 1 / (position + 1)
            r1 += position == 0
            r5 += position < 5
    n = len(rankings) or 1
    return mrr / n, r1 / n, r5 / n


async def run(cases_text: str) -> list[tuple[str, float, float, float]]:
    docs = load_documents(REPO_ROOT / "data" / "seed")
    category_of = {d.id: d.root_cause_category for d in docs}
    embedder = HashingEmbedder(384)
    index = InMemoryHybridIndex(embedder)
    await index.upsert(docs)

    legs: list[tuple[list[str], list[str], str]] = []
    for line in cases_text.splitlines():
        if not line.strip():
            continue
        case = json.loads(line)
        expected = case["expected"]["root_cause_category"]
        if not expected:
            continue
        query = extract_signals(
            {"incident": case["incident"], "ci_log": (case.get("ci_log") or {}).get("log_text", "")}
        )["search_query"]
        vector = (await embedder.embed([query]))[0]
        lexical = await index.lexical(query, kind=DocKind.RUNBOOK, limit=CANDIDATES_PER_LEG)
        dense = await index.dense(vector, kind=DocKind.RUNBOOK, limit=CANDIDATES_PER_LEG)
        legs.append((lexical, dense, expected))

    rows: list[tuple[str, float, float, float]] = []

    def add(label: str, rank: Callable[[list[str], list[str]], list[str]]) -> None:
        rows.append((label, *_metrics([(rank(lex, den), exp) for lex, den, exp in legs], category_of)))

    add("BM25 only", lambda lex, den: lex)
    add("Dense only (hashing embedder)", lambda lex, den: den)

    def hybrid(weight: float) -> Callable[[list[str], list[str]], list[str]]:
        def rank(lex: list[str], den: list[str]) -> list[str]:
            return [f.doc_id for f in reciprocal_rank_fusion([lex, den], weights=(1.0, weight))]

        return rank

    for w in WEIGHTS:
        add(f"Hybrid RRF, dense weight {w}", hybrid(w))
    return rows


def render(rows: list[tuple[str, float, float, float]], n_queries: int) -> str:
    lines = [
        "# Retrieval ablation (runbooks, golden-set queries)",
        "",
        f"{n_queries} queries; relevant = runbook with the expected root-cause category.",
        "",
        "| Retriever | MRR | Recall@1 | Recall@5 |",
        "|---|---:|---:|---:|",
    ]
    lines += [f"| {label} | {mrr:.3f} | {r1:.2f} | {r5:.2f} |" for label, mrr, r1, r5 in rows]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, default=EVAL_DIR / "golden" / "cases.jsonl")
    parser.add_argument("--out", type=Path, default=EVAL_DIR / "results" / "retrieval_ablation.md")
    args = parser.parse_args(argv)
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is not None:
        reconfigure(encoding="utf-8", errors="replace")
    cases_text = args.cases.read_text(encoding="utf-8")
    rows = asyncio.run(run(cases_text))
    n_queries = sum(
        1
        for line in cases_text.splitlines()
        if line.strip() and json.loads(line)["expected"]["root_cause_category"]
    )
    report = render(rows, n_queries)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report, encoding="utf-8")
    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
