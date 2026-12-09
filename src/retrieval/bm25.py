"""Okapi BM25 (k1=1.2, b=0.75) with the same IDF form as the PostgreSQL implementation."""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Sequence

from retrieval.text import tokenize

K1 = 1.2
B = 0.75


def idf(n_docs: int, doc_freq: int) -> float:
    return math.log(1 + (n_docs - doc_freq + 0.5) / (doc_freq + 0.5))


class BM25Index:
    def __init__(self) -> None:
        self._ids: list[str] = []
        self._tf: list[Counter[str]] = []
        self._len: list[int] = []
        self._df: Counter[str] = Counter()

    def __len__(self) -> int:
        return len(self._ids)

    def add(self, doc_id: str, text: str) -> None:
        if doc_id in self._ids:
            self.remove(doc_id)
        tf = Counter(tokenize(text))
        self._ids.append(doc_id)
        self._tf.append(tf)
        self._len.append(sum(tf.values()))
        self._df.update(tf.keys())

    def remove(self, doc_id: str) -> None:
        i = self._ids.index(doc_id)
        self._df.subtract(self._tf[i].keys())
        del self._ids[i], self._tf[i], self._len[i]

    def search(
        self, query: str, *, limit: int, allowed: Sequence[str] | None = None
    ) -> list[tuple[str, float]]:
        terms = set(tokenize(query))
        allowed_set = set(allowed) if allowed is not None else None
        pool = [i for i, d in enumerate(self._ids) if allowed_set is None or d in allowed_set]
        if not terms or not pool:
            return []
        n = len(pool)
        avgdl = max(sum(self._len[i] for i in pool) / n, 1.0)
        df = {t: sum(1 for i in pool if t in self._tf[i]) for t in terms}
        scored: list[tuple[str, float]] = []
        for i in pool:
            tf = self._tf[i]
            score = 0.0
            for term in terms:
                f = tf.get(term, 0)
                if f:
                    score += idf(n, df[term]) * f * (K1 + 1) / (f + K1 * (1 - B + B * self._len[i] / avgdl))
            if score > 0:
                scored.append((self._ids[i], score))
        scored.sort(key=lambda item: (-item[1], item[0]))
        return scored[:limit]
