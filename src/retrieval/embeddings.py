"""Dense embeddings.

``HashingEmbedder`` is the deterministic offline default: signed feature hashing over word unigrams,
bigrams, and character 4-grams, L2-normalised. It captures sub-word overlap (``OOMKilled`` vs
``oom-killed``, ``deserialize`` vs ``deserialization``) that BM25 misses, but it is not semantic;
set ``SENTINEL_EMBEDDING_MODEL`` (any LiteLLM embedding model that supports ``dimensions``) for
real semantic vectors. Both produce ``SENTINEL_EMBEDDING_DIM``-dimensional vectors so the pgvector
column type never changes.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import defaultdict
from collections.abc import Sequence
from itertools import pairwise
from typing import Protocol

from retrieval.text import tokenize


class Embedder(Protocol):
    dim: int

    async def embed(self, texts: Sequence[str]) -> list[list[float]]: ...


def _hash(feature: str) -> int:
    return int.from_bytes(hashlib.blake2b(feature.encode(), digest_size=8).digest(), "big")


class HashingEmbedder:
    def __init__(self, dim: int = 384) -> None:
        if dim < 16:
            raise ValueError("embedding dim must be >= 16")
        self.dim = dim

    def embed_one(self, text: str) -> list[float]:
        tokens = tokenize(text)
        features: defaultdict[str, float] = defaultdict(float)
        for token in tokens:
            features[f"w:{token}"] += 1.0
        for left, right in pairwise(tokens):
            features[f"b:{left}_{right}"] += 0.5
        for word in re.findall(r"[a-z0-9]+", text.lower()):
            padded = f"^{word}$"
            for i in range(max(1, len(padded) - 3)):
                features[f"c:{padded[i : i + 4]}"] += 0.25
        vector = [0.0] * self.dim
        for feature, weight in features.items():
            h = _hash(feature)
            sign = 1.0 if (h >> 63) & 1 else -1.0
            vector[h % self.dim] += sign * (1.0 + math.log(weight)) if weight >= 1 else sign * weight
        norm = math.sqrt(sum(v * v for v in vector))
        return [v / norm for v in vector] if norm else vector

    async def embed(self, texts: Sequence[str]) -> list[list[float]]:
        return [self.embed_one(t) for t in texts]


class LiteLLMEmbedder:
    def __init__(self, model: str, dim: int) -> None:
        self.model = model
        self.dim = dim

    async def embed(self, texts: Sequence[str]) -> list[list[float]]:
        import litellm

        import llm  # noqa: F401  # pins LiteLLM's import-time defaults (no .env loading)

        response = await litellm.aembedding(model=self.model, input=list(texts), dimensions=self.dim)
        vectors = [list(map(float, item["embedding"])) for item in response.data]
        if any(len(v) != self.dim for v in vectors):
            raise ValueError(f"{self.model} returned vectors that are not {self.dim}-dimensional")
        return vectors


def cosine(a: Sequence[float], b: Sequence[float]) -> float:
    """Vectors are L2-normalised, so the dot product is the cosine similarity."""
    return sum(x * y for x, y in zip(a, b, strict=True))
