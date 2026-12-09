"""Hybrid (lexical + dense) indexes fused with RRF.

``InMemoryHybridIndex`` backs offline runs and tests. ``PgVectorHybridIndex`` is the production
backend: BM25 computed in SQL over ``tsvector`` lexemes (true Okapi BM25 rather than
``ts_rank``, with term statistics derived from the GIN-indexed ``tsvector`` column) and cosine
distance over an HNSW-indexed ``vector`` column. Both legs return ranked candidates; fusion happens
in one place (:func:`retrieval.fusion.reciprocal_rank_fusion`) so the backends cannot drift.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool

from observability.tracing import record_retrieval, retrieval_span
from retrieval.bm25 import K1, B, BM25Index
from retrieval.corpus import DocKind, Document
from retrieval.embeddings import Embedder, cosine
from retrieval.fusion import reciprocal_rank_fusion

CANDIDATES_PER_LEG = 20


@dataclass(frozen=True, slots=True)
class SearchHit:
    document: Document
    score: float
    lexical_rank: int | None
    dense_rank: int | None


class HybridIndex(Protocol):
    async def upsert(self, docs: Sequence[Document]) -> None: ...

    async def lexical(self, query: str, *, kind: DocKind | None, limit: int) -> list[str]: ...

    async def dense(self, vector: list[float], *, kind: DocKind | None, limit: int) -> list[str]: ...

    async def get(self, ids: Sequence[str]) -> dict[str, Document]: ...

    async def count(self) -> int: ...


class InMemoryHybridIndex:
    def __init__(self, embedder: Embedder) -> None:
        self._embedder = embedder
        self._docs: dict[str, Document] = {}
        self._vectors: dict[str, list[float]] = {}
        self._bm25 = BM25Index()

    async def upsert(self, docs: Sequence[Document]) -> None:
        vectors = await self._embedder.embed([d.index_text() for d in docs])
        for doc, vector in zip(docs, vectors, strict=True):
            self._docs[doc.id] = doc
            self._vectors[doc.id] = vector
            self._bm25.add(doc.id, doc.index_text())

    def _ids(self, kind: DocKind | None) -> list[str]:
        return [d.id for d in self._docs.values() if kind is None or d.kind == kind]

    async def lexical(self, query: str, *, kind: DocKind | None, limit: int) -> list[str]:
        return [doc_id for doc_id, _ in self._bm25.search(query, limit=limit, allowed=self._ids(kind))]

    async def dense(self, vector: list[float], *, kind: DocKind | None, limit: int) -> list[str]:
        scored = [(doc_id, cosine(vector, self._vectors[doc_id])) for doc_id in self._ids(kind)]
        scored.sort(key=lambda item: (-item[1], item[0]))
        return [doc_id for doc_id, _ in scored[:limit]]

    async def get(self, ids: Sequence[str]) -> dict[str, Document]:
        return {i: self._docs[i] for i in ids if i in self._docs}

    async def count(self) -> int:
        return len(self._docs)


SCHEMA_SQL = """
CREATE EXTENSION IF NOT EXISTS vector;
CREATE TABLE IF NOT EXISTS sentinel_documents (
  id          text PRIMARY KEY,
  kind        text NOT NULL,
  payload     jsonb NOT NULL,
  content     text NOT NULL,
  tsv         tsvector GENERATED ALWAYS AS (to_tsvector('english', content)) STORED,
  embedding   vector({dim}) NOT NULL
);
CREATE INDEX IF NOT EXISTS sentinel_documents_tsv_idx ON sentinel_documents USING gin (tsv);
CREATE INDEX IF NOT EXISTS sentinel_documents_embedding_idx
  ON sentinel_documents USING hnsw (embedding vector_cosine_ops);
"""

# Okapi BM25 over tsvector lexemes. Term frequency = number of positions of the lexeme in the
# document; document length = total positions. Only documents containing a query lexeme are scored.
BM25_SQL = """
WITH q AS (
  SELECT DISTINCT lexeme FROM unnest(to_tsvector('english', %(query)s))
),
corpus AS (
  SELECT id, tsv FROM sentinel_documents WHERE (%(kind)s::text IS NULL OR kind = %(kind)s::text)
),
lengths AS (
  SELECT c.id, (SELECT coalesce(sum(coalesce(array_length(u.positions, 1), 1)), 0)
                FROM unnest(c.tsv) AS u) AS dl
  FROM corpus c
),
globals AS (
  SELECT count(*)::float8 AS n, greatest(avg(dl), 1)::float8 AS avgdl FROM lengths
),
tf AS (
  SELECT c.id, u.lexeme, coalesce(array_length(u.positions, 1), 1)::float8 AS tf
  FROM corpus c, unnest(c.tsv) AS u
  WHERE u.lexeme IN (SELECT lexeme FROM q)
),
df AS (
  SELECT lexeme, count(*)::float8 AS df FROM tf GROUP BY lexeme
)
SELECT tf.id,
       sum(ln(1 + (g.n - df.df + 0.5) / (df.df + 0.5))
           * tf.tf * (%(k1)s + 1) / (tf.tf + %(k1)s * (1 - %(b)s + %(b)s * l.dl / g.avgdl))) AS score
FROM tf
JOIN df USING (lexeme)
JOIN lengths l ON l.id = tf.id
CROSS JOIN globals g
GROUP BY tf.id
ORDER BY score DESC, tf.id
LIMIT %(limit)s
"""

DENSE_SQL = """
SELECT id FROM sentinel_documents
WHERE (%(kind)s::text IS NULL OR kind = %(kind)s::text)
ORDER BY embedding <=> %(vec)s::vector, id
LIMIT %(limit)s
"""


def _vector_literal(vector: Sequence[float]) -> str:
    return "[" + ",".join(f"{v:.7f}" for v in vector) + "]"


class PgVectorHybridIndex:
    def __init__(self, pool: AsyncConnectionPool, embedder: Embedder) -> None:
        self._pool = pool
        self._embedder = embedder

    async def init_schema(self) -> None:
        async with self._pool.connection() as conn:
            await conn.execute(SCHEMA_SQL.replace("{dim}", str(int(self._embedder.dim))))

    async def upsert(self, docs: Sequence[Document]) -> None:
        vectors = await self._embedder.embed([d.index_text() for d in docs])
        async with self._pool.connection() as conn, conn.cursor() as cur:
            for doc, vector in zip(docs, vectors, strict=True):
                await cur.execute(
                    """
                    INSERT INTO sentinel_documents (id, kind, payload, content, embedding)
                    VALUES (%(id)s, %(kind)s, %(payload)s, %(content)s, %(vec)s::vector)
                    ON CONFLICT (id) DO UPDATE SET kind = EXCLUDED.kind, payload = EXCLUDED.payload,
                      content = EXCLUDED.content, embedding = EXCLUDED.embedding
                    """,
                    {
                        "id": doc.id,
                        "kind": doc.kind.value,
                        "payload": Jsonb(doc.model_dump(mode="json")),
                        "content": doc.index_text(),
                        "vec": _vector_literal(vector),
                    },
                )

    async def lexical(self, query: str, *, kind: DocKind | None, limit: int) -> list[str]:
        params: dict[str, Any] = {
            "query": query,
            "kind": kind.value if kind else None,
            "k1": K1,
            "b": B,
            "limit": limit,
        }
        async with self._pool.connection() as conn, conn.cursor() as cur:
            await cur.execute(BM25_SQL, params)
            return [str(row[0]) for row in await cur.fetchall()]

    async def dense(self, vector: list[float], *, kind: DocKind | None, limit: int) -> list[str]:
        params = {"vec": _vector_literal(vector), "kind": kind.value if kind else None, "limit": limit}
        async with self._pool.connection() as conn, conn.cursor() as cur:
            await cur.execute(DENSE_SQL, params)
            return [str(row[0]) for row in await cur.fetchall()]

    async def get(self, ids: Sequence[str]) -> dict[str, Document]:
        if not ids:
            return {}
        async with self._pool.connection() as conn, conn.cursor() as cur:
            await cur.execute("SELECT id, payload FROM sentinel_documents WHERE id = ANY(%s)", (list(ids),))
            return {str(r[0]): Document.model_validate(r[1]) for r in await cur.fetchall()}

    async def count(self) -> int:
        async with self._pool.connection() as conn, conn.cursor() as cur:
            await cur.execute("SELECT count(*) FROM sentinel_documents")
            row = await cur.fetchone()
            return int(row[0]) if row else 0


class HybridRetriever:
    """Runs both legs, fuses with RRF, and traces the retrieval as a RETRIEVER span."""

    def __init__(self, index: HybridIndex, embedder: Embedder, *, dense_weight: float = 1.0) -> None:
        self.index = index
        self._embedder = embedder
        self._weights = (1.0, dense_weight)

    async def search(self, query: str, *, kind: DocKind | None, k: int) -> list[SearchHit]:
        with retrieval_span(query=query, kind=kind.value if kind else "all", k=k) as span:
            vector = (await self._embedder.embed([query]))[0]
            lexical = await self.index.lexical(query, kind=kind, limit=CANDIDATES_PER_LEG)
            dense = await self.index.dense(vector, kind=kind, limit=CANDIDATES_PER_LEG)
            fused = reciprocal_rank_fusion([lexical, dense], weights=self._weights)[:k]
            docs = await self.index.get([f.doc_id for f in fused])
            hits = [
                SearchHit(
                    document=docs[f.doc_id], score=f.score, lexical_rank=f.ranks[0], dense_rank=f.ranks[1]
                )
                for f in fused
                if f.doc_id in docs
            ]
            span.set_attribute("sentinel.retrieval.lexical_candidates", len(lexical))
            span.set_attribute("sentinel.retrieval.dense_candidates", len(dense))
            span.set_attribute("sentinel.retrieval.returned", len(hits))
            record_retrieval(span, [(h.document.id, h.score, h.lexical_rank, h.dense_rank) for h in hits])
            return hits
