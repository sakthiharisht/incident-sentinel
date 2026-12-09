from __future__ import annotations

import math
from pathlib import Path

import pytest

from retrieval.bm25 import BM25Index, idf
from retrieval.corpus import DocKind, load_documents
from retrieval.embeddings import HashingEmbedder, cosine
from retrieval.fusion import RRF_K, reciprocal_rank_fusion
from retrieval.store import HybridRetriever, InMemoryHybridIndex
from retrieval.text import stem, tokenize


def test_rrf_rewards_agreement_between_lists() -> None:
    fused = reciprocal_rank_fusion([["a", "b", "c"], ["b", "a", "d"]])
    ids = [f.doc_id for f in fused]
    assert ids[:2] == ["a", "b"]  # tie on score, broken by id
    assert math.isclose(fused[0].score, 1 / (RRF_K + 1) + 1 / (RRF_K + 2))
    assert {f.doc_id: f.ranks for f in fused}["d"] == (None, 3)


def test_rrf_single_list_hit_ranks_below_double_hit() -> None:
    fused = reciprocal_rank_fusion([["solo", "both"], ["both"]])
    assert [f.doc_id for f in fused] == ["both", "solo"]


def test_tokenize_splits_compounds_and_stems() -> None:
    tokens = tokenize("Consumer exceeded max.poll.interval.ms while rebalancing")
    assert "max.poll.interval.ms" in tokens
    assert {"poll", "interval", "ms"} <= set(tokens)
    assert stem("rebalancing") == "rebalanc"
    assert "while" not in tokens


def test_bm25_prefers_rare_matching_terms() -> None:
    index = BM25Index()
    index.add("pool", "queuepool limit reached connection timeout")
    index.add("generic", "timeout timeout timeout error")
    index.add("other", "certificate expired")
    ranked = index.search("queuepool timeout", limit=3)
    assert ranked[0][0] == "pool"
    assert all(doc != "other" for doc, _ in ranked)
    assert idf(10, 1) > idf(10, 9)


def test_bm25_update_replaces_document() -> None:
    index = BM25Index()
    index.add("doc", "kafka lag")
    index.add("doc", "disk full")
    assert len(index) == 1
    assert index.search("kafka", limit=5) == []
    assert index.search("disk", limit=5)[0][0] == "doc"


def test_hashing_embedder_is_deterministic_normalised_and_lexically_sensitive() -> None:
    a, b = HashingEmbedder(384), HashingEmbedder(384)
    v1 = a.embed_one("pods OOMKilled with exit code 137")
    assert v1 == b.embed_one("pods OOMKilled with exit code 137")
    assert math.isclose(math.sqrt(sum(x * x for x in v1)), 1.0, rel_tol=1e-9)
    near = a.embed_one("container oomkilled exit code 137 memory limit")
    far = a.embed_one("TLS certificate expired on the edge gateway")
    assert cosine(v1, near) > cosine(v1, far)


def test_embedder_rejects_tiny_dimensions() -> None:
    with pytest.raises(ValueError, match="dim"):
        HashingEmbedder(8)


def test_corpus_loads_with_unique_ids_and_valid_signals(seed_dir: Path) -> None:
    docs = load_documents(seed_dir)
    assert len(docs) >= 25
    assert len({d.id for d in docs}) == len(docs)
    categories = {d.root_cause_category for d in docs if d.kind is DocKind.RUNBOOK}
    # every past incident points at a category that has a runbook
    assert {d.root_cause_category for d in docs if d.kind is DocKind.INCIDENT} <= categories


@pytest.mark.anyio
async def test_hybrid_retriever_finds_the_right_runbook(seed_dir: Path) -> None:
    embedder = HashingEmbedder(384)
    index = InMemoryHybridIndex(embedder)
    await index.upsert(load_documents(seed_dir))
    retriever = HybridRetriever(index, embedder)
    hits = await retriever.search(
        "QueuePool limit of size 10 overflow 10 reached timeout", kind=DocKind.RUNBOOK, k=3
    )
    assert hits[0].document.id == "RB-101"
    assert all(h.document.kind is DocKind.RUNBOOK for h in hits)
    assert hits[0].lexical_rank is not None and hits[0].dense_rank is not None
    incidents = await retriever.search(
        "consumer lag error deserializing at offset", kind=DocKind.INCIDENT, k=3
    )
    assert incidents[0].document.id == "INC-2279"


def test_weighted_rrf_lets_a_strong_leg_dominate() -> None:
    lexical, dense = ["pool", "b", "leak"], ["leak", "c", "d", "pool"]
    assert reciprocal_rank_fusion([lexical, dense])[0].doc_id == "leak"
    assert reciprocal_rank_fusion([lexical, dense], weights=(1.0, 0.5))[0].doc_id == "pool"
    with pytest.raises(ValueError, match="one weight"):
        reciprocal_rank_fusion([lexical, dense], weights=(1.0,))


@pytest.mark.anyio
async def test_litellm_embedder_requests_fixed_dimensions_and_validates_them(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import litellm

    from retrieval.embeddings import LiteLLMEmbedder

    seen: dict[str, object] = {}

    async def fake_aembedding(**kwargs: object) -> object:
        seen.update(kwargs)
        dims = 384 if kwargs["model"] == "good" else 12
        return type("Resp", (), {"data": [{"embedding": [0.1] * dims} for _ in kwargs["input"]]})()  # type: ignore[attr-defined]

    monkeypatch.setattr(litellm, "aembedding", fake_aembedding)
    vectors = await LiteLLMEmbedder("good", 384).embed(["a", "b"])
    assert len(vectors) == 2 and len(vectors[0]) == 384
    assert seen["dimensions"] == 384 and seen["input"] == ["a", "b"]
    with pytest.raises(ValueError, match="384-dimensional"):
        await LiteLLMEmbedder("bad", 384).embed(["a"])
