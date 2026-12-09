# Retrieval ablation (runbooks, golden-set queries)

26 queries; relevant = runbook with the expected root-cause category.

| Retriever | MRR | Recall@1 | Recall@5 |
|---|---:|---:|---:|
| BM25 only | 0.910 | 0.85 | 1.00 |
| Dense only (hashing embedder) | 0.848 | 0.77 | 0.96 |
| Hybrid RRF, dense weight 1.0 | 0.931 | 0.88 | 1.00 |
| Hybrid RRF, dense weight 0.75 | 0.950 | 0.92 | 1.00 |
| Hybrid RRF, dense weight 0.5 | 0.950 | 0.92 | 1.00 |
| Hybrid RRF, dense weight 0.25 | 0.929 | 0.88 | 1.00 |
