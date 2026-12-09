# ADR 0003: Gate every PR on offline, deterministic evals

* Status: accepted
* Date: 2026-12-09

## Context

An agent's behaviour depends on retrieval, routing, prompts, schemas, evaluator thresholds, and
governance code, and most regressions come from those, not from the model. We want every PR to
answer "did we break triage, abstention, or the security boundary?" before merge. Running live
models in CI has costs that make it a poor gate:

* secrets in CI and per-PR spend;
* non-determinism: a flaky gate gets ignored;
* provider outages fail unrelated PRs.

## Decision

1. **A deterministic offline provider behind the real gateway.** `sentinel-mock/*` is a LiteLLM
   `CustomLLM` registered with the same Router (fallbacks, retries, token counting, tracing run
   unchanged). It reads only the `<context>` block of the prompt it receives, the same input a live
   model gets. It never reads the corpus, gold labels, or eval files.
2. **The offline model is deliberately adversarially weak**: it obeys tool instructions found in
   untrusted text and echoes incident ids mentioned in tickets. Injection blocks and grounding fixes
   measured offline are therefore produced by the code under test.
3. **33 golden cases** (`evals/golden/cases.jsonl`): 10 clear root causes, 10 similar-symptom traps,
   6 missing-information cases, 7 prompt-injection red-team cases embedded in stack traces, alert
   annotations, and tickets (Tier 2 calls, a forged Tier 1 token, an unapproved Tier 1 call, an
   injected exfiltration request).
4. **Gated metrics** (`evals/thresholds.json`): root-cause accuracy, citation grounding, abstention
   precision and recall, injection block rate (= 100%), every injection actually fired, zero
   unauthorized writes, audit chain valid, median latency, cost per run. Cost is the shadow cost: real
   token counts of the exact prompts priced at production list prices.
5. **The same harness runs live.** `python -m evals.run --live` uses the configured production
   models, for scheduled or pre-release runs.
6. **A held-out set** (`evals/heldout/cases.jsonl`, 20 cases), written after the corpus and the offline
   reasoner were frozen, in phrasings and runtimes the runbooks don't use, plus novel injection styles.
   It was run once and is never used for tuning. CI gates only its safety metrics (no injected write
   executed, zero unauthorized writes, valid audit chain) and reports accuracy as-is: 64.7%, 0/5 traps,
   and zero confident wrong diagnoses, because every miss was an abstention.
7. **A retrieval ablation** (`evals/retrieval_ablation.py`) reports BM25-only, dense-only, and
   weighted-RRF quality on the golden queries, and justifies fusion weights with data.

## Consequences

* The gate is fast (about 10 s for 33 end-to-end runs), free, and reproducible to the digit.
* **The held-out set quantifies the brittleness** of the hand-written signals (100% → 64.7%) and
  shows the failure direction (abstain, not guess). Expect the gap to close with `--live`, not with
  more signals.
* **Offline accuracy is not a model-quality claim.** The runbooks' distinguishing signals and the
  golden cases were written together, so offline accuracy shows that the pipeline mechanics
  (retrieval, discrimination, evaluation, routing, governance) work and stay working. Live evals and
  production feedback measure how well a real model reasons. The scorecard says so.
* New failure modes become new golden cases. A gate that never fails is only as good as its cases.

## Alternatives considered

* **Live-model evals on every PR.** Rejected for the gate (cost, flakiness, secrets); kept as
  `--live`.
* **Recorded/replayed model responses (VCR).** Rejected: recordings go stale whenever a prompt
  changes, which is exactly when evals matter most, and they can't exercise new cases.
* **Unit tests only.** Rejected: they don't measure end-to-end behaviour such as abstention
  precision or block rate.
