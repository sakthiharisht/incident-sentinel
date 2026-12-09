# ADR 0002: Separate retrieval, generation, and evaluation; make abstention a first-class outcome

* Status: accepted
* Date: 2026-12-09

## Context

Root-cause analysis fails in two characteristic ways:

1. **Confident wrong answers on similar symptoms.** `OOMKilled` is a leak *or* a limit cut by the
   last deploy; `x509: certificate has expired or is not yet valid` is an expired certificate *or* a
   node with a drifting clock; pool exhaustion, a failover to a read-only node, and a migration lock
   all show up as "database timeouts".
2. **Ungrounded explanations.** A single agent that searches, reasons, and judges itself in one loop
   tends to find evidence that fits its first hypothesis, and its citations can't be checked against
   anything fixed.

On-call engineers can act on "I don't know yet, here is what I need" much more safely than on a
fluent guess.

## Decision

1. **Retrieval before reasoning, in code.** `collect_context` and `investigate` gather evidence
   through Tier 0 MCP tools. The baseline searches are not optional and do not depend on the model;
   the fast model may add lookups. The resulting evidence list is frozen in state.
2. **Generator** (`agent/generator.py`, strong tier): no tool access. It receives the incident,
   extracted signals, and the frozen evidence, and returns a typed `Diagnosis` (category, cited
   evidence ids, severity, confidence, recommended Tier 1 action, missing info).
3. **Evaluator** (`agent/evaluator.py`), cheapest checks first:
   * deterministic: every citation exists in the evidence set; every cited runbook/incident carries the
     claimed category; the category was retrieved at all; the recommended action is Tier 1;
     confidence clears the floor; low confidence comes with questions;
   * LLM rubric (fast tier, a different model and prompt from the generator), only when the
     deterministic gate passes: grounding, root-cause support, confidence calibration, missing-data
     detection.
4. **Three verdicts.** `accept` → propose the action for approval. `revise` → regenerate with the
   evaluator's precise feedback (bounded by `max_generation_attempts`). `abstain` → a structured
   `request_missing_info` action whose questions come from the competing runbooks' clarifying
   questions.
5. **Runbooks encode discrimination.** Each runbook lists distinguishing signals and counter-signals.
   Symptoms that a plausible rival category also explains are not counted as discriminating.

## Consequences

* Grounding is checkable and measured. In the offline eval, generator first drafts are 97.4%
  grounded and accepted outputs are 100%, with two revise loops triggered by echoed incident ids
  in ticket text.
* Abstention is measured like any other prediction (precision and recall gates in CI).
* An extra fast-tier call per run (~$0.0004 at list price) and one possible regeneration.
* The paid judge never scores a diagnosis already known to be ungrounded.
* Runbook quality now directly drives accuracy; distinguishing signals become part of runbook
  review.

## Alternatives considered

* **Single ReAct agent with self-critique.** Rejected: self-evaluation by the same call shares its
  blind spots, and tool access during reasoning breaks the fixed citation set.
* **LLM-only judge.** Rejected as the first line: deterministic checks are free, exact, and can't be
  talked out of a failure.
* **Confidence threshold without abstention routing.** Rejected: a low-confidence answer still
  needs a useful next step, and the clarification request is that step.
