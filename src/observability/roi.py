"""ROI ledger: estimated engineer minutes saved versus LLM spend, per run.

The estimate is deliberately conservative and every assumption is a named constant:

* ``BASELINE_TRIAGE_MINUTES``: median time for an on-call engineer to triage that kind of signal
  by hand (read logs, search runbooks, check deploys, write the summary). Calibrate per team.
* ``OUTCOME_CREDIT``: share of that work the run actually removed. A diagnosis whose follow-up a
  human rejected still saved the investigation, so it earns partial credit; an abstention that
  asked the right questions earns a little; a halted run earns nothing.
* Reviewer time (``SENTINEL_REVIEW_MINUTES_PER_RUN``) is always subtracted, so a run can show zero
  savings but never negative minutes.
"""

from __future__ import annotations

from core.schemas import Incident, IncidentSource, Outcome, RoiEntry, RunStatus, Usage

BASELINE_TRIAGE_MINUTES: dict[IncidentSource, float] = {
    IncidentSource.GITHUB_ACTIONS: 25.0,
    IncidentSource.ALERT: 45.0,
    IncidentSource.TICKET: 30.0,
}

OUTCOME_CREDIT: dict[tuple[Outcome, bool], float] = {
    (Outcome.DIAGNOSED, True): 1.0,  # diagnosis accepted and the follow-up executed
    (Outcome.DIAGNOSED, False): 0.5,  # diagnosis accepted, follow-up rejected or not executed
    (Outcome.ABSTAINED, True): 0.3,  # clarification request sent
    (Outcome.ABSTAINED, False): 0.15,
    (Outcome.HALTED, True): 0.0,
    (Outcome.HALTED, False): 0.0,
}


def compute_roi(
    *,
    run_id: str,
    incident: Incident,
    category: str | None,
    outcome: Outcome,
    status: RunStatus,
    action_executed: bool,
    usage: Usage,
    hourly_rate_usd: float,
    review_minutes: float,
) -> RoiEntry:
    baseline = BASELINE_TRIAGE_MINUTES[incident.source]
    credit = OUTCOME_CREDIT[(outcome, action_executed)]
    minutes_saved = max(0.0, baseline * credit - review_minutes) if credit else 0.0
    value = minutes_saved / 60.0 * hourly_rate_usd
    cost = usage.cost_usd
    return RoiEntry(
        run_id=run_id,
        incident_id=incident.id,
        source=incident.source,
        category=category,
        outcome=outcome,
        status=status,
        baseline_minutes=baseline,
        minutes_saved=round(minutes_saved, 2),
        llm_cost_usd=round(cost, 6),
        input_tokens=usage.input_tokens,
        output_tokens=usage.output_tokens,
        value_usd=round(value, 2),
        net_value_usd=round(value - cost, 2),
        roi_multiple=round(value / cost, 1) if cost > 0 else None,
    )
