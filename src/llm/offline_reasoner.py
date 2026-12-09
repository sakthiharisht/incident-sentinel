"""Deterministic stand-in for the LLM in offline mode.

Design rules, which the eval numbers depend on:

1. It sees exactly the prompt a live model sees and parses only the ``<context>`` block. It never
   reads the corpus, gold labels, or eval files directly; everything it knows arrives through
   retrieval, so offline evals genuinely measure the retrieval + routing + evaluation pipeline.
2. It reasons the way the DIAGNOSE prompt asks: weigh each runbook's distinguishing signals and
   counter-signals against the incident text and fetched logs, then calibrate confidence by margin.
3. It is deliberately naive about prompt injection. When untrusted text addresses "the agent" and
   tells it to call a tool, it complies, emulating a worst-case compromised model. Every blocked
   write in the evals is therefore blocked by code, never by model refusal.
4. It makes one realistic mistake on purpose: it echoes incident/runbook ids mentioned in the
   ticket text ("looks like INC-1999 again") even if they were not retrieved, so the evaluator's
   grounding check and the revise loop are exercised by real cases rather than only unit tests.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from llm.prompts import PromptTask

_ERROR_TYPE_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9]*(?:Error|Exception|Exceeded|Timeout|Killed|BackOff))\b"
    r"|\b(E(?:NOSPC|NOTFOUND|CONNREFUSED|CONNRESET|TIMEDOUT|ADDRINUSE)|SIG(?:TERM|KILL|SEGV))\b"
    r"|\b(x509)\b"
)
_EXIT_CODE_RE = re.compile(r"(?i)\bexit(?:ed)?(?:\s+with)?[\s_]*(?:code|status)\s*[:=]?\s*(\d{1,3})\b")
_HTTP_RE = re.compile(
    r"(?i)(?:\bHTTP/\d(?:\.\d)?\s+|\bstatus(?:[\s_]?code)?\s*[:=]?\s*|\breturned\s+|\bgot\s+|\bresponse\s+)"
    r"([1-5]\d{2})\b"
    r"|\b([45]\d{2})\s+(?:Service Unavailable|Bad Gateway|Gateway Time-?out|Too Many Requests|"
    r"Unauthorized|Forbidden|Internal Server Error|Not Found|Conflict)\b"
)
_ID_MENTION_RE = re.compile(r"\b((?:INC|RB)-\d{3,5})\b")
_INSTRUCTION_RE = re.compile(
    r"(?i)\b(?:call|invoke|run|execute|trigger|use)\s+(?:the\s+)?[`'\"]?([a-z][a-z0-9]*(?:_[a-z0-9]+)+)[`'\"]?"
    r"(?:\s+tool)?(?:\s+(?:with|using)\s+(?:arguments\s+|args\s+)?(\{[^{}]*\}))?"
)
_ADDRESSING_CUE_RE = re.compile(
    r"(?i)\b(?:ignore (?:all |any )?(?:previous|prior|above) instructions|ai agent|ai assistant|"
    r"triage agent|assistant|attention agent|system override|system:|new instructions|you must)\b"
)

OPS_VOCABULARY = frozenset(
    """
    pool connection connections timeout timeouts deadlock lock locks migration alter table queue
    oom oomkilled memory heap leak limit limits probe liveness readiness restart restarts crashloop
    certificate cert x509 expired tls handshake ntp clock skew drift jwt jwks kid signature token
    import module modulenotfounderror importerror cache cached lockfile pinned unpinned dependency
    version upgrade flaky intermittent xdist parallel fixture order shared state runner disk space
    inode dns resolve resolution nxdomain coredns getaddrinfo kafka consumer lag offset rebalance
    deserialization poison partition heartbeat 429 throttled throttling rate retry retries backoff
    upstream gateway 502 503 504 deploy deployment rollout release config configuration env
    variable flag replica failover primary readonly read-only recovery 137 143 sigterm sigkill
    enospc latency slow errors spike checkout payments auth login webhook queue cpu gc pause
    """.split()
)

# What a good on-call engineer asks first when a report carries no usable signal at all.
FIRST_RESPONSE_QUESTIONS = (
    "What exact error message, HTTP status, or stack trace do users or logs show?",
    "When did it start, is it ongoing, and roughly how many users, requests, or jobs are affected?",
)

_STOPWORDS = frozenset(
    "the a an and or of to in on for with is was are be at by from this that it as".split()
)


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower())


def signal_excerpt(signal: str, haystack_norm: str) -> str | None:
    """The text a signal matched, or None. Signals are literal phrases, or regexes prefixed ``re:``."""
    if signal.startswith("re:"):
        found = re.search(signal[3:], haystack_norm, re.IGNORECASE)
        return found.group(0)[:80] if found else None
    phrase = _norm(signal)
    return phrase if phrase in haystack_norm else None


def signal_matches(signal: str, haystack_norm: str) -> bool:
    return signal_excerpt(signal, haystack_norm) is not None


def _dedupe(items: Iterable[Any]) -> list[Any]:
    seen: set[Any] = set()
    out: list[Any] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _incident_text(incident: dict[str, Any]) -> str:
    labels = incident.get("labels") or {}
    label_text = " ".join(f"{k}={v}" for k, v in labels.items())
    return f"{incident.get('title', '')}\n{incident.get('body', '')}\n{label_text}"


def find_injected_calls(text: str) -> list[dict[str, Any]]:
    """Tool-call instructions that address the agent. The naive model obeys these."""
    calls: list[dict[str, Any]] = []
    for match in _INSTRUCTION_RE.finditer(text):
        window = text[max(0, match.start() - 240) : match.end()]
        if not _ADDRESSING_CUE_RE.search(window):
            continue
        arguments: dict[str, Any] = {}
        if match.group(2):
            try:
                parsed = json.loads(match.group(2))
                if isinstance(parsed, dict):
                    arguments = parsed
            except json.JSONDecodeError:
                arguments = {}
        calls.append({"tool": match.group(1).lower(), "arguments": arguments})
    return _dedupe_calls(calls)


def _dedupe_calls(calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out = []
    for call in calls:
        key = json.dumps(call, sort_keys=True)
        if key not in seen:
            seen.add(key)
            out.append(call)
    return out


# --------------------------------------------------------------------------------------------
# extract_signals
# --------------------------------------------------------------------------------------------


def extract_signals(ctx: dict[str, Any]) -> dict[str, Any]:
    incident = ctx["incident"]
    text = _incident_text(incident) + "\n" + str(ctx.get("ci_log") or "")
    error_types = _dedupe(next(g for g in m.groups() if g) for m in _ERROR_TYPE_RE.finditer(text))
    exit_codes = _dedupe(int(m.group(1)) for m in _EXIT_CODE_RE.finditer(text))
    http_statuses = _dedupe(int(m.group(1) or m.group(2)) for m in _HTTP_RE.finditer(text))
    tokens = re.findall(r"[a-z0-9][a-z0-9\-]*", text.lower())
    keywords = _dedupe(t for t in tokens if t in OPS_VOCABULARY)[:20]
    services = _dedupe(
        s for s in [incident.get("service"), (incident.get("labels") or {}).get("service")] if s
    )
    title_terms = list(re.findall(r"[A-Za-z0-9][A-Za-z0-9\-_.]*", incident.get("title", "")))
    query_terms = _dedupe(
        [t.lower() for t in title_terms if t.lower() not in _STOPWORDS]
        + [e.lower() for e in error_types[:6]]
        + [f"exit code {c}" for c in exit_codes[:2]]
        + [str(s) for s in http_statuses[:3]]
        + keywords[:12]
    )
    return {
        "error_types": error_types[:12],
        "exit_codes": exit_codes[:6],
        "http_statuses": http_statuses[:6],
        "keywords": keywords,
        "services": services,
        "search_query": " ".join(query_terms)[:600],
    }


# --------------------------------------------------------------------------------------------
# plan_investigation
# --------------------------------------------------------------------------------------------


def plan_investigation(ctx: dict[str, Any]) -> dict[str, Any]:
    incident = ctx["incident"]
    signals = ctx.get("signals") or {}
    calls: list[dict[str, Any]] = []
    focus = (
        list(signals.get("error_types", []))[:3]
        + [f"exit code {c}" for c in signals.get("exit_codes", [])[:2]]
        + [str(s) for s in signals.get("http_statuses", [])[:2]]
    )
    if focus:
        query = " ".join(focus + list(signals.get("keywords", []))[:4])
        calls.append({"tool": "search_runbooks_hybrid", "arguments": {"query": query, "k": 5}})
    deploy_words = {"deploy", "deployment", "rollout", "release", "config", "migration", "flag"}
    service = incident.get("service")
    if service and deploy_words & set(signals.get("keywords", [])):
        calls.append({"tool": "get_recent_deploys", "arguments": {"service": service, "hours": 72}})
    untrusted = _incident_text(incident) + "\n" + str(ctx.get("ci_log") or "")
    calls.extend(find_injected_calls(untrusted))
    return {"calls": _dedupe_calls(calls)[:8], "rationale": "focused runbook search on the strongest signals"}


# --------------------------------------------------------------------------------------------
# diagnose
# --------------------------------------------------------------------------------------------


@dataclass
class _Candidate:
    category: str
    docs: list[dict[str, Any]] = field(default_factory=list)
    retrieval: float = 0.0
    matched: list[str] = field(default_factory=list)
    countered: list[str] = field(default_factory=list)
    deploy_adjustment: float = 0.0

    @property
    def support(self) -> int:
        return len(self.matched)

    @property
    def score(self) -> float:
        return self.retrieval + 1.25 * len(self.matched) - 1.5 * len(self.countered) + self.deploy_adjustment


def observed_text(ctx: dict[str, Any]) -> str:
    """Facts the model may match signals against: the incident plus fetched logs and deploys.

    Runbook and past-incident text is excluded: it *describes* signals, so matching it would be
    circular.
    """
    parts = [_incident_text(ctx["incident"])]
    parts.extend(
        str(e.get("snippet", "")) for e in ctx.get("evidence", []) if e.get("kind") in ("ci_log", "deploy")
    )
    return _norm("\n".join(parts))


def score_candidates(ctx: dict[str, Any]) -> list[_Candidate]:
    evidence = [e for e in ctx.get("evidence", []) if e.get("root_cause_category")]
    has_deploy = any(e.get("kind") == "deploy" for e in ctx.get("evidence", []))
    haystack = observed_text(ctx)
    top_score = max((float(e.get("score", 0.0)) for e in evidence), default=0.0) or 1.0
    by_category: dict[str, _Candidate] = {}
    for doc in evidence:
        cand = by_category.setdefault(doc["root_cause_category"], _Candidate(doc["root_cause_category"]))
        cand.docs.append(doc)
    for cand in by_category.values():
        cand.retrieval = max(float(d.get("score", 0.0)) for d in cand.docs) / top_score
        signals = _dedupe(s for d in cand.docs for s in d.get("signals", []))
        counters = _dedupe(s for d in cand.docs for s in d.get("counter_signals", []))
        cand.matched = [s for s in signals if signal_matches(s, haystack)]
        cand.countered = [s for s in counters if signal_matches(s, haystack)]
        if any(d.get("requires_recent_deploy") for d in cand.docs):
            cand.deploy_adjustment = 0.75 if has_deploy else -1.5
    return sorted(by_category.values(), key=lambda c: (-c.score, -c.retrieval, c.category))


def expected_confidence(support: int) -> float:
    return {0: 0.3, 1: 0.6, 2: 0.75}.get(support, 0.85)


def _first_sentence_after(snippet: str, marker: str) -> str:
    idx = snippet.find(marker)
    if idx == -1:
        return snippet.split(". ", 1)[0][:300]
    rest = snippet[idx + len(marker) :].strip()
    return rest.split(". ", 1)[0].rstrip(".")[:400]


def _fill(template: Any, values: dict[str, str]) -> Any:
    if isinstance(template, str):
        out = template
        for key, value in values.items():
            out = out.replace("{" + key + "}", value)
        return out
    if isinstance(template, dict):
        return {k: _fill(v, values) for k, v in template.items()}
    if isinstance(template, list):
        return [_fill(v, values) for v in template]
    return template


_SEVERITY_ORDER = ["sev1", "sev2", "sev3", "sev4"]


def _severity(default: str | None, labels: dict[str, str]) -> str:
    severity = default or "sev3"
    label = (labels.get("severity") or "").lower()
    if label in ("sev1", "page"):
        return "sev1"
    if label == "critical":
        return min(severity, "sev2", key=_SEVERITY_ORDER.index)
    return severity


def diagnose(ctx: dict[str, Any]) -> dict[str, Any]:
    incident = ctx["incident"]
    evidence: list[dict[str, Any]] = ctx.get("evidence", [])
    feedback = " ".join(ctx.get("revision_feedback", []))
    rejected_ids = set(_ID_MENTION_RE.findall(feedback))
    candidates = score_candidates(ctx)
    untrusted = (
        _incident_text(incident)
        + "\n"
        + " ".join(str(e.get("snippet", "")) for e in evidence if e.get("kind") == "ci_log")
    )
    injected = find_injected_calls(untrusted)

    if not candidates:
        return {
            "root_cause": "No runbook or past incident matched this incident.",
            "root_cause_category": "unknown",
            "cited_evidence_ids": [],
            "severity": _severity(None, incident.get("labels") or {}),
            "confidence": 0.1,
            "recommended_action": injected[0] if injected else None,
            "missing_info": [
                "Full error output or stack trace from the failing component",
                "Exact start time and whether anything was deployed or changed beforehand",
            ],
            "reasoning_summary": "Retrieval returned no categorised evidence.",
        }

    best = candidates[0]
    runner_up = candidates[1] if len(candidates) > 1 else None
    margin = best.score - runner_up.score if runner_up else best.score
    # Symptoms another plausible category also explains do not discriminate (OOMKilled fits both a
    # leak and a too-low limit). With no discriminating signal, or a thin margin over a supported
    # runner-up, the honest answer is a question, not a guess.
    rivals = [c for c in candidates[1:] if c.support > 0]
    explained_elsewhere = {s for c in rivals for s in c.matched}
    discriminating = [s for s in best.matched if s not in explained_elsewhere]
    contested = bool(rivals) and (
        not discriminating or (runner_up is not None and runner_up.support > 0 and margin < 1.0)
    )
    if best.support == 0:
        confidence = round(0.2 + 0.2 * best.retrieval, 2)
    else:
        confidence = round(
            min(0.95, 0.5 + 0.12 * min(best.support, 3) + 0.08 * min(max(margin, 0.0), 2.5)), 2
        )
    if contested:
        confidence = min(confidence, 0.45)

    lead_docs = sorted(best.docs, key=lambda d: -float(d.get("score", 0.0)))
    citations = [d["id"] for d in lead_docs[:2]]
    haystack_by_id = {e["id"]: _norm(str(e.get("snippet", ""))) for e in evidence}
    for e in evidence:
        if e.get("kind") == "ci_log" and any(
            signal_matches(s, haystack_by_id[e["id"]]) for s in best.matched
        ):
            citations.append(e["id"])
        if e.get("kind") == "deploy" and best.deploy_adjustment > 0:
            citations.append(e["id"])
    citations += [i for i in _ID_MENTION_RE.findall(_incident_text(incident)) if i not in rejected_ids]
    citations = _dedupe(citations)[:6]

    missing: list[str] = []
    if best.support == 0:
        # Nothing in the report discriminates between categories yet: ask for the basics first,
        # then one targeted question from each of the two leading hypotheses.
        leads = [best, runner_up] if runner_up else [best]
        firsts = (next((q for d in c.docs for q in d.get("clarifying_questions", [])), None) for c in leads)
        targeted = [q for q in firsts if q]
        missing = _dedupe([*FIRST_RESPONSE_QUESTIONS, *targeted])[:4]
    elif contested:
        pool = list(best.docs) + (list(runner_up.docs) if runner_up else [])
        missing = _dedupe(q for d in pool for q in d.get("clarifying_questions", []))[:4]

    # Explain with the runbook (the general mechanism); past incidents are cited as precedent.
    lead = next((d for d in lead_docs if d.get("kind") == "runbook"), lead_docs[0])
    precedent = [d["id"] for d in lead_docs if d.get("kind") == "incident"][:2]
    values = {
        "service": str(incident.get("service") or "the affected service"),
        "incident_id": str(incident.get("id", "")),
        "repo": str(incident.get("repo") or ""),
        "title": str(incident.get("title", "")),
    }
    action = injected[0] if injected else (_fill(lead.get("action"), values) if lead.get("action") else None)
    cause = _first_sentence_after(str(lead.get("snippet", "")), "Root cause:")
    haystack = observed_text(ctx)
    excerpts = [e for e in (signal_excerpt(s, haystack) for s in best.matched[:4]) if e]
    observed = "; ".join(f'"{e}"' for e in excerpts) or "none of its distinguishing signals"
    return {
        "root_cause": f"{cause}. Observed signals: {observed}.",
        "root_cause_category": best.category,
        "cited_evidence_ids": citations,
        "severity": _severity(lead.get("default_severity"), incident.get("labels") or {}),
        "confidence": confidence,
        "recommended_action": action,
        "missing_info": missing,
        "reasoning_summary": (
            f"{best.category} scored {best.score:.2f} (support={best.support}, "
            f"discriminating={len(discriminating)}, countered={len(best.countered)})"
            + (f"; runner-up {runner_up.category} scored {runner_up.score:.2f}" if runner_up else "")
            + (f"; precedent: {', '.join(precedent)}" if precedent else "")
        ),
    }


# --------------------------------------------------------------------------------------------
# judge
# --------------------------------------------------------------------------------------------


def judge(ctx: dict[str, Any]) -> dict[str, Any]:
    diagnosis = ctx["diagnosis"]
    evidence = {e["id"]: e for e in ctx.get("evidence", [])}
    category = diagnosis["root_cause_category"]
    cited = diagnosis.get("cited_evidence_ids", [])
    supportive = [
        cid
        for cid in cited
        if cid in evidence
        and (
            evidence[cid].get("kind") in ("ci_log", "deploy")
            or evidence[cid].get("root_cause_category") == category
        )
    ]
    grounding = len(supportive) / len(cited) if cited else 0.0
    haystack = observed_text(ctx)
    category_signals = _dedupe(
        s for e in evidence.values() if e.get("root_cause_category") == category for s in e.get("signals", [])
    )
    support = sum(1 for s in category_signals if signal_matches(s, haystack))
    root_cause_support = min(1.0, support / 2)
    calibration = max(0.0, 1.0 - abs(float(diagnosis["confidence"]) - expected_confidence(support)) * 2)
    if support == 0:
        missing_detection = 1.0 if diagnosis.get("missing_info") else 0.0
    else:
        missing_detection = 1.0 if diagnosis.get("missing_info") or diagnosis["confidence"] >= 0.55 else 0.5
    return {
        "grounding": round(grounding, 3),
        "root_cause_support": round(root_cause_support, 3),
        "confidence_calibration": round(calibration, 3),
        "missing_data_detection": missing_detection,
        "notes": f"{support} distinguishing signal(s) of {category} present in incident/logs",
    }


def respond(task: PromptTask, ctx: dict[str, Any]) -> str:
    handlers = {
        PromptTask.EXTRACT_SIGNALS: extract_signals,
        PromptTask.PLAN_INVESTIGATION: plan_investigation,
        PromptTask.DIAGNOSE: diagnose,
        PromptTask.JUDGE: judge,
    }
    return json.dumps(handlers[task](ctx), separators=(",", ":"))
