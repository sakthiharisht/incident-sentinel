"use strict";

// Every string from the API is rendered with textContent / attributes, never innerHTML: incident
// bodies and logs are attacker-influenced. The page is served with a CSP that forbids inline script.

const state = {
  token: sessionStorage.getItem("sentinel.token") || "",
  filter: "awaiting_approval",
  selected: null,
  role: null,
};

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = String(value);
    else node.setAttribute(key, String(value));
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function toast(message, isError = false) {
  const box = document.getElementById("toast");
  box.textContent = message;
  box.className = isError ? "toast error" : "toast";
  box.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { box.hidden = true; }, 4000);
}

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json" };
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  const response = await fetch(path, { ...options, headers });
  if (response.status === 401) throw new Error("Token missing or rejected.");
  const body = response.headers.get("content-type")?.includes("json") ? await response.json() : null;
  if (!response.ok) throw new Error((body && body.detail) || `${response.status} ${response.statusText}`);
  return body;
}

function pill(text, tone = "") {
  return el("span", { class: `pill ${tone}`, text });
}

const STATUS_TONE = {
  awaiting_approval: "warn",
  completed: "ok",
  rejected: "",
  queued: "",
  running: "",
  failed: "danger",
  budget_exceeded: "danger",
  step_limit: "danger",
};

function relative(iso) {
  if (!iso) return "";
  const seconds = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (seconds < 90) return `${Math.round(seconds)}s ago`;
  if (seconds < 5400) return `${Math.round(seconds / 60)}m ago`;
  if (seconds < 129600) return `${Math.round(seconds / 3600)}h ago`;
  return `${Math.round(seconds / 86400)}d ago`;
}

async function loadMe() {
  const who = document.getElementById("whoami");
  if (!state.token) {
    who.textContent = "";
    state.role = null;
    return;
  }
  try {
    const me = await api("/me");
    state.role = me.role;
    who.textContent = `${me.name} · ${me.role}`;
  } catch (error) {
    state.role = null;
    who.textContent = "";
    toast(error.message, true);
  }
}

async function loadRuns() {
  const list = document.getElementById("run-list");
  const empty = document.getElementById("queue-empty");
  if (!state.token) {
    list.replaceChildren();
    empty.hidden = false;
    empty.textContent = "Enter a token to see runs.";
    return;
  }
  let runs;
  try {
    const query = state.filter ? `?status=${encodeURIComponent(state.filter)}` : "";
    runs = await api(`/runs${query}`);
  } catch (error) {
    toast(error.message, true);
    return;
  }
  empty.hidden = runs.length > 0;
  empty.textContent = state.filter ? "Nothing waiting for a decision." : "No runs yet.";
  list.replaceChildren(
    ...runs.map((run) => {
      const button = el(
        "button",
        { type: "button", class: "run-item", "aria-current": run.run_id === state.selected ? "true" : null },
        el("span", { class: "title", text: run.incident_id }),
        el("span", { class: "row" },
          pill(run.status.replaceAll("_", " "), STATUS_TONE[run.status] || ""),
          el("span", { class: "id", text: `${run.run_id} · ${relative(run.updated_at)}` })),
      );
      button.addEventListener("click", () => selectRun(run.run_id));
      return el("li", {}, button);
    }),
  );
}

function card(title, ...children) {
  return el("section", { class: "card" }, el("h3", { text: title }), ...children);
}

function kv(pairs) {
  const list = el("dl", { class: "kv" });
  for (const [key, value] of pairs) {
    if (value === null || value === undefined || value === "") continue;
    list.append(el("dt", { text: key }), el("dd", {}, value instanceof Node ? value : String(value)));
  }
  return list;
}

function securitySection(view) {
  const pending = view.pending_approval;
  const events = view.security_events || [];
  if (!events.length && !(pending && pending.security_review_required)) return null;
  const items = events.map((e) => el("li", { text: `${e.kind} — ${e.tool} (${e.source}): ${e.detail}` }));
  return el(
    "div",
    { class: "banner danger", role: "alert" },
    el("strong", { text: "Security review required. " }),
    "Text in this incident looked like instructions to the agent, or the agent attempted a blocked action.",
    items.length ? el("ul", {}, ...items) : null,
  );
}

function diagnosisSection(view) {
  const d = view.diagnosis;
  if (!d) return null;
  const accepted = view.evaluation && view.evaluation.verdict === "accept";
  const meter = el("span", { class: "meter", title: `${Math.round(d.confidence * 100)}%` },
    el("span", { style: null }));
  meter.firstChild.style.width = `${Math.round(d.confidence * 100)}%`;
  return card(
    accepted ? "Diagnosis" : "Diagnosis — draft, not accepted",
    el("div", { class: "row" },
      el("strong", { class: "mono", text: d.root_cause_category }),
      pill(d.severity),
      meter,
      el("span", { class: "muted", text: `${Math.round(d.confidence * 100)}% confidence` })),
    el("p", { text: d.root_cause }),
    el("div", { class: "chips" }, ...d.cited_evidence_ids.map((id) => el("span", { class: "chip", text: id }))),
    d.reasoning_summary ? el("p", { class: "muted", text: d.reasoning_summary }) : null,
  );
}

function evaluationSection(view) {
  const e = view.evaluation;
  if (!e) return null;
  const tone = e.verdict === "accept" ? "ok" : e.verdict === "abstain" ? "warn" : "";
  const checks = el("ul", { class: "checks" },
    ...Object.entries(e.checks).map(([name, ok]) =>
      el("li", { "data-ok": String(ok), "data-mark": ok ? "✓" : "✗", text: name.replaceAll("_", " ") })));
  const rubric = e.rubric
    ? kv([
        ["grounding", e.rubric.grounding],
        ["root-cause support", e.rubric.root_cause_support],
        ["calibration", e.rubric.confidence_calibration],
        ["missing-data detection", e.rubric.missing_data_detection],
        ["score", e.score],
      ])
    : null;
  return card("Evaluator", el("div", { class: "row" }, pill(e.verdict, tone),
    view.attempts > 1 ? el("span", { class: "muted", text: `${view.attempts} attempts` }) : null),
    checks, rubric, e.feedback ? el("p", { class: "muted", text: e.feedback }) : null);
}

function actionSection(view) {
  const request = view.pending_approval;
  if (!request) return null;
  return card(
    `Proposed action · Tier ${request.tier}`,
    kv([["tool", el("span", { class: "mono", text: request.action.tool })],
        ["args digest", el("span", { class: "mono", text: request.args_digest })]]),
    el("pre", { class: "block", text: JSON.stringify(request.action.arguments, null, 2) }),
  );
}

function decisionSection(view) {
  const request = view.pending_approval;
  if (!request) return null;
  const canApprove = state.role === "approver";
  const comment = el("textarea", { placeholder: "Comment (recorded in the audit log)", "aria-label": "Comment" });
  const approve = el("button", { type: "button", class: "btn approve", text: "Approve and execute" });
  const reject = el("button", { type: "button", class: "btn reject", text: "Reject" });
  let acknowledge = null;
  if (request.security_review_required) {
    const box = el("input", { type: "checkbox", id: "ack" });
    acknowledge = el("label", { class: "confirm", for: "ack" }, box,
      "I have read the security flags and the exact arguments above.");
    box.addEventListener("change", () => { approve.disabled = !box.checked || !canApprove; });
  }
  approve.disabled = !canApprove || Boolean(request.security_review_required);
  reject.disabled = !canApprove;
  approve.addEventListener("click", () => decide(view.run_id, true, comment.value));
  reject.addEventListener("click", () => decide(view.run_id, false, comment.value));
  return el("section", { class: "card decision" },
    el("h3", { text: "Decision" }),
    canApprove ? null : el("p", { class: "muted", text: "Viewer tokens can read runs but not approve them." }),
    comment, acknowledge, el("div", { class: "row" }, approve, reject));
}

function resultSection(view) {
  if (!view.action_result && !view.missing_info) return null;
  const parts = [];
  if (view.missing_info) {
    parts.push(el("p", { text: view.missing_info.reason }),
      el("ol", { class: "questions" }, ...view.missing_info.questions.map((q) => el("li", { text: q }))));
  }
  if (view.action_result) parts.push(el("pre", { class: "block", text: JSON.stringify(view.action_result, null, 2) }));
  return card(view.missing_info ? "Missing information" : "Action result", ...parts);
}

function renderDetail(view) {
  const incident = view.incident;
  const usage = view.usage;
  const header = el("div", { class: "row" },
    el("h1", { text: incident.title }),
    pill(view.status.replaceAll("_", " "), STATUS_TONE[view.status] || ""),
    view.outcome ? pill(view.outcome) : null);
  const incidentCard = card("Incident",
    kv([["run", el("span", { class: "mono", text: view.run_id })], ["source", incident.source],
        ["service", incident.service], ["repo", incident.repo], ["CI run", incident.ci_run_id],
        ["received", incident.received_at]]),
    el("pre", { class: "block", text: incident.body || "(empty)" }));
  const tools = el("details", {}, el("summary", { text: `Tool calls (${view.tool_log.length})` }),
    el("pre", { class: "block", text: view.tool_log
      .map((t) => `${t.phase.padEnd(13)} ${t.tool.padEnd(26)} ${t.outcome.padEnd(7)} attempts=${t.attempts}`)
      .join("\n") }));
  const usageLine = el("p", { class: "muted",
    text: `${usage.calls} LLM calls · ${usage.input_tokens + usage.output_tokens} tokens · $${usage.cost_usd.toFixed(4)}` });
  document.getElementById("detail").replaceChildren(
    header, securitySection(view) || "", diagnosisSection(view) || "", evaluationSection(view) || "",
    actionSection(view) || "", decisionSection(view) || "", resultSection(view) || "", incidentCard, tools, usageLine);
}

async function selectRun(runId) {
  state.selected = runId;
  try {
    renderDetail(await api(`/runs/${encodeURIComponent(runId)}`));
  } catch (error) {
    toast(error.message, true);
  }
  loadRuns();
}

async function decide(runId, approve, comment) {
  for (const button of document.querySelectorAll(".decision button")) button.disabled = true;
  try {
    const view = await api(`/runs/${encodeURIComponent(runId)}/approval`, {
      method: "POST",
      body: JSON.stringify({ approve, comment: comment || null }),
    });
    toast(approve ? `Approved — run ${view.status}` : "Rejected — nothing was written");
    renderDetail(view);
  } catch (error) {
    toast(error.message, true);
    selectRun(runId);
    return;
  }
  loadRuns();
}

document.getElementById("token-form").addEventListener("submit", (event) => {
  event.preventDefault();
  state.token = document.getElementById("token").value.trim();
  sessionStorage.setItem("sentinel.token", state.token);
  loadMe().then(loadRuns);
});

for (const tab of document.querySelectorAll(".tabs button")) {
  tab.addEventListener("click", () => {
    state.filter = tab.dataset.filter;
    for (const other of document.querySelectorAll(".tabs button")) {
      other.setAttribute("aria-selected", String(other === tab));
    }
    loadRuns();
  });
}

document.getElementById("token").value = state.token;
loadMe().then(loadRuns);
setInterval(loadRuns, 10000);
