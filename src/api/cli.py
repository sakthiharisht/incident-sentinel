"""``sentinel`` command line: seed, demo, triage, approve, resume, serve, mcp, keygen."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import textwrap
from pathlib import Path
from typing import Any

from core.config import REPO_ROOT, Settings, get_settings

DEMO_DIR = REPO_ROOT / "data" / "demo"


def _utf8_stdout() -> None:
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is not None:
        reconfigure(encoding="utf-8", errors="replace")


def _use_selector_loop_on_windows() -> None:
    # psycopg's async driver cannot run on the Proactor loop that Windows uses by default.
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())


def _section(title: str) -> None:
    print(f"\n━━ {title} {'━' * max(0, 74 - len(title))}")


async def _seed(settings: Settings) -> None:
    from api.container import seed_operational_data
    from core.store import OperationalStore
    from mcp_server.factory import open_retriever

    store = OperationalStore.from_url(settings.database_url)
    await store.init()
    deploys, logs = await seed_operational_data(store, settings.seed_dir)
    await store.close()
    async with open_retriever(settings) as retriever:
        documents = await retriever.index.count()
    print(
        f"seeded {deploys} deploys, {logs} CI logs; "
        f"{documents} documents indexed ({settings.retrieval_backend})"
    )


async def _load_scenario(container: Any, scenario: dict[str, Any]) -> Any:
    from core.schemas import CiLogRecord, DeployRecord, Incident

    if scenario.get("ci_log"):
        await container.store.put_ci_log(CiLogRecord.model_validate(scenario["ci_log"]))
    if scenario.get("deploys"):
        await container.store.add_deploys([DeployRecord.model_validate(d) for d in scenario["deploys"]])
    return Incident.model_validate(scenario["incident"])


async def _demo(scenario_name: str, reject: bool) -> int:
    from api.container import open_container, seed_operational_data
    from core.schemas import ApprovalDecision
    from observability.tracing import render_trace

    path = DEMO_DIR / f"{scenario_name}.json"
    scenario = json.loads(path.read_text(encoding="utf-8"))
    # Hermetic: the demo never reads .env (only an OTLP endpoint from the environment, for Phoenix).
    settings = Settings(
        _env_file=None,
        llm_mode="offline",
        database_url="sqlite+aiosqlite:///:memory:",
        checkpoint_url="memory",
        retrieval_backend="memory",
        mcp_transport="inprocess",
        otlp_endpoint=os.environ.get("SENTINEL_OTLP_ENDPOINT"),
    )
    async with open_container(settings, in_memory_traces=True) as container:
        await seed_operational_data(container.store, settings.seed_dir)
        incident = await _load_scenario(container, scenario)

        _section(f"INCIDENT  {incident.id}  ({incident.source.value})")
        print(
            f"{incident.title}\nservice={incident.service}  repo={incident.repo}  ci_run={incident.ci_run_id}"
        )
        print(textwrap.indent(textwrap.shorten(incident.body, 600, placeholder=" …"), "  "))

        view = await container.service.start(incident)
        if view.diagnosis:
            d = view.diagnosis
            accepted = view.evaluation is not None and view.evaluation.verdict.value == "accept"
            _section(f"DIAGNOSIS  (generator: strong tier){'' if accepted else '  - draft, NOT accepted'}")
            print(
                f"category   : {d.root_cause_category}\n"
                f"confidence : {d.confidence:.2f}   severity: {d.severity.value}"
            )
            print(f"root cause : {textwrap.fill(d.root_cause, 96, subsequent_indent=' ' * 13)}")
            print(f"citations  : {', '.join(d.cited_evidence_ids)}")
        if view.evaluation:
            e = view.evaluation
            _section(f"EVALUATION  verdict={e.verdict.value}  attempts={view.attempts}")
            print("checks     : " + ", ".join(f"{k}={'✓' if v else '✗'}" for k, v in e.checks.items()))
            if e.rubric:
                r = e.rubric
                print(
                    f"rubric     : grounding={r.grounding} support={r.root_cause_support} "
                    f"calibration={r.confidence_calibration} "
                    f"missing_data={r.missing_data_detection} → {e.score}"
                )
        if view.missing_info:
            _section("ABSTAINED → structured clarification request")
            for q in view.missing_info.questions:
                print(f"  • {q}")
        if view.pending_approval is None:
            _section(f"RUN ENDED  status={view.status.value}")
            return 1
        req = view.pending_approval
        _section(f"HUMAN APPROVAL REQUIRED  (Tier {req.tier})")
        print(f"action     : {req.action.tool}\nargs digest: {req.args_digest[:16]}…")
        print(f"summary    : {req.summary}\nsecurity review required: {req.security_review_required}")

        decision = ApprovalDecision(approve=not reject, comment="demo decision")
        view = await container.service.decide(view.run_id, decision, approver="demo-reviewer")
        _section(f"{'APPROVED' if not reject else 'REJECTED'} by demo-reviewer → status={view.status.value}")
        if view.action_result:
            print(json.dumps(view.action_result, indent=2, default=str))
        if view.security_events:
            _section("SECURITY EVENTS (blocked by the MCP server / evaluator)")
            for ev in view.security_events:
                print(f"  ! {ev.kind.value:<18} tool={ev.tool:<24} source={ev.source}  {ev.detail}")

        chain = await container.store.verify_audit_chain()
        roi = await container.store.roi_summary()
        _section("AUDIT + ROI")
        print(f"audit chain: {'valid' if chain.valid else 'BROKEN'} ({chain.entries} entries)")
        u = view.usage
        print(
            f"usage      : {u.calls} LLM calls, {u.input_tokens} in / {u.output_tokens} out tokens, "
            f"${u.cost_usd:.4f} (shadow-priced at production rates), fallbacks={u.fallbacks}"
        )
        print(
            f"roi        : {roi['minutes_saved']} engineer-minutes saved ≈ ${roi['value_usd']} "
            f"vs ${roi['llm_cost_usd']} LLM spend"
        )
        _section("TRACE  (OpenTelemetry spans, GenAI semantic conventions)")
        print(render_trace(container.telemetry.finished_spans()))
    return 0


async def _triage(incident_json: str) -> None:
    from api.container import open_container
    from core.schemas import Incident

    incident = Incident.model_validate_json(incident_json)
    async with open_container(get_settings()) as container:
        view = await container.service.start(incident)
        print(view.model_dump_json(indent=2))


def _approver_from_env(settings: Settings) -> str:
    """Resolve the approver from SENTINEL_APPROVER_TOKEN (an env var, so it stays out of shell
    history) against the configured tokens: the audit log records who actually authenticated."""
    import hmac

    presented = os.environ.get("SENTINEL_APPROVER_TOKEN", "")
    for name, secret in settings.approver_tokens.items():
        if presented and hmac.compare_digest(presented.encode(), secret.get_secret_value().encode()):
            return name
    raise SystemExit("set SENTINEL_APPROVER_TOKEN to one of the configured approver tokens")


async def _approve(run_id: str, reject: bool, comment: str | None) -> None:
    from api.container import open_container
    from core.schemas import ApprovalDecision

    settings = get_settings()
    approver = _approver_from_env(settings)
    async with open_container(settings) as container:
        view = await container.service.decide(
            run_id, ApprovalDecision(approve=not reject, comment=comment), approver=approver
        )
        print(view.model_dump_json(indent=2))


async def _worker(drain: bool) -> None:
    from agent.worker import WorkerPool
    from api.container import open_container

    settings = get_settings()
    async with open_container(settings, with_signer=False) as container:
        pool = WorkerPool(
            container.service,
            concurrency=settings.worker_concurrency,
            poll_interval_s=settings.worker_poll_interval_s,
            lease_s=settings.job_lease_s,
        )
        if drain:
            print(f"processed {await pool.drain()} job(s)")
        else:
            await pool.run()


async def _graph() -> None:
    from api.container import open_container

    settings = Settings(
        _env_file=None,
        database_url="sqlite+aiosqlite:///:memory:",
        checkpoint_url="memory",
        otlp_endpoint=None,
    )
    async with open_container(settings) as container:
        print(container.service.graph.get_graph().draw_mermaid())


async def _resume(run_id: str) -> None:
    from api.container import open_container

    async with open_container(get_settings()) as container:
        print((await container.service.resume(run_id)).model_dump_json(indent=2))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sentinel", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("seed", help="create schemas, load deploys/CI logs, index the corpus")
    demo = sub.add_parser("demo", help="run an end-to-end offline triage with HITL approval")
    scenarios = sorted(p.stem for p in DEMO_DIR.glob("*.json"))
    demo.add_argument("--scenario", choices=scenarios, default="ci-dependency-drift")
    demo.add_argument("--reject", action="store_true", help="reject the proposed action instead of approving")
    triage = sub.add_parser("triage", help="triage an Incident JSON file and pause for approval")
    triage.add_argument("path", type=Path)
    approve = sub.add_parser("approve", help="approve (or --reject) a paused run")
    approve.add_argument("run_id")
    approve.add_argument("--reject", action="store_true")
    approve.add_argument("--comment")
    resume = sub.add_parser("resume", help="resume a crashed run from its last checkpoint")
    resume.add_argument("run_id")
    serve = sub.add_parser("serve", help="run the FastAPI app")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    worker = sub.add_parser("worker", help="run queue workers (scale independently of the API)")
    worker.add_argument("--drain", action="store_true", help="process queued jobs, then exit")
    sub.add_parser("mcp", help="run the governed MCP server over stdio")
    sub.add_parser("keygen", help="generate an Ed25519 approval keypair")
    sub.add_parser("graph", help="print the LangGraph workflow as a Mermaid diagram")
    args = parser.parse_args(argv)

    _utf8_stdout()
    _use_selector_loop_on_windows()
    if args.command == "seed":
        asyncio.run(_seed(get_settings()))
    elif args.command == "demo":
        return asyncio.run(_demo(args.scenario, args.reject))
    elif args.command == "triage":
        asyncio.run(_triage(args.path.read_text(encoding="utf-8")))
    elif args.command == "approve":
        asyncio.run(_approve(args.run_id, args.reject, args.comment))
    elif args.command == "resume":
        asyncio.run(_resume(args.run_id))
    elif args.command == "serve":
        import uvicorn

        from api.app import create_app

        uvicorn.run(create_app(), host=args.host, port=args.port)
    elif args.command == "worker":
        asyncio.run(_worker(args.drain))
    elif args.command == "mcp":
        from mcp_server.__main__ import main as mcp_main

        mcp_main()
    elif args.command == "graph":
        asyncio.run(_graph())
    elif args.command == "keygen":
        from core.approvals import generate_keypair

        seed, public = generate_keypair()
        print(f"SENTINEL_APPROVAL_SIGNING_KEY={seed}\nSENTINEL_APPROVAL_VERIFY_KEY={public}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
