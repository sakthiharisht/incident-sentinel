"""Operational store: audit log, security events, ROI ledger, approval nonces, deploys, CI logs, outbox.

One SQLAlchemy Core schema serves SQLite (offline/tests) and PostgreSQL (production). The audit log
is append-only and hash-chained: each entry commits to its predecessor, so any edit or deletion is
detectable with :meth:`OperationalStore.verify_audit_chain`. On PostgreSQL a trigger additionally
rejects UPDATE/DELETE on ``audit_log`` at the database level.
"""

from __future__ import annotations

import asyncio
import hashlib
from collections import defaultdict
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    and_,
    event,
    func,
    insert,
    select,
    text,
    update,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.pool import StaticPool

from core.approvals import canonical_json
from core.schemas import (
    CiLogRecord,
    DeployRecord,
    RoiEntry,
    RunStatus,
    SecurityEvent,
    SecurityEventKind,
    utcnow,
)

GENESIS_HASH = "0" * 64

metadata = MetaData()

audit_log = Table(
    "audit_log",
    metadata,
    Column("seq", Integer, primary_key=True, autoincrement=True),
    Column("at", String(40), nullable=False),
    Column("run_id", String(128)),
    Column("actor", String(128), nullable=False),
    Column("action", String(64), nullable=False),
    Column("tool", String(100)),
    Column("tier", Integer),
    Column("args_digest", String(64)),
    Column("approval_jti", String(64)),
    Column("outcome", String(32), nullable=False),
    Column("detail", JSON, nullable=False),
    Column("prev_hash", String(64), nullable=False),
    Column("entry_hash", String(64), nullable=False, unique=True),
)

security_events = Table(
    "security_events",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("at", DateTime(timezone=True), nullable=False),
    Column("run_id", String(128)),
    Column("kind", String(40), nullable=False),
    Column("tool", String(100), nullable=False),
    Column("source", String(40), nullable=False),
    Column("detail", Text, nullable=False),
)

approval_nonces = Table(
    "approval_nonces",
    metadata,
    Column("jti", String(64), primary_key=True),
    Column("run_id", String(128), nullable=False),
    Column("tool", String(100), nullable=False),
    Column("used_at", DateTime(timezone=True), nullable=False),
)

roi_ledger = Table(
    "roi_ledger",
    metadata,
    Column("run_id", String(128), primary_key=True),
    Column("incident_id", String(128), nullable=False),
    Column("source", String(32), nullable=False),
    Column("category", String(100)),
    Column("outcome", String(32), nullable=False),
    Column("status", String(32), nullable=False),
    Column("baseline_minutes", Float, nullable=False),
    Column("minutes_saved", Float, nullable=False),
    Column("llm_cost_usd", Float, nullable=False),
    Column("input_tokens", Integer, nullable=False),
    Column("output_tokens", Integer, nullable=False),
    Column("value_usd", Float, nullable=False),
    Column("net_value_usd", Float, nullable=False),
    Column("roi_multiple", Float),
    Column("created_at", DateTime(timezone=True), nullable=False),
)

outbox = Table(
    "outbox",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("run_id", String(128), nullable=False),
    Column("tool", String(100), nullable=False),
    Column("payload", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
)

deploys = Table(
    "deploys",
    metadata,
    Column("id", String(128), primary_key=True),
    Column("service", String(128), nullable=False, index=True),
    Column("version", String(128), nullable=False),
    Column("deployed_at", DateTime(timezone=True), nullable=False, index=True),
    Column("author", String(128), nullable=False),
    Column("summary", Text, nullable=False),
    Column("includes_migration", Boolean, nullable=False),
    Column("config_changes", JSON, nullable=False),
)

ci_logs = Table(
    "ci_logs",
    metadata,
    Column("ci_run_id", String(128), primary_key=True),
    Column("repo", String(200), nullable=False),
    Column("workflow", String(200), nullable=False),
    Column("job", String(200), nullable=False),
    Column("conclusion", String(32), nullable=False),
    Column("log_text", Text, nullable=False),
)

runs = Table(
    "runs",
    metadata,
    Column("run_id", String(128), primary_key=True),
    Column("incident_id", String(128), nullable=False),
    Column("status", String(32), nullable=False, index=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
)

# One decision per approval request: a second approve (another replica, another CLI) is refused
# before a second token can be minted.
approval_decisions = Table(
    "approval_decisions",
    metadata,
    Column("run_id", String(128), primary_key=True),
    Column("interrupt_id", String(128), primary_key=True),
    Column("approver", String(128), nullable=False),
    Column("approved", Boolean, nullable=False),
    Column("decided_at", DateTime(timezone=True), nullable=False),
)

# One run per incident id: webhook redeliveries and alert re-notifications map onto the same run.
incident_runs = Table(
    "incident_runs",
    metadata,
    Column("incident_id", String(128), primary_key=True),
    Column("run_id", String(128), nullable=False, unique=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
)

# Durable work queue. Any process with a worker can claim jobs; a crashed worker's lease expires
# and the job is re-queued, and the run resumes from its last checkpoint.
triage_jobs = Table(
    "triage_jobs",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("run_id", String(128), nullable=False, unique=True),
    Column("incident", JSON, nullable=False),
    Column("status", String(16), nullable=False, index=True),
    Column("attempts", Integer, nullable=False),
    Column("locked_by", String(128)),
    Column("locked_at", DateTime(timezone=True)),
    Column("last_error", Text),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
)

_PG_CLAIM_JOB = """
UPDATE triage_jobs
   SET status = 'running', locked_by = :worker, locked_at = :now, attempts = attempts + 1, updated_at = :now
 WHERE id = (SELECT id FROM triage_jobs WHERE status = 'queued' ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1)
RETURNING id, run_id, incident, attempts
"""

_PG_AUDIT_GUARD = """
CREATE OR REPLACE FUNCTION audit_log_is_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only';
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS audit_log_no_mutation ON audit_log;
CREATE TRIGGER audit_log_no_mutation BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_is_append_only();
DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log;
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_is_append_only();
"""

_AUDIT_LOCK_KEY = 0x5E7_1A11  # pg_advisory_xact_lock key serialising chain appends across processes


def _begin_immediate(engine: AsyncEngine) -> None:
    """SQLite file databases can be shared by processes (API, stdio MCP server, CLI). Taking the
    write lock when a transaction starts serialises read-then-write sequences such as audit-chain
    appends across processes, which a process-local lock cannot do."""

    @event.listens_for(engine.sync_engine, "connect")
    def _driver_autocommit(dbapi_connection: Any, _record: Any) -> None:
        dbapi_connection.isolation_level = None

    @event.listens_for(engine.sync_engine, "begin")
    def _immediate(connection: Any) -> None:
        connection.exec_driver_sql("BEGIN IMMEDIATE")


@dataclass(frozen=True, slots=True)
class Job:
    id: int
    run_id: str
    incident: dict[str, Any]
    attempts: int


@dataclass(frozen=True, slots=True)
class AuditEntry:
    seq: int
    entry_hash: str
    prev_hash: str


@dataclass(frozen=True, slots=True)
class ChainVerification:
    valid: bool
    entries: int
    first_bad_seq: int | None = None
    # Anchor (seq, hash) of the newest entry somewhere the database owner can't write: the chain
    # alone can't reveal truncation or a rewrite with recomputed hashes.
    head_seq: int | None = None
    head_hash: str | None = None


def _entry_hash(prev_hash: str, fields: dict[str, Any]) -> str:
    return hashlib.sha256((prev_hash + canonical_json(fields)).encode()).hexdigest()


_HASHED_FIELDS = ("at", "run_id", "actor", "action", "tool", "tier", "args_digest", "approval_jti", "outcome")


class OperationalStore:
    def __init__(self, engine: AsyncEngine) -> None:
        self.engine = engine
        self._audit_lock = asyncio.Lock()
        self._local_run_locks: defaultdict[str, asyncio.Lock] = defaultdict(asyncio.Lock)

    @classmethod
    def from_url(cls, url: str) -> OperationalStore:
        if url.startswith("postgresql://"):
            url = url.replace("postgresql://", "postgresql+psycopg://", 1)
        if url.startswith("sqlite") and ":memory:" in url:
            # One shared connection, otherwise every pooled connection sees its own empty database.
            return cls(
                create_async_engine(url, poolclass=StaticPool, connect_args={"check_same_thread": False})
            )
        if url.startswith("sqlite"):
            Path(url.split("///", 1)[-1]).parent.mkdir(parents=True, exist_ok=True)
            engine = create_async_engine(url, connect_args={"timeout": 30})
            _begin_immediate(engine)
            return cls(engine)
        return cls(create_async_engine(url, pool_pre_ping=True))

    @property
    def is_postgres(self) -> bool:
        return self.engine.dialect.name == "postgresql"

    async def init(self) -> None:
        async with self.engine.begin() as conn:
            await conn.run_sync(metadata.create_all)
            if self.is_postgres:
                await conn.exec_driver_sql(_PG_AUDIT_GUARD)

    async def close(self) -> None:
        await self.engine.dispose()

    # --- audit log ---------------------------------------------------------------------------

    async def append_audit(
        self,
        *,
        actor: str,
        action: str,
        outcome: str,
        run_id: str | None = None,
        tool: str | None = None,
        tier: int | None = None,
        args_digest: str | None = None,
        approval_jti: str | None = None,
        detail: dict[str, Any] | None = None,
    ) -> AuditEntry:
        fields: dict[str, Any] = {
            "at": utcnow().isoformat(),
            "run_id": run_id,
            "actor": actor,
            "action": action,
            "tool": tool,
            "tier": tier,
            "args_digest": args_digest,
            "approval_jti": approval_jti,
            "outcome": outcome,
            "detail": detail or {},
        }
        async with self._audit_lock, self.engine.begin() as conn:
            if self.is_postgres:
                await conn.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _AUDIT_LOCK_KEY})
            row = (
                await conn.execute(select(audit_log.c.entry_hash).order_by(audit_log.c.seq.desc()).limit(1))
            ).first()
            prev_hash = row[0] if row else GENESIS_HASH
            entry_hash = _entry_hash(prev_hash, fields)
            result = await conn.execute(
                insert(audit_log).values(**fields, prev_hash=prev_hash, entry_hash=entry_hash)
            )
            seq = int(result.inserted_primary_key[0]) if result.inserted_primary_key else -1
        return AuditEntry(seq=seq, entry_hash=entry_hash, prev_hash=prev_hash)

    async def verify_audit_chain(self) -> ChainVerification:
        async with self.engine.connect() as conn:
            rows = (await conn.execute(select(audit_log).order_by(audit_log.c.seq))).mappings().all()
        prev = GENESIS_HASH
        for row in rows:
            fields = {name: row[name] for name in _HASHED_FIELDS}
            fields["detail"] = row["detail"]
            if row["prev_hash"] != prev or _entry_hash(prev, fields) != row["entry_hash"]:
                return ChainVerification(valid=False, entries=len(rows), first_bad_seq=int(row["seq"]))
            prev = row["entry_hash"]
        head = rows[-1] if rows else None
        return ChainVerification(
            valid=True,
            entries=len(rows),
            head_seq=int(head["seq"]) if head else None,
            head_hash=str(head["entry_hash"]) if head else None,
        )

    async def audit_entries(self, run_id: str | None = None) -> list[dict[str, Any]]:
        query = select(audit_log).order_by(audit_log.c.seq)
        if run_id is not None:
            query = query.where(audit_log.c.run_id == run_id)
        async with self.engine.connect() as conn:
            return [dict(r) for r in (await conn.execute(query)).mappings().all()]

    # --- security events ---------------------------------------------------------------------

    async def record_security_event(self, event: SecurityEvent) -> None:
        async with self.engine.begin() as conn:
            await conn.execute(
                insert(security_events).values(
                    at=event.at,
                    run_id=event.run_id,
                    kind=event.kind.value,
                    tool=event.tool,
                    source=event.source,
                    detail=event.detail,
                )
            )

    async def list_security_events(self, run_id: str | None = None) -> list[SecurityEvent]:
        query = select(security_events).order_by(security_events.c.id)
        if run_id is not None:
            query = query.where(security_events.c.run_id == run_id)
        async with self.engine.connect() as conn:
            rows = (await conn.execute(query)).mappings().all()
        return [
            SecurityEvent(
                kind=SecurityEventKind(r["kind"]),
                tool=r["tool"],
                run_id=r["run_id"],
                source=r["source"],
                detail=r["detail"],
                at=r["at"],
            )
            for r in rows
        ]

    # --- approval nonces ---------------------------------------------------------------------

    async def consume_nonce(self, *, jti: str, run_id: str, tool: str) -> bool:
        """Atomically mark an approval as used. False means it was already spent (replay)."""
        try:
            async with self.engine.begin() as conn:
                await conn.execute(
                    insert(approval_nonces).values(jti=jti, run_id=run_id, tool=tool, used_at=utcnow())
                )
        except IntegrityError:
            return False
        return True

    # --- ROI ledger --------------------------------------------------------------------------

    async def write_roi(self, entry: RoiEntry) -> None:
        values = entry.model_dump(mode="python")
        values["source"] = entry.source.value
        values["outcome"] = entry.outcome.value
        values["status"] = entry.status.value
        async with self.engine.begin() as conn:
            existing = (
                await conn.execute(select(roi_ledger.c.run_id).where(roi_ledger.c.run_id == entry.run_id))
            ).first()
            if existing:
                await conn.execute(
                    update(roi_ledger).where(roi_ledger.c.run_id == entry.run_id).values(**values)
                )
            else:
                await conn.execute(insert(roi_ledger).values(**values))

    async def roi_rows(self) -> list[dict[str, Any]]:
        async with self.engine.connect() as conn:
            rows = (await conn.execute(select(roi_ledger).order_by(roi_ledger.c.created_at))).mappings().all()
        return [dict(r) for r in rows]

    async def roi_summary(self) -> dict[str, float]:
        async with self.engine.connect() as conn:
            row = (
                await conn.execute(
                    select(
                        func.count(roi_ledger.c.run_id),
                        func.coalesce(func.sum(roi_ledger.c.minutes_saved), 0.0),
                        func.coalesce(func.sum(roi_ledger.c.llm_cost_usd), 0.0),
                        func.coalesce(func.sum(roi_ledger.c.value_usd), 0.0),
                        func.coalesce(func.sum(roi_ledger.c.net_value_usd), 0.0),
                    )
                )
            ).one()
        runs_n, minutes, cost, value, net = row
        return {
            "runs": float(runs_n),
            "minutes_saved": round(float(minutes), 2),
            "llm_cost_usd": round(float(cost), 6),
            "value_usd": round(float(value), 2),
            "net_value_usd": round(float(net), 2),
            "roi_multiple": round(float(value) / float(cost), 1) if cost else 0.0,
        }

    # --- outbox (offline write sink) ---------------------------------------------------------

    async def outbox_put(self, *, run_id: str, tool: str, payload: dict[str, Any]) -> int:
        async with self.engine.begin() as conn:
            result = await conn.execute(
                insert(outbox).values(run_id=run_id, tool=tool, payload=payload, created_at=utcnow())
            )
        return int(result.inserted_primary_key[0]) if result.inserted_primary_key else -1

    async def outbox_list(self, run_id: str | None = None) -> list[dict[str, Any]]:
        query = select(outbox).order_by(outbox.c.id)
        if run_id is not None:
            query = query.where(outbox.c.run_id == run_id)
        async with self.engine.connect() as conn:
            return [dict(r) for r in (await conn.execute(query)).mappings().all()]

    # --- deploys & CI logs (Tier 0 data sources) ---------------------------------------------

    async def add_deploys(self, records: Sequence[DeployRecord]) -> None:
        async with self.engine.begin() as conn:
            for record in records:
                exists = (await conn.execute(select(deploys.c.id).where(deploys.c.id == record.id))).first()
                if not exists:
                    await conn.execute(insert(deploys).values(**record.model_dump(mode="python")))

    async def recent_deploys(self, *, service: str, since: datetime, until: datetime) -> list[DeployRecord]:
        query = (
            select(deploys)
            .where(
                and_(
                    deploys.c.service == service,
                    deploys.c.deployed_at >= since,
                    deploys.c.deployed_at <= until,
                )
            )
            .order_by(deploys.c.deployed_at.desc())
        )
        async with self.engine.connect() as conn:
            rows = (await conn.execute(query)).mappings().all()
        return [DeployRecord(**dict(r)) for r in rows]

    async def put_ci_log(self, record: CiLogRecord) -> None:
        async with self.engine.begin() as conn:
            exists = (
                await conn.execute(select(ci_logs.c.ci_run_id).where(ci_logs.c.ci_run_id == record.ci_run_id))
            ).first()
            if exists:
                await conn.execute(
                    update(ci_logs)
                    .where(ci_logs.c.ci_run_id == record.ci_run_id)
                    .values(**record.model_dump())
                )
            else:
                await conn.execute(insert(ci_logs).values(**record.model_dump()))

    async def get_ci_log(self, ci_run_id: str) -> CiLogRecord | None:
        async with self.engine.connect() as conn:
            row = (
                (await conn.execute(select(ci_logs).where(ci_logs.c.ci_run_id == ci_run_id)))
                .mappings()
                .first()
            )
        return CiLogRecord(**dict(row)) if row else None

    # --- run index -----------------------------------------------------------------------------

    async def upsert_run(self, *, run_id: str, incident_id: str, status: RunStatus) -> None:
        now = utcnow()
        async with self.engine.begin() as conn:
            exists = (await conn.execute(select(runs.c.run_id).where(runs.c.run_id == run_id))).first()
            if exists:
                await conn.execute(
                    update(runs).where(runs.c.run_id == run_id).values(status=status.value, updated_at=now)
                )
            else:
                await conn.execute(
                    insert(runs).values(
                        run_id=run_id,
                        incident_id=incident_id,
                        status=status.value,
                        created_at=now,
                        updated_at=now,
                    )
                )

    async def list_runs(self, status: RunStatus | None = None) -> list[dict[str, Any]]:
        query = select(runs).order_by(runs.c.created_at.desc())
        if status is not None:
            query = query.where(runs.c.status == status.value)
        async with self.engine.connect() as conn:
            return [dict(r) for r in (await conn.execute(query)).mappings().all()]

    # --- approval decisions ----------------------------------------------------------------------

    async def record_decision(self, *, run_id: str, interrupt_id: str, approver: str, approved: bool) -> bool:
        """Claim the right to decide one approval request. False means it was already decided."""
        try:
            async with self.engine.begin() as conn:
                await conn.execute(
                    insert(approval_decisions).values(
                        run_id=run_id,
                        interrupt_id=interrupt_id,
                        approver=approver,
                        approved=approved,
                        decided_at=utcnow(),
                    )
                )
        except IntegrityError:
            return False
        return True

    # --- de-duplication ----------------------------------------------------------------------

    async def claim_incident(self, *, incident_id: str, run_id: str) -> str | None:
        """Bind an incident to a run. Returns the existing run id if the incident was seen before."""
        try:
            async with self.engine.begin() as conn:
                await conn.execute(
                    insert(incident_runs).values(incident_id=incident_id, run_id=run_id, created_at=utcnow())
                )
        except IntegrityError:
            async with self.engine.connect() as conn:
                row = (
                    await conn.execute(
                        select(incident_runs.c.run_id).where(incident_runs.c.incident_id == incident_id)
                    )
                ).first()
            return str(row[0]) if row else None
        return None

    # --- work queue ----------------------------------------------------------------------------

    async def enqueue_job(self, *, run_id: str, incident: dict[str, Any]) -> None:
        now = utcnow()
        async with self.engine.begin() as conn:
            await conn.execute(
                insert(triage_jobs).values(
                    run_id=run_id,
                    incident=incident,
                    status="queued",
                    attempts=0,
                    created_at=now,
                    updated_at=now,
                )
            )

    async def claim_job(self, *, worker_id: str) -> Job | None:
        now = utcnow()
        async with self.engine.begin() as conn:
            if self.is_postgres:
                row = (
                    (await conn.execute(text(_PG_CLAIM_JOB), {"worker": worker_id, "now": now}))
                    .mappings()
                    .first()
                )
                if row is None:
                    return None
                return Job(
                    id=int(row["id"]),
                    run_id=row["run_id"],
                    incident=row["incident"],
                    attempts=row["attempts"],
                )
            # SQLite serialises writers; the status guard makes the claim atomic.
            candidate = (
                await conn.execute(
                    select(triage_jobs.c.id)
                    .where(triage_jobs.c.status == "queued")
                    .order_by(triage_jobs.c.id)
                    .limit(1)
                )
            ).first()
            if candidate is None:
                return None
            claimed = await conn.execute(
                update(triage_jobs)
                .where(and_(triage_jobs.c.id == candidate[0], triage_jobs.c.status == "queued"))
                .values(
                    status="running",
                    locked_by=worker_id,
                    locked_at=now,
                    attempts=triage_jobs.c.attempts + 1,
                    updated_at=now,
                )
            )
            if claimed.rowcount != 1:
                return None
            row = (
                (await conn.execute(select(triage_jobs).where(triage_jobs.c.id == candidate[0])))
                .mappings()
                .one()
            )
        return Job(
            id=int(row["id"]), run_id=row["run_id"], incident=row["incident"], attempts=row["attempts"]
        )

    async def finish_job(self, job_id: int, *, status: str, error: str | None = None) -> None:
        async with self.engine.begin() as conn:
            await conn.execute(
                update(triage_jobs)
                .where(triage_jobs.c.id == job_id)
                .values(status=status, last_error=error, locked_by=None, updated_at=utcnow())
            )

    async def requeue_stale_jobs(self, *, lease_s: int) -> int:
        """Return jobs whose worker vanished (lease expired) to the queue."""
        cutoff = utcnow() - timedelta(seconds=lease_s)
        async with self.engine.begin() as conn:
            result = await conn.execute(
                update(triage_jobs)
                .where(and_(triage_jobs.c.status == "running", triage_jobs.c.locked_at <= cutoff))
                .values(status="queued", locked_by=None, updated_at=utcnow())
            )
        return int(result.rowcount or 0)

    async def get_job(self, run_id: str) -> dict[str, Any] | None:
        async with self.engine.connect() as conn:
            row = (
                (await conn.execute(select(triage_jobs).where(triage_jobs.c.run_id == run_id)))
                .mappings()
                .first()
            )
        return dict(row) if row else None

    # --- cross-process run lock ----------------------------------------------------------------

    @staticmethod
    def _lock_key(run_id: str) -> int:
        return int.from_bytes(hashlib.sha256(run_id.encode()).digest()[:8], "big", signed=True)

    @asynccontextmanager
    async def try_run_lock(self, run_id: str) -> AsyncIterator[bool]:
        """Like :meth:`run_lock` but never waits: yields False if another holder has the run."""
        if not self.is_postgres:
            lock = self._local_run_locks[run_id]
            if lock.locked():
                yield False
                return
            async with lock:
                yield True
            return
        async with self.engine.connect() as conn:
            got = bool(
                (
                    await conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": self._lock_key(run_id)})
                ).scalar()
            )
            await conn.commit()
            try:
                yield got
            finally:
                if got:
                    await conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": self._lock_key(run_id)})
                    await conn.commit()

    @asynccontextmanager
    async def run_lock(self, run_id: str) -> AsyncIterator[None]:
        """Serialise state changes to one run across coroutines, processes and replicas.

        PostgreSQL: a session-level advisory lock keyed on the run id. SQLite (single process):
        an in-process lock.
        """
        if not self.is_postgres:
            async with self._local_run_locks[run_id]:
                yield
            return
        key = self._lock_key(run_id)
        async with self.engine.connect() as conn:
            await conn.execute(text("SELECT pg_advisory_lock(:k)"), {"k": key})
            await conn.commit()
            try:
                yield
            finally:
                await conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": key})
                await conn.commit()
