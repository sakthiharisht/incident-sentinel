"""Runbooks and past incidents: the knowledge the generator is allowed to cite."""

from __future__ import annotations

import json
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from core.schemas import DeployRecord, Evidence, EvidenceKind, Severity


class DocKind(StrEnum):
    RUNBOOK = "runbook"
    INCIDENT = "incident"


class Document(BaseModel):
    id: str = Field(pattern=r"^(RB|INC)-\d{3,5}$")
    kind: DocKind
    title: str
    service: str | None = None
    root_cause_category: str
    severity: Severity = Severity.SEV3
    symptoms: str
    root_cause: str
    resolution: str
    signals: list[str] = Field(default_factory=list)
    counter_signals: list[str] = Field(default_factory=list)
    clarifying_questions: list[str] = Field(default_factory=list)
    requires_recent_deploy: bool = False
    action: dict[str, Any] | None = None
    occurred_at: datetime | None = None

    def index_text(self) -> str:
        literal_signals = " ".join(s for s in self.signals if not s.startswith("re:"))
        return "\n".join(
            [self.title, self.service or "", self.symptoms, self.root_cause, self.resolution, literal_signals]
        )

    def snippet(self) -> str:
        return f"Symptoms: {self.symptoms} Root cause: {self.root_cause} Resolution: {self.resolution}"

    def to_evidence(self, score: float) -> Evidence:
        return Evidence(
            id=self.id,
            kind=EvidenceKind(self.kind.value),
            title=self.title,
            snippet=self.snippet(),
            score=round(score, 6),
            root_cause_category=self.root_cause_category,
            signals=self.signals,
            counter_signals=self.counter_signals,
            clarifying_questions=self.clarifying_questions,
            requires_recent_deploy=self.requires_recent_deploy,
            default_severity=self.severity,
            action=self.action,
        )


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                rows.append(json.loads(stripped))
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no}: invalid JSON: {exc}") from exc
    return rows


def load_documents(seed_dir: Path) -> list[Document]:
    docs = [Document.model_validate(row) for row in _read_jsonl(seed_dir / "runbooks.jsonl")]
    docs += [Document.model_validate(row) for row in _read_jsonl(seed_dir / "incidents.jsonl")]
    ids = [d.id for d in docs]
    duplicates = {i for i in ids if ids.count(i) > 1}
    if duplicates:
        raise ValueError(f"duplicate document ids: {sorted(duplicates)}")
    return docs


def load_deploys(seed_dir: Path) -> list[DeployRecord]:
    return [DeployRecord.model_validate(row) for row in _read_jsonl(seed_dir / "deploys.jsonl")]
