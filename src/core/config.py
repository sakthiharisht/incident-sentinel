"""Runtime configuration. Every knob is an env var with the ``SENTINEL_`` prefix."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import AliasChoices, Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_", env_file=".env", extra="ignore", env_ignore_empty=True
    )

    env: Literal["dev", "test", "prod"] = "dev"

    # --- Model gateway -------------------------------------------------------------------------
    llm_mode: Literal["offline", "live"] = "offline"
    # Read from the environment or the git-ignored .env file, so the key never has to be exported
    # in a shell or pasted anywhere. Used for `anthropic/*` deployments in live mode.
    anthropic_api_key: SecretStr | None = Field(
        default=None, validation_alias=AliasChoices("SENTINEL_ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY")
    )
    fast_model: str = "anthropic/claude-haiku-5-5"
    strong_model: str = "anthropic/claude-opus-5-5"
    fallback_model: str = "anthropic/claude-sonnet-5-5"
    llm_timeout_s: float = 60.0
    llm_num_retries: int = Field(default=1, ge=0, le=3)
    llm_max_output_tokens: int = Field(default=2048, ge=256)

    # Hard per-run ceilings. Pre-flight checks refuse a call that could cross them.
    max_run_tokens: int = Field(default=60_000, ge=1_000)
    max_run_cost_usd: float = Field(default=0.50, gt=0)

    # --- Agent loop ceilings -----------------------------------------------------------------
    max_graph_steps: int = Field(default=30, ge=8, le=200)
    max_generation_attempts: int = Field(default=2, ge=1, le=5)
    max_investigation_calls: int = Field(default=8, ge=2, le=32)
    tool_max_retries: int = Field(default=2, ge=0, le=5)
    tool_retry_base_delay_s: float = Field(default=0.2, ge=0)
    min_confidence: float = Field(default=0.55, ge=0, le=1)
    min_rubric_score: float = Field(default=0.6, ge=0, le=1)

    # --- Storage -----------------------------------------------------------------------------
    # Operational store (audit log, security events, ROI ledger, deploys, CI logs, outbox).
    database_url: str = "sqlite+aiosqlite:///./.sentinel/sentinel.db"
    # LangGraph checkpointer: "memory", "sqlite:///path.db" or a postgresql:// DSN.
    checkpoint_url: str = "sqlite:///./.sentinel/checkpoints.db"
    retrieval_backend: Literal["memory", "pgvector"] = "memory"
    pg_dsn: str | None = None
    embedding_model: str | None = None
    embedding_dim: int = 384
    # Weight of the dense leg in RRF. 0.5 is best for the offline hashing embedder on the golden
    # queries (evals/retrieval_ablation.py); use 1.0 with a semantic SENTINEL_EMBEDDING_MODEL.
    retrieval_dense_weight: float = Field(default=0.5, ge=0.0, le=2.0)
    seed_dir: Path = REPO_ROOT / "data" / "seed"

    # --- HITL approvals ----------------------------------------------------------------------
    # Ed25519 private seed (urlsafe base64, 32 bytes) held by the approval service only.
    approval_signing_key: SecretStr | None = None
    # Matching public key, the only key material the MCP server needs.
    approval_verify_key: str | None = None
    approval_ttl_s: int = Field(default=900, ge=30, le=86_400)
    # JSON object approver-name -> bearer token, e.g. {"alice": "s3cr3t"}.
    approver_tokens: dict[str, SecretStr] = Field(default_factory=dict)
    # Read-only API access (run details, ROI, security events). Approvers can always read.
    viewer_tokens: dict[str, SecretStr] = Field(default_factory=dict)

    # --- Integrations ------------------------------------------------------------------------
    write_backend: Literal["outbox", "github"] = "outbox"
    github_token: SecretStr | None = None
    github_api_url: str = "https://api.github.com"
    github_webhook_secret: SecretStr | None = None
    # Optional bearer token required on the alert/ticket/deploy webhooks.
    ingest_token: SecretStr | None = None
    mcp_transport: Literal["inprocess", "stdio"] = "inprocess"
    # Per-client token bucket on ingestion endpoints (requests/minute; 0 disables). Per process:
    # enforce the global limit at your ingress, this is the last line of defence.
    rate_limit_per_minute: int = Field(default=120, ge=0)

    # --- Work queue ----------------------------------------------------------------------------
    # Webhooks enqueue durable jobs; workers claim them (FOR UPDATE SKIP LOCKED on Postgres), so
    # any number of API/worker replicas can share one database.
    run_workers: bool = True
    worker_concurrency: int = Field(default=2, ge=1, le=64)
    worker_poll_interval_s: float = Field(default=0.5, gt=0)
    job_lease_s: int = Field(default=600, ge=30)

    # --- Observability & ROI -----------------------------------------------------------------
    service_name: str = "incident-sentinel"
    otlp_endpoint: str | None = None
    # Extra OTLP headers as JSON, e.g. {"authorization": "Bearer <phoenix-api-key>"} for an
    # auth-enabled Phoenix or any hosted OTLP backend.
    otlp_headers: dict[str, SecretStr] = Field(default_factory=dict)
    capture_prompts: bool = False
    engineer_hourly_rate_usd: float = Field(default=120.0, gt=0)
    review_minutes_per_run: float = Field(default=5.0, ge=0)

    @model_validator(mode="after")
    def _prod_requires_real_keys(self) -> Settings:
        if self.env == "prod":
            missing = [
                name
                for name, value in (
                    ("SENTINEL_APPROVAL_SIGNING_KEY", self.approval_signing_key),
                    ("SENTINEL_APPROVAL_VERIFY_KEY", self.approval_verify_key),
                )
                if value is None
            ]
            if missing:
                raise ValueError(f"prod requires {', '.join(missing)} (generate with `sentinel keygen`)")
            if not self.approver_tokens:
                raise ValueError("prod requires SENTINEL_APPROVER_TOKENS")
        if self.retrieval_backend == "pgvector" and not self.pg_dsn:
            raise ValueError("SENTINEL_RETRIEVAL_BACKEND=pgvector requires SENTINEL_PG_DSN")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
