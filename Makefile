UV ?= uv
PG_DSN ?= postgresql://sentinel:sentinel@localhost:5432/sentinel

.PHONY: setup lint format test test-pg test-github eval eval-live demo up down demo-docker serve worker graph clean

setup: ## install the locked environment (incl. dev tools)
	$(UV) sync --frozen

lint: ## ruff (lint + format check) and mypy --strict
	$(UV) run ruff check .
	$(UV) run ruff format --check .
	$(UV) run mypy

format:
	$(UV) run ruff format .
	$(UV) run ruff check --fix .

test: ## unit + integration tests (Postgres tests run when SENTINEL_TEST_PG_DSN is set)
	$(UV) run pytest

test-pg: ## include the Postgres/pgvector tests against the compose database
	docker compose up -d postgres
	SENTINEL_TEST_PG_DSN=$(PG_DSN) $(UV) run pytest

test-github: ## live GitHub test; needs SENTINEL_TEST_GITHUB_REPO, SENTINEL_TEST_GITHUB_RUN_ID, SENTINEL_GITHUB_TOKEN
	$(UV) run pytest -m github -v

eval: ## golden-set gate, held-out set (safety-gated), retrieval ablation -> evals/results/
	$(UV) run python -m evals.run
	$(UV) run python -m evals.run --cases evals/heldout/cases.jsonl --thresholds evals/heldout/thresholds.json --out evals/results/heldout
	$(UV) run python -m evals.retrieval_ablation

eval-live: ## both sets against the real models (needs ANTHROPIC_API_KEY in .env; ~$3, ~20 min)
	$(UV) run python -m evals.run --live --thresholds evals/thresholds_live.json --out evals/results/live
	$(UV) run python -m evals.run --live --cases evals/heldout/cases.jsonl --thresholds evals/heldout/thresholds_live.json --out evals/results/live-heldout

demo: ## end-to-end offline demo: CI failure -> diagnosis -> approval -> draft PR, then a red-team run
	$(UV) run sentinel demo --scenario ci-dependency-drift
	$(UV) run sentinel demo --scenario prompt-injection

up: ## postgres + phoenix + app (http://localhost:8000/ui, traces at http://localhost:6006)
	docker compose up -d --build

down:
	docker compose down

demo-docker: ## the demo inside the stack, exporting traces to Phoenix
	docker compose --profile demo run --rm demo

serve:
	$(UV) run sentinel serve

worker: ## standalone queue workers (pair with SENTINEL_RUN_WORKERS=false on the API)
	$(UV) run sentinel worker

graph: ## print the LangGraph workflow as Mermaid
	$(UV) run sentinel graph

clean:
	rm -rf .sentinel .pytest_cache .mypy_cache .ruff_cache eval-results
