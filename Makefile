UV ?= uv
PG_DSN ?= postgresql://sentinel:sentinel@localhost:5432/sentinel

.PHONY: setup lint format test test-pg eval demo up down demo-docker serve graph clean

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

eval: ## offline golden-set eval gate + retrieval ablation (writes evals/results/)
	$(UV) run python -m evals.run
	$(UV) run python -m evals.retrieval_ablation

demo: ## end-to-end offline demo: CI failure -> diagnosis -> approval -> draft PR, then a red-team run
	$(UV) run sentinel demo --scenario ci-dependency-drift
	$(UV) run sentinel demo --scenario prompt-injection

up: ## postgres + phoenix + app (http://localhost:8000/docs, traces at http://localhost:6006)
	docker compose up -d --build

down:
	docker compose down

demo-docker: ## the demo inside the stack, exporting traces to Phoenix
	docker compose --profile demo run --rm demo

serve:
	$(UV) run sentinel serve

graph: ## print the LangGraph workflow as Mermaid
	$(UV) run sentinel graph

clean:
	rm -rf .sentinel .pytest_cache .mypy_cache .ruff_cache eval-results
