SHELL := /bin/bash
ENV := set -a; [ -f .env ] && . ./.env; set +a;
PY := cd backend && .venv/bin/python

.PHONY: help setup db db-stop migrate seed dev api web test test-backend test-frontend lint e2e eval bench up down

help: ## Show the commands
	@grep -E '^[a-z0-9-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-15s %s\n", $$1, $$2}'

setup: ## Install dependencies and create .env
	python3 scripts/make_env.py
	cd backend && uv sync --frozen
	cd frontend && pnpm install --frozen-lockfile

db: ## Start the project-local PostgreSQL
	scripts/dev_db.sh start

db-stop: ## Stop it
	scripts/dev_db.sh stop

migrate: db ## Create or update the schema and reference data
	$(ENV) $(PY) -m alembic upgrade head && .venv/bin/python -m app.cli bootstrap

seed: migrate ## Demo users and three days of synthetic events
	$(ENV) $(PY) -m app.cli seed

api: migrate ## API on http://127.0.0.1:8000
	$(ENV) $(PY) -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log

web: ## UI on http://localhost:3000
	cd frontend && pnpm dev

dev: seed ## API and UI together
	@trap 'kill 0' EXIT; $(MAKE) -s api & $(MAKE) -s web & wait

lint: ## Static checks
	cd backend && .venv/bin/ruff check . && .venv/bin/mypy app && .venv/bin/python -m app.cli check-rules
	cd frontend && pnpm lint && pnpm typecheck

test-backend: db ## Backend tests on PostgreSQL
	cd backend && .venv/bin/pytest -n 3

test-frontend: ## Component tests
	cd frontend && pnpm test

test: test-backend test-frontend ## All fast tests

e2e: ## Browser tests (starts its own API, UI and database)
	scripts/e2e.sh

eval: db ## Detection evaluation, writes docs/EVALUATION.md
	$(PY) -m app.simulation.evaluation

bench: db ## Performance measurements
	$(PY) ../scripts/bench.py

up: ## Run everything with Docker Compose
	python3 scripts/make_env.py && docker compose up --build

down: ## Stop Docker Compose
	docker compose down
