
# NetShield developer commands. Run from the repository root.

PYTHON ?= python3
PY := $(CURDIR)/.venv/bin/python

export NETSHIELD_DATA_DIR ?= $(CURDIR)/data/runtime

.PHONY: help install run test evidence test-fast typecheck demo-data eval docker-config docker-build docker-up docker-down docker-logs clean

help:
	@grep -E '^[a-zA-Z0-9_-]+:' Makefile | cut -d: -f1 | sed 's/^/  make /'

install: ## Create a virtualenv and install pinned dependencies
	$(PYTHON) -m venv .venv
	$(PY) -m pip install -r backend/requirements.txt -r backend/requirements-dev.txt

run: ## Start NetShield on http://127.0.0.1:8000
	cd backend && $(PY) -m app.main

test: ## Run the full test suite
	cd backend && $(PY) -m pytest

evidence: ## Run tests with evidence output
	mkdir -p docs/test-evidence
	cd backend && NETSHIELD_EVIDENCE_DIR=$$(pwd)/../docs/test-evidence $(PY) -m pytest -q --junitxml=../docs/test-evidence/junit.xml

test-fast: ## Run tests excluding browser tests
	cd backend && $(PY) -m pytest --ignore=tests/test_frontend_e2e.py --ignore=tests/test_frontend_auth_e2e.py

typecheck: ## Run mypy
	cd backend && $(PY) -m mypy app --ignore-missing-imports

demo-data: ## Regenerate synthetic demo PCAPs
	cd backend && $(PY) -m app.testdata.generator ../data/samples 1

eval: ## Rerun evaluation
	cd backend && $(PY) -m app.evaluation.evaluate --seeds 501-520 --out ../docs/evaluation_results.json && $(PY) ../scripts/make_evaluation_md.py

docker-config: ## Validate compose configuration
	docker compose config -q

docker-build: ## Build Docker images
	docker compose build

docker-up: ## Start Docker services
	docker compose up -d && echo "NetShield: http://127.0.0.1:8080"

docker-down: ## Stop Docker services
	docker compose down

docker-logs: ## Follow Docker logs
	docker compose logs -f

clean: ## Remove Python caches without deleting runtime data
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
	rm -rf .mypy_cache backend/.mypy_cache
