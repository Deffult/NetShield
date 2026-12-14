
# NetShield developer commands. Run from the repository root.

PYTHON ?= python3
VENV_PYTHON := $(CURDIR)/.venv/bin/python

export NETSHIELD_DATA_DIR ?= $(CURDIR)/data/runtime

.PHONY: help install run test evidence test-fast typecheck demo-data eval docker-config docker-build docker-up docker-down docker-logs clean

help:
	@grep -E '^[a-z-]+:' Makefile | cut -d: -f1 | sed 's/^/  make /'

install:            ## create a virtualenv and install pinned dependencies
	$(PYTHON) -m venv .venv
	$(VENV_PYTHON) -m pip install -r backend/requirements-dev.txt

run:                ## start NetShield on http://127.0.0.1:8000 (API + UI); first start prints/stores a one-time admin password
	cd backend && $(VENV_PYTHON) -m app.main

test:               ## full suite: unit, API, live-capture (skips if no raw sockets), browser e2e (skips if no chromium)
	cd backend && $(VENV_PYTHON) -m pytest

evidence:           ## full suite with per-test results + UI screenshots, then docs/TEST_REPORT.md
	rm -rf docs/test-evidence && mkdir -p docs/test-evidence
	cd backend && NETSHIELD_EVIDENCE_DIR=$$(pwd)/../docs/test-evidence $(VENV_PYTHON) -m pytest -q --junitxml=../docs/test-evidence/junit.xml
	cd backend && $(VENV_PYTHON) ../scripts/make_test_report.py

test-fast:          ## everything except the browser tests
	cd backend && $(VENV_PYTHON) -m pytest --ignore=tests/test_frontend_e2e.py --ignore=tests/test_frontend_auth_e2e.py

typecheck:
	cd backend && $(VENV_PYTHON) -m mypy app --ignore-missing-imports

demo-data:          ## regenerate the synthetic demo PCAPs (seed 1) into data/samples
	cd backend && $(VENV_PYTHON) -m app.testdata.generator ../data/samples 1

eval:               ## re-run the evaluation (about 3 minutes) and regenerate docs/EVALUATION.md
	cd backend && $(VENV_PYTHON) -m app.evaluation.evaluate --seeds 501-520 --out ../docs/evaluation_results.json && $(VENV_PYTHON) ../scripts/make_evaluation_md.py

docker-config:      ## validate the compose file (does not need a Docker daemon)
	docker compose config -q

docker-build:
	docker compose build

docker-up:
	docker compose up -d && echo "NetShield: http://127.0.0.1:8080"

docker-down:
	docker compose down

docker-logs:
	docker compose logs -f

clean:
	find . -name __pycache__ -type d -prune -exec rm -rf {} + ; rm -rf .mypy_cache backend/.mypy_cache data/runtime
