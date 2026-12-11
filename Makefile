.PHONY: up down test

VENV := .venv

up:
	@test -f .env || cp .env.example .env
	docker compose up -d --build --wait

down:
	docker compose down -v

$(VENV)/.installed: tests/requirements.txt backend/requirements.txt
	python3 -m venv $(VENV)
	$(VENV)/bin/pip install -q -r tests/requirements.txt
	@touch $@

test: $(VENV)/.installed
	PYTHONPATH=backend $(VENV)/bin/pytest tests -v -o asyncio_default_fixture_loop_scope=function
