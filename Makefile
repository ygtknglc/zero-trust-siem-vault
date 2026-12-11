.PHONY: up down test

VENV := .venv

up:
	@test -f .env || cp .env.example .env
	docker compose up -d --wait db

down:
	docker compose down -v

$(VENV)/.installed: tests/requirements.txt
	python3 -m venv $(VENV)
	$(VENV)/bin/pip install -q -r tests/requirements.txt
	@touch $@

test: $(VENV)/.installed
	$(VENV)/bin/pytest tests -v
