.PHONY: up down test simulate simulate-short bench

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

# The siem container is stopped while pytest runs so its live rule engine cannot race the
# in-process detection tests (which assert exact alerts/actions); it is restarted afterwards.
test: $(VENV)/.installed
	-@docker compose stop siem >/dev/null 2>&1
	PYTHONPATH=backend $(VENV)/bin/pytest tests -v -o asyncio_default_fixture_loop_scope=function; rc=$$?; docker compose start siem >/dev/null 2>&1 || true; exit $$rc

simulate:
	@test -f .env || cp .env.example .env
	docker compose up -d --build --wait
	docker compose build -q simulator
	docker compose run --rm simulator python -m simulator.attack_scenarios

simulate-short:
	@test -f .env || cp .env.example .env
	docker compose up -d --build --wait
	docker compose build -q simulator
	docker compose run --rm simulator python -m simulator.attack_scenarios --short

bench:
	@test -f .env || cp .env.example .env
	docker compose up -d --wait db
	@mkdir -p database/benchmarks/results
	docker compose exec -T db psql -U postgres -d vault < database/benchmarks/generate_synthetic_logs.sql > database/benchmarks/results/01_generate_synthetic_logs.txt
	docker compose exec -T db psql -U postgres -d vault < database/benchmarks/run_explain_analyze.sql > database/benchmarks/results/02_explain_analyze.txt 2>&1
