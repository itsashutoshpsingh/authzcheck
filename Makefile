# authzcheck: find broken object/function-level authorization in APIs.
# Needs Docker (for the lab targets and the ZAP baseline) and uv.
UV ?= uv

.PHONY: setup lab prepare eval zap score rescore charts test lint clean

setup:
	$(UV) sync --all-extras

lab:              ## pull and start the target apps (VAmPI, Juice Shop, crAPI)
	lab/up.sh

prepare:          ## arrange known state in each target (users, vehicles, orders, baskets)
	$(UV) run python lab/crapi/prepare.py
	$(UV) run python lab/juiceshop/prepare.py

eval: prepare     ## scan every target and score against ground truth
	$(UV) run authzcheck score --root .

zap:              ## OWASP ZAP automated baseline on the same OpenAPI specs
	lab/zap.sh

score:
	$(UV) run authzcheck score --root .

rescore:          ## recompute results/table.* from committed findings only (no targets)
	$(UV) run authzcheck score --root . --offline

charts:
	$(UV) run python -m authzcheck.charts

test:
	$(UV) run pytest -q

lint:
	$(UV) run ruff check src tests

burp:             ## build the Burp Suite extension jar
	cd burp && gradle --no-daemon build

clean:
	-docker rm -f vampi juice crapi-chatbot 2>/dev/null || true
	-cd lab/crapi && docker compose -f docker-compose.yml -f docker-compose.minimal.yml down 2>/dev/null || true
	rm -f lab/crapi/state.json lab/juiceshop/state.json
