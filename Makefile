.PHONY: dev-backend dev-frontend sensor simulate feed-dry-run feed-once feed-global check docker-up docker-down clean-temp

PYTHON := $(shell if [ -x backend/.venv/bin/python ]; then echo backend/.venv/bin/python; else echo python3; fi)
UVICORN := $(shell if [ -x backend/.venv/bin/uvicorn ]; then echo backend/.venv/bin/uvicorn; else echo uvicorn; fi)

dev-backend:
	cd backend && ../$(UVICORN) app.main:app --reload --port 8000

dev-frontend:
	cd frontend && npm run dev

sensor:
	$(PYTHON) scripts/live_honeypot_sensor.py --host 127.0.0.1 --port 8080

simulate:
	$(PYTHON) scripts/simulate_live_attack.py --count 4 --interval 3.0

feed-dry-run:
	$(PYTHON) scripts/threat_feed_poller.py --ip-feed-url https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt --feed-name feodo-tracker --dry-run --limit 3

feed-once:
	$(PYTHON) scripts/threat_feed_poller.py --ip-feed-url https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt --feed-name feodo-tracker --once --limit 5

feed-global:
	$(PYTHON) scripts/threat_feed_poller.py --global-bundle --once --limit 10

check:
	$(PYTHON) -m py_compile $$(find backend/app scripts -name '*.py')
	cd frontend && npx tsc --noEmit

docker-up:
	docker compose up --build

docker-down:
	docker compose down

clean-temp:
	find backend scripts -name '__pycache__' -type d -exec rm -rf {} +
	rm -f data/honeypot_events.jsonl

