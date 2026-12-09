# Reviewer contract.
#   make verify      offline: confidentiality, seed determinism, pytest + claims parity, 50/50 evals,
#                    SVG freshness, frontend typecheck + browser build (zero .map), anti-slop gate
#   make verify-e2e  Playwright against the static browser build on :4173
#   make verify-pg   full stack on PostgreSQL 16 via docker compose, then API smoke checks

PY := $(shell [ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)
PREVIEW := npx vite preview --host 127.0.0.1 --port 4173 --strictPort

.PHONY: verify verify-backend verify-frontend verify-e2e verify-pg venv

venv:
	python3 -m venv .venv && .venv/bin/pip install -q -r backend/requirements.txt

verify: verify-backend verify-frontend
	$(PY) scripts/anti_slop_check.py > /tmp/onboardbridge-slop.json || (cat /tmp/onboardbridge-slop.json; exit 1)
	@echo "verify: all gates green"

verify-backend:
	$(PY) scripts/check_confidentiality.py --git-log
	$(PY) scripts/seed_synthetic.py --reset > /tmp/onboardbridge-seed-a.json
	$(PY) scripts/seed_synthetic.py --reset > /tmp/onboardbridge-seed-b.json
	diff /tmp/onboardbridge-seed-a.json /tmp/onboardbridge-seed-b.json
	$(PY) -m pytest -q backend/tests
	$(PY) evals/run_eval.py --out /tmp/onboardbridge-eval.json
	$(PY) scripts/sync_claims.py --check --latest /tmp/onboardbridge-eval.json
	$(PY) scripts/generate_svg_diagram.py --check

verify-frontend:
	cd frontend && npm ci --no-audit --no-fund && npm run typecheck && VITE_APP_MODE=browser npm run build
	test -z "$$(find frontend/dist -name '*.map')"

verify-e2e: verify-frontend
	cd e2e && npm ci --no-audit --no-fund && npx playwright install chromium
	cd frontend && ($(PREVIEW) > /tmp/onboardbridge-preview.log 2>&1 & echo $$! > /tmp/onboardbridge-preview.pid)
	sleep 2
	cd e2e && npx playwright test; status=$$?; kill $$(cat /tmp/onboardbridge-preview.pid); exit $$status

verify-pg:
	docker compose up --build --wait
	$(PY) -c "import json,urllib.request as u; h=json.load(u.urlopen('http://127.0.0.1:8000/api/health')); print(h); assert h.get('status')=='ok'"
	$(PY) -c "import json,urllib.request as u; r=json.load(u.urlopen('http://127.0.0.1:8000/api/receipts/verify')); print({k: r[k] for k in r if k != 'receipts'}); assert r.get('valid') is True"
	$(PY) -c "import urllib.request as u; assert u.urlopen('http://127.0.0.1:8080/').status == 200; print('web 200')"
