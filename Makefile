SHELL := /bin/sh
PYTHON ?= python3
LAST_STAGE := 17

.PHONY: preflight verify fmt build up down demo admin smoke bench ceiling perf test test-e2e integration-nginx integration-apache helm-test upgrade drill evidence support platform-linux install install-agent install-admin install-confirm install-status install-mail install-stop install-remove
GATE_TIMEOUT ?= 14400

preflight:
	@sh scripts/preflight.sh

build:
	@sh scripts/stack.sh build

up:
	@sh scripts/stack.sh up

down:
	@sh scripts/stack.sh down

demo:
	@sh scripts/stack.sh demo

admin:
	@sh scripts/stack.sh admin

install:
	@sh scripts/install.sh up

install-agent:
	@sh scripts/install.sh agent

install-admin:
	@sh scripts/install.sh admin

install-confirm:
	@test -n "$$HOST" || { echo "usage: make install-confirm HOST=shop.example.org" >&2; exit 2; }; sh scripts/install.sh confirm "$$HOST"

install-status:
	@sh scripts/install.sh status

install-mail:
	@sh scripts/install.sh mail

install-stop:
	@sh scripts/install.sh stop

install-remove:
	@sh scripts/install.sh remove

smoke:
	@sh scripts/smoke.sh

bench:
	@sh scripts/bench.sh

ceiling:
	@sh scripts/ceiling.sh

perf:
	@sh tools/perf/short.sh

helm-test:
	@PYTHONPATH=tools/qa $(PYTHON) -m unittest discover -s tests/stage15/host -p 'test_chart.py'

upgrade:
	@sh scripts/upgrade.sh

drill:
	@sh scripts/drill.sh all

evidence:
	@$(PYTHON) tools/qa/evidence.py

support:
	@sh scripts/support.sh

platform-linux:
	@sh tests/platform/linux.sh

test:
	@sh scripts/tools.sh gotools go test -count=1 ./cmd/... ./internal/... ./migrations/... ./tools/...
	@sh scripts/compose.sh run --rm -T --quiet-pull tester go test -count=1 ./tests/...

test-e2e:
	@sh tests/stage14/panel.sh

integration-nginx:
	@sh scripts/compose.sh exec -T nginx nginx -t
	@sh scripts/compose.sh run --rm -T --quiet-pull tester go test -count=1 ./tests/stage03 -run '^(TestMatrixTwoAgents|TestBothAgentsServeTraffic|TestNginx.*)$$'

integration-apache:
	@sh scripts/compose.sh exec -T apache httpd -t
	@sh scripts/compose.sh run --rm -T --quiet-pull tester go test -count=1 ./tests/stage04 -run '^(TestMatrixTwoAgents|TestBalancer.*|TestApache.*|TestFronts.*)$$'

qa-%:
	@$(PYTHON) tools/qa/run.py $*

verify:
	@$(PYTHON) quality/gate.py ci $(LAST_STAGE) --timeout $(GATE_TIMEOUT)

fmt:
	@sh scripts/tools.sh gowrite gofmt -w cmd internal tools tests
	@sh scripts/tools.sh webtools npx prettier --write .
