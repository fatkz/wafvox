#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
compose() { sh "$root/scripts/compose.sh" "$@"; }
report="$root/reports/junit/stage-09-panel.xml"
mkdir -p "$(dirname "$report")"
rm -f "$report" "$root/web/test-results/e2e.xml"
prepared=$(compose run --rm -T -e PANEL_DRILL=1 tester go test -count=1 -run '^TestPreparePanelDrill$' -v ./tests/stage09/prep 2>&1) || {
  printf '%s\n' "$prepared" | tail -n 30
  printf 'INFRA-ERROR panel drill could not be prepared\n'
  exit 1
}
settings=$(printf '%s\n' "$prepared" | sed -n 's/^PANEL_DRILL_JSON //p' | tail -n 1)
if [ -z "$settings" ]; then
  printf 'INFRA-ERROR panel drill settings are missing\n'
  exit 1
fi
field() { printf '%s' "$settings" | python3 -c 'import json,sys; v=json.load(sys.stdin)[sys.argv[1]]; print(v if isinstance(v,str) else json.dumps(v,separators=(",",":")))' "$1"; }
status=0
compose run --rm -T \
  -e E2E_BASE_URL=https://web:8443 \
  -e "E2E_EMAIL=$(field email)" \
  -e "E2E_PASSWORD=$(field password)" \
  -e "E2E_SITE_ID=$(field site_id)" \
  -e "E2E_ADDRESS=$(field address)" \
  -e "E2E_ROUTE_ID=$(field route_id)" \
  -e "E2E_METHOD=$(field method)" \
  -e "E2E_PATH=$(field path)" \
  -e "E2E_ENVIRONMENT=$(field environment)" \
  -e "E2E_CONNECTORS=$(field connectors)" \
  -e "E2E_PARTIAL=$(field partial)" \
  -e "E2E_FORBIDDEN=$(field forbidden)" \
  -e "E2E_BEFORE_APPROVE_URL=https://wafsim:8443/__sim/aws_waf/fail?status=400&count=50" \
  browser sh -c 'sh scripts/deps.sh && npx playwright test --project real' || status=$?
if [ -f "$root/web/test-results/e2e.xml" ]; then
  cp "$root/web/test-results/e2e.xml" "$report"
fi
exit "$status"
