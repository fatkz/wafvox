#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
compose() { sh "$root/scripts/compose.sh" "$@"; }
report="$root/reports/junit/stage-17-panel.xml"
state="$root/web/test-results/stage17"
shots="$root/reports/stage17/screenshots"
mkdir -p "$(dirname "$report")"
rm -rf "$state" "$shots"
rm -f "$report"
mkdir -p "$state" "$shots"
suffix=$(python3 -c 'import secrets; print(secrets.token_hex(5))')
email="owner17-$suffix@example.com"
member="member17-$suffix@example.com"
password=$(python3 -c 'import secrets; print("Pw-" + secrets.token_urlsafe(18))')
member_password=$(python3 -c 'import secrets; print("Pw-" + secrets.token_urlsafe(18))')
seed_file=test-results/stage17/seed.json
status=0

hop() {
  step=$1
  shift
  out=$(compose run --rm -T -e "STAGE17_STEP=$step" "$@" tester go test -count=1 -timeout 10m -run '^TestStage17Step$' -v ./tests/stage17/prep 2>&1) || {
    printf '%s\n' "$out" | tail -n 30 >&2
    printf 'INFRA-ERROR stage 17 harness step %s failed\n' "$step" >&2
    return 1
  }
  printf '%s\n' "$out" | sed -n 's/^STAGE17_JSON //p' | tail -n 1
}

field() { python3 -c 'import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$1" "$2"; }

phase() {
  name=$1
  shift
  compose run --rm -T \
    -e E2E_BASE_URL=https://web:8443 \
    -e "E2E_PHASE=$name" \
    -e "E2E_EMAIL=$email" \
    -e "E2E_PASSWORD=$password" \
    -e "E2E_MEMBER_EMAIL=$member" \
    -e "E2E_MEMBER_PASSWORD=$member_password" \
    -e "E2E_SEED_FILE=$seed_file" \
    -e E2E_STATE_DIR=test-results/stage17 \
    -e E2E_SHOTS_DIR=test-results/stage17/screenshots \
    -e "E2E_JUNIT=test-results/stage17/junit-$name.xml" \
    "$@" \
    browser sh -c "sh scripts/deps.sh && npx playwright test --project stage17 --grep @$name" || status=$?
}

journey() {
  seeded=$(hop seed -e "STAGE17_EMAIL=$email" -e "STAGE17_PASSWORD=$password") || return 1
  [ -n "$seeded" ] || {
    printf 'INFRA-ERROR stage 17 seed step returned no result\n' >&2
    return 1
  }
  printf '%s\n' "$seeded" > "$root/web/$seed_file"
  phase team-owner
  [ "$status" -eq 0 ] || return 0
  invited=$(hop mail -e "STAGE17_EMAIL=$member" -e STAGE17_KIND=invitation) || return 1
  phase team-member -e "E2E_INVITE_TOKEN=$(field "$invited" token)"
  [ "$status" -eq 0 ] || return 0
  if [ -f "$root/web/e2e/stage17/analytics.spec.ts" ]; then
    phase analytics
  fi
  [ "$status" -eq 0 ] || return 0
  provider_key=$(compose exec -T aisim cat /run/secrets/waf/aisim/api_key) || {
    printf 'INFRA-ERROR stage 17 could not read the simulator key for the provider phase\n' >&2
    return 1
  }
  phase provider -e "E2E_PROVIDER_KEY=$provider_key"
}

journey || status=1
if [ -d "$state/screenshots" ]; then
  cp -R "$state/screenshots/." "$shots/"
fi
python3 - "$state" "$report" <<'MERGE'
import glob
import sys
import xml.etree.ElementTree as ET

state, report = sys.argv[1], sys.argv[2]
suite = ET.Element("testsuite", {"name": "stage17"})
for path in sorted(glob.glob(state + "/junit-*.xml")):
    for case in ET.parse(path).getroot().iter("testcase"):
        suite.append(case)
if len(suite):
    top = ET.Element("testsuites")
    top.append(suite)
    ET.ElementTree(top).write(report, encoding="utf-8", xml_declaration=True)
MERGE
exit "$status"
