#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
compose() { sh "$root/scripts/compose.sh" "$@"; }
report="$root/reports/junit/stage-14-panel.xml"
state="$root/web/test-results/stage14"
shots="$root/reports/stage14/screenshots"
mkdir -p "$(dirname "$report")"
rm -rf "$state" "$shots"
rm -f "$report"
mkdir -p "$state" "$shots"
suffix=$(python3 -c 'import secrets; print(secrets.token_hex(5))')
email="owner-$suffix@example.com"
analyst="analyst-$suffix@example.com"
password=$(python3 -c 'import secrets; print("Pw-" + secrets.token_urlsafe(18))')
status=0

hop() {
  step=$1
  shift
  out=$(compose run --rm -T -e "STAGE14_STEP=$step" "$@" tester go test -count=1 -run '^TestStage14Step$' -v ./tests/stage14/prep 2>&1) || {
    printf '%s\n' "$out" | tail -n 30 >&2
    printf 'INFRA-ERROR stage 14 harness step %s failed\n' "$step" >&2
    return 1
  }
  printf '%s\n' "$out" | sed -n 's/^STAGE14_JSON //p' | tail -n 1
}

field() { python3 -c 'import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$1" "$2"; }
saved() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$state/state.json" "$1"; }

phase() {
  name=$1
  shift
  compose run --rm -T \
    -e E2E_BASE_URL=https://web:8443 \
    -e "E2E_PHASE=$name" \
    -e "E2E_EMAIL=$email" \
    -e "E2E_PASSWORD=$password" \
    -e "E2E_ANALYST_EMAIL=$analyst" \
    -e E2E_STATE_DIR=test-results/stage14 \
    -e E2E_SHOTS_DIR=test-results/stage14/screenshots \
    -e "E2E_JUNIT=test-results/stage14/junit-$name.xml" \
    "$@" \
    browser sh -c "sh scripts/deps.sh && npx playwright test --project stage14 --grep @$name" || status=$?
}

journey() {
  phase signup
  [ "$status" -eq 0 ] || return 0
  verify=$(hop mail -e "STAGE14_EMAIL=$email" -e STAGE14_KIND=verify) || return 1
  phase connect -e "E2E_VERIFY_TOKEN=$(field "$verify" token)"
  [ "$status" -eq 0 ] || return 0
  enrolled=$(hop enroll -e "STAGE14_CODE=$(saved enroll_code)") || return 1
  site=$(field "$enrolled" site_id)
  phase policy -e "E2E_SITE_ID=$site"
  [ "$status" -eq 0 ] || return 0
  refused=$(hop refuse -e "STAGE14_LABEL=$(saved version_label)" -e STAGE14_HOSTNAME=lab.example.com -e 'STAGE14_ALLOWED_PATH=/search?q=book' -e 'STAGE14_REFUSED_PATH=/search?q=book&page=abc') || return 1
  phase operate -e "E2E_SITE_ID=$site" -e "E2E_REFUSED_STATUS=$(field "$refused" status)"
  [ "$status" -eq 0 ] || return 0
  invited=$(hop mail -e "STAGE14_EMAIL=$analyst" -e STAGE14_KIND=invitation) || return 1
  phase analyst -e "E2E_INVITE_TOKEN=$(field "$invited" token)"
  [ "$status" -eq 0 ] || return 0
  hop staff -e "STAGE14_EMAIL=$email" -e STAGE14_ROLE=support >/dev/null || return 1
  phase staff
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
suite = ET.Element("testsuite", {"name": "stage14"})
for path in sorted(glob.glob(state + "/junit-*.xml")):
    for case in ET.parse(path).getroot().iter("testcase"):
        suite.append(case)
if len(suite):
    top = ET.Element("testsuites")
    top.append(suite)
    ET.ElementTree(top).write(report, encoding="utf-8", xml_declaration=True)
MERGE
exit "$status"
