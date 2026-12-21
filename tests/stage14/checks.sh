#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
report="$root/reports/junit/stage-14-web.xml"
results="$root/web/test-results"
mkdir -p "$(dirname "$report")" "$results"
rm -f "$report" "$results/unit.xml" "$results/mocked.xml"
status=0
sh "$root/scripts/tools.sh" webtools sh -c 'sh scripts/deps.sh && node --test --test-reporter=junit --test-reporter-destination=test-results/unit.xml "lib/**/*.test.ts"' || status=$?
sh "$root/scripts/tools.sh" webtools sh -c 'sh scripts/deps.sh && npm run build:standalone' || status=$?
sh "$root/scripts/tools.sh" -e E2E_JUNIT=test-results/mocked.xml browser sh -c 'sh scripts/deps.sh && npx playwright test --project mocked' || status=$?
python3 - "$results" "$report" <<'MERGE'
import sys
import xml.etree.ElementTree as ET

results, report = sys.argv[1], sys.argv[2]
top = ET.Element("testsuites")
for name in ("unit", "mocked"):
    suite = ET.SubElement(top, "testsuite", {"name": name})
    try:
        root = ET.parse(results + "/" + name + ".xml").getroot()
    except (OSError, ET.ParseError):
        continue
    for case in root.iter("testcase"):
        if not case.get("classname"):
            case.set("classname", name)
        suite.append(case)
if any(len(suite) for suite in top):
    ET.ElementTree(top).write(report, encoding="utf-8", xml_declaration=True)
MERGE
exit "$status"
