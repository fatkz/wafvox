#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
python=${PYTHON:-python3}
out="$root/reports/performance"
mkdir -p "$out"
id="short-$(date -u +%Y%m%dT%H%M%SZ)"
bundle="$out/$id.bundle.json"
revision=$(git -C "$root" rev-parse --short HEAD 2>/dev/null || true)
cadence=${PERF_ALERT_INTERVAL:-1m}
restore() {
  sh "$root/scripts/compose.sh" up -d --no-deps --wait --quiet-pull control > /dev/null 2>&1 || printf 'The control plane could not be returned to the development alert cadence; run sh scripts/stack.sh up.\n' >&2
}
printf '==> Control plane evaluates alert rules every %s during the run (production default 1m, development stack 2s)\n' "$cadence"
trap restore EXIT
trap 'exit 130' INT TERM
CONTROL_ALERT_INTERVAL=$cadence sh "$root/scripts/compose.sh" up -d --no-deps --wait --quiet-pull control > /dev/null
sleep "${PERF_SETTLE_SECONDS:-20}"
printf '==> Short performance and quality profiles, run %s\n' "$id"
status=0
sh "$root/scripts/compose.sh" run --rm -T --quiet-pull -e "PERF_SOURCE_REVISION=$revision" tester go run ./tools/perf run -run-id "$id" "$@" > "$bundle" || status=$?
if [ "$status" -ne 0 ]; then
  rm -f "$bundle"
  printf 'The run did not start or was refused (exit code %s). No result was written.\n' "$status" >&2
  exit "$status"
fi
"$python" "$root/tools/perf/unpack.py" "$out" < "$bundle" > /dev/null
rm -f "$bundle"
cat "$out/$id/summary.md"
set -- check
if [ -n "${PERF_PREVIOUS:-}" ]; then
  set -- "$@" -previous "$PERF_PREVIOUS"
fi
if [ -n "${PERF_REPEAT:-}" ]; then
  set -- "$@" -repeat "$PERF_REPEAT"
fi
printf '==> Reading reports/performance/%s\n' "$id"
sh "$root/scripts/compose.sh" run --rm -T --quiet-pull tester go run ./tools/perf "$@" "reports/performance/$id"
