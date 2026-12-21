#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
rates=${CEILING_RATES:-"1000 2000 2500 3000 3500 4000 6000 8450 12000 16900"}
cadence=${PERF_ALERT_INTERVAL:-1m}
out="$root/reports/performance"
mkdir -p "$out"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
restore() {
  sh "$root/scripts/compose.sh" up -d --no-deps --wait --quiet-pull control > /dev/null 2>&1 || printf 'The control plane could not be returned to the development alert cadence; run sh scripts/stack.sh up.\n' >&2
}
printf '==> Control plane evaluates alert rules every %s during the run (production default 1m, development stack 2s)\n' "$cadence"
trap restore EXIT
trap 'exit 130' INT TERM
CONTROL_ALERT_INTERVAL=$cadence sh "$root/scripts/compose.sh" up -d --no-deps --wait --quiet-pull control > /dev/null
sleep "${PERF_SETTLE_SECONDS:-20}"
passed=none
failed=none
for rate in $rates; do
  profile="local-$rate"
  json="$out/$profile-$stamp.json"
  printf '==> Ceiling step %s requests per second\n' "$rate"
  if sh "$root/scripts/compose.sh" run --rm -T --quiet-pull tester go run ./cmd/loadgen -profile "$profile" > "$json"; then
    passed=$rate
  else
    failed=$rate
  fi
  if [ ! -s "$json" ]; then
    rm -f "$json"
    printf 'The step did not produce a result. No figure was written.\n' >&2
    exit 1
  fi
  sh "$root/scripts/compose.sh" run --rm -T --quiet-pull tester go run ./cmd/loadgen -render < "$json" > "$out/$profile-$stamp.md"
  cat "$out/$profile-$stamp.md"
  if [ "$failed" != none ]; then
    break
  fi
done
printf '\nHighest step that passed: %s requests per second. First step that failed: %s.\n' "$passed" "$failed"
printf 'Each step is 15 seconds through one agent with the generator, the agent and the shop on one machine. This is the ceiling of this machine, not a capacity figure; the 30 minute capacity profile stays NOT_RUN.\n'
if [ "$passed" = none ]; then
  exit 1
fi
