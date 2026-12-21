#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
profiles=${BENCH_PROFILES:-"local-250 local-1000"}
out="$root/reports/performance"
mkdir -p "$out"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
status=0
for profile in $profiles; do
  printf '==> Measurement profile %s\n' "$profile"
  json="$out/$profile-$stamp.json"
  if ! sh "$root/scripts/compose.sh" run --rm -T --quiet-pull tester go run ./cmd/loadgen -profile "$profile" > "$json"; then
    status=1
  fi
  sh "$root/scripts/compose.sh" run --rm -T --quiet-pull tester go run ./cmd/loadgen -render < "$json" > "$out/$profile-$stamp.md"
  cat "$out/$profile-$stamp.md"
done
exit $status
