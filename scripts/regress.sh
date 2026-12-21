#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
python=${PYTHON:-python3}

check() {
  printf '==> Stage %s\n' "$1"
  "$python" "$root/quality/gate.py" check "$1" --timeout "${GATE_TIMEOUT:-14000}"
}

if [ "$#" -eq 0 ]; then
  round=0
  while :; do
    pending=$(PYTHONPATH="$root/tools/qa" "$python" "$root/tools/qa/stale.py")
    if [ -z "$pending" ]; then
      break
    fi
    round=$((round + 1))
    if [ "$round" -gt 3 ]; then
      printf 'These stages still change their own inputs after three rounds: %s\n' "$pending" >&2
      exit 1
    fi
    printf 'Round %s, stages without a pass on the current inputs: %s\n' "$round" "$pending"
    for name in $pending; do
      if ! check "$name"; then
        printf 'Stopped in stage %s. After the fix run again: sh scripts/regress.sh\n' "$name" >&2
        exit 1
      fi
    done
  done
  printf 'Every stage has a pass on the current inputs.\n'
  exit 0
fi

first=$(expr "$1" + 0)
last=$(expr "${2:-17}" + 0)
if [ "$first" -gt "$last" ] || [ "$last" -gt 17 ]; then
  printf 'usage: sh scripts/regress.sh, or sh scripts/regress.sh FIRST [LAST] with stages 0 to 17\n' >&2
  exit 2
fi
stage=$first
while [ "$stage" -le "$last" ]; do
  name=$(printf '%02d' "$stage")
  if ! check "$name"; then
    printf 'Stopped in stage %s. After the fix continue with: sh scripts/regress.sh %s %s\n' "$name" "$stage" "$last" >&2
    exit 1
  fi
  stage=$((stage + 1))
done
printf 'Stages %02d to %02d passed.\n' "$first" "$last"
