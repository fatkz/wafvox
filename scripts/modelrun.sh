#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
config="$root/.env"
provider=${MODELRUN_PROVIDER:-celeris}
id=${MODELRUN_ID:-model-$(date -u +%Y%m%dT%H%M%SZ)}
out="$root/reports/modelrun/$id"
plain() { sh "$root/scripts/compose.sh" "$@"; }
lab() { docker compose --project-directory "$root" --env-file "$root/deploy/versions.env" --env-file "$config" -f "$root/docker-compose.yml" -f "$root/deploy/compose/test.yml" -f "$root/deploy/compose/modelrun.yml" "$@"; }
step() { printf '==> %s\n' "$1"; }

control=$(plain ps -q --status running control 2>/dev/null || true)
if [ -z "$control" ]; then
  printf 'the development stack is not running; start it with sh scripts/stack.sh up\n' >&2
  exit 2
fi
project=$(docker inspect -f '{{ index .Config.Labels "com.docker.compose.project" }}' "$control")
owner=$(docker inspect -f '{{.Config.User}}' "$control")
image=$(sed -n 's/^GO_IMAGE=//p' "$root/deploy/versions.env")
helper() { docker run --rm -i --network none -v "${project}_secrets:/s" --entrypoint /bin/sh "$image" -c "$1"; }
key=
if [ "$provider" = celeris ]; then
  key=$(sed -n 's/^CELERIS_API_KEY=//p' "$config" | head -n 1)
  if [ -z "$key" ]; then
    printf 'CELERIS_API_KEY is not set in .env; the run with the real model needs it\n' >&2
    exit 2
  fi
fi

restore() {
  status=$?
  trap - EXIT INT TERM
  step "Returning the stack to its normal state"
  helper 'rm -rf /s/control/lab' || true
  plain up -d --wait --quiet-pull aisim > /dev/null 2>&1 || true
  plain up -d --no-deps --wait --quiet-pull control labagent > /dev/null 2>&1 || printf 'the stack could not be returned to its normal state; run sh scripts/stack.sh up\n' >&2
  exit "$status"
}
trap restore EXIT
trap 'exit 130' INT TERM

mkdir -p "$out"
step "Run $id with provider $provider"
if [ "$provider" = celeris ]; then
  step "Installing the provider key and the public roots for the control plane of this run"
  printf '%s\n' "$key" | helper "umask 077; mkdir -p /s/control/lab && cat > /s/control/lab/celeris_api_key && cat /etc/ssl/certs/ca-certificates.crt /s/control/ca.crt > /s/control/lab/roots.pem && chown -R $owner /s/control/lab && chmod 500 /s/control/lab && chmod 400 /s/control/lab/celeris_api_key /s/control/lab/roots.pem"
  lab up -d --no-deps --wait --quiet-pull control labagent > /dev/null
  step "Stopping the provider simulator so the provider name resolves to the real service"
  plain stop aisim > /dev/null
else
  lab up -d --no-deps --wait --quiet-pull labagent > /dev/null
fi

step "Sending the labelled set through the lab agent"
status=0
lab run --rm -T --quiet-pull \
  -e "MODELRUN_PROVIDER=$provider" -e "MODELRUN_RATE=${MODELRUN_RATE:-1380}" -e "MODELRUN_WORKERS=${MODELRUN_WORKERS:-32}" \
  -e "MODELRUN_LIMIT=${MODELRUN_LIMIT:-0}" -e "MODELRUN_SPLIT=${MODELRUN_SPLIT:-check}" -e "MODELRUN_CAP=${MODELRUN_CAP:-2.00}" \
  tester go test -tags modelrun -run '^TestLabelledSetThroughTheModel$' -count=1 -timeout 240m -v ./tests/modelrun/ > "$out/harness.log" 2>&1 || status=$?
grep -v '^MODELRUN ' "$out/harness.log" | tail -n 6 | cut -c1-300
if [ "$provider" = celeris ]; then
  docker logs "$(plain ps -q control)" 2>&1 | grep -F 'msg="celeris call"' > "$out/control-provider.log" || true
fi
python3 "$root/tools/modelrun/report.py" "$out" || status=$?
exit "$status"
