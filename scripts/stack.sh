#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
compose() { sh "$root/scripts/compose.sh" "$@"; }
step() { printf '==> %s\n' "$1"; }

prepare() {
  sh "$root/scripts/preflight.sh"
  if [ ! -f "$root/.env" ]; then
    cp "$root/.env.example" "$root/.env"
    chmod 600 "$root/.env"
  fi
}

build() {
  step "Building images"
  compose --profile setup build --quiet
}

up() {
  prepare
  build
  step "Preparing local secrets and certificates"
  compose --profile setup run --rm -T setup generate
  mkdir -p "$root/.local/pki"
  compose --profile setup run --rm -T setup export-ca > "$root/.local/pki/ca.crt.new"
  mv "$root/.local/pki/ca.crt.new" "$root/.local/pki/ca.crt"
  chmod 644 "$root/.local/pki/ca.crt"
  step "Starting data services"
  compose up -d --wait --quiet-pull postgres redis
  step "Applying database migrations"
  compose --profile setup run --rm -T migrate
  step "Preparing the scratch database of the store tests"
  compose exec -T postgres sh -c "psql -U postgres -d postgres -Atc \"SELECT 1 FROM pg_database WHERE datname = 'wafscratch'\" | grep -q 1 || createdb -U postgres wafscratch"
  compose --profile setup run --rm -T -e PGDATABASE=wafscratch migrate
  step "Preparing the module cache of the local test helpers"
  compose run --rm -T --no-deps --quiet-pull tester go mod download
  step "Starting services"
  compose up -d --wait --quiet-pull --remove-orphans
  step "Services are healthy"
}

down() {
  compose --profile setup down --remove-orphans
  step "Services stopped, persistent data kept"
}

port() {
  value=$(grep -E "^$1=" "$root/.env" 2>/dev/null | tail -n 1 | cut -d= -f2-)
  printf '%s' "${value:-$2}"
}

demo() {
  up
  sh "$root/scripts/smoke.sh"
  printf '\n'
  printf 'Protected shop    https://localhost:%s/search?q=book\n' "$(port GATEWAY_PORT 9443)"
  printf 'NGINX entry       https://localhost:%s/search?q=book\n' "$(port NGINX_PORT 9444)"
  printf 'Apache entry      https://localhost:%s/search?q=book\n' "$(port APACHE_PORT 9445)"
  printf 'Server adapter    https://localhost:%s/search?q=book\n' "$(port ADAPTER_PORT 9446)"
  printf 'Control plane     https://localhost:%s/healthz\n' "$(port CONTROL_PORT 8443)"
  printf 'Landing page      https://localhost:%s/\n' "$(port WEB_PORT 8442)"
  printf 'Panel             https://localhost:%s/login\n' "$(port WEB_PORT 8442)"
  printf 'Local root certificate %s\n' "$root/.local/pki/ca.crt"
  printf 'The certificate trust step is described in docs/installation.md; the system trust store is never changed automatically.\n'
  printf '\n'
  setup=$(compose run --rm -T --no-deps control setup-link)
  case "$setup" in
    *token=*) step "Next step: open the setup link below in your browser to create the organization and the first administrator" ;;
  esac
  printf '%s\n' "$setup"
}

case "${1:-}" in
  up) up ;;
  demo) demo ;;
  build) prepare; build ;;
  down) down ;;
  ps) compose ps ;;
  admin) compose run --rm -T --no-deps control setup-link ;;
  *) printf 'usage: stack.sh up|demo|build|down|ps|admin\n'; exit 2 ;;
esac
