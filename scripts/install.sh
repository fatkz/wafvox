#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
settings="${INSTALL_ENV:-$root/.local/install/install.env}"
example="$root/deploy/compose/install.env.example"
state=$(dirname -- "$settings")
pki="$state/pki"
placeholder="https://origin.invalid"
project=""
joindir=""

step() { printf '==> %s\n' "$1"; }
die() { printf 'install: %s\n' "$1" >&2; exit 1; }

setting() {
  value=$(grep -E "^$1=" "$settings" 2>/dev/null | tail -n 1 | cut -d= -f2-)
  printf '%s' "${value:-$2}"
}

store() {
  ( umask 077; { grep -v -E "^$1=" "$settings" || true; printf '%s=%s\n' "$1" "$2"; } > "$settings.new" )
  mv "$settings.new" "$settings"
  chmod 600 "$settings"
}

create() {
  if [ ! -f "$settings" ]; then
    mkdir -p "$state"
    ( umask 077; cp "$example" "$settings" )
    chmod 600 "$settings"
    step "Created the settings file $settings with mode 0600"
  fi
}

load() {
  [ -f "$settings" ] || die "there is no settings file at $settings; run make install first"
  project=$(setting COMPOSE_PROJECT_NAME wafvox)
  case "$project" in *[!a-z0-9_-]*|[!a-z0-9]*) die "COMPOSE_PROJECT_NAME in $settings must consist of lower-case letters, digits, hyphen and underscore and start with a letter or digit" ;; esac
  demo=$(grep -E '^COMPOSE_PROJECT_NAME=' "$root/.env" 2>/dev/null | tail -n 1 | cut -d= -f2-)
  demo="${demo:-wafdemo}"
  [ "$project" != "$demo" ] || die "COMPOSE_PROJECT_NAME in $settings is $project, the project of the demo installation; choose another name"
  case "$project" in wafdemo|waftools) die "COMPOSE_PROJECT_NAME in $settings is $project, a name the demo and the development tools use; choose another name" ;; esac
  joindir=$(setting JOIN_TOKEN_DIR ./.local/install/join)
  case "$joindir" in /*) ;; *) joindir="$root/${joindir#./}" ;; esac
  origin=$(setting ORIGIN_URL "")
  if [ -z "${ORIGIN_URL:-}" ] && [ -z "$origin" ]; then
    ORIGIN_URL="$placeholder"
    export ORIGIN_URL
  fi
}

compose() {
  docker compose --project-name "$project" --project-directory "$root" --env-file "$root/deploy/versions.env" --env-file "$settings" -f "$root/deploy/compose/control.yml" -f "$root/deploy/compose/agent.yml" -f "$root/deploy/compose/install.yml" "$@"
}

link() {
  compose run --rm -T --no-deps control setup-link
}

confirm() {
  if [ "$#" -ne 1 ] || [ -z "$1" ]; then
    printf 'usage: sh scripts/install.sh confirm <hostname>\n' >&2
    exit 2
  fi
  load
  compose run --rm -T --no-deps control confirm-site "$1"
}

up() {
  sh "$root/scripts/preflight.sh"
  create
  load
  if [ "${INSTALL_BUILD:-1}" != 0 ]; then
    step "Building images"
    compose --profile setup build --quiet
  fi
  step "Preparing secrets and certificates"
  compose --profile setup run --rm -T setup generate
  mkdir -p "$pki"
  compose --profile setup run --rm -T setup export-ca > "$pki/ca.crt.new"
  mv "$pki/ca.crt.new" "$pki/ca.crt"
  chmod 644 "$pki/ca.crt"
  step "Starting data services"
  compose up -d --wait --quiet-pull postgres redis
  step "Applying database migrations"
  compose --profile setup run --rm -T migrate
  step "Starting the control plane, the worker and the panel"
  compose up -d --wait --quiet-pull control worker web
  step "Services are healthy"
  panel=$(setting PANEL_PUBLIC_URL https://localhost:7442)
  control=$(setting CONTROL_PUBLIC_URL https://localhost:7443)
  printf '\n'
  printf 'Panel             %s/login\n' "$panel"
  printf 'Control plane     %s/healthz\n' "$control"
  printf 'Compose project   %s\n' "$project"
  printf 'Settings          %s\n' "$settings"
  printf 'Local root certificate %s\n' "$pki/ca.crt"
  printf 'The certificate trust step is described in docs/installation.md; the system trust store is never changed automatically.\n'
  printf 'This installation starts empty: no site, no agent and no sample application.\n'
  printf '\n'
  first=$(link)
  case "$first" in
    *token=*) step "Next step: open the setup link below in your browser to create the organization and the first administrator; the panel then asks for your application and where the firewall sits" ;;
  esac
  printf '%s\n' "$first"
  printf '\n'
  printf 'Confirm a host name without a public DNS record:       make install-confirm HOST=<host name>\n'
  printf 'Start the agents when the panel shows the join token:  make install-agent\n'
  printf 'Stop the installation and keep its data:               make install-stop\n'
}

read_token() {
  raw=""
  if [ -t 0 ]; then
    printf 'Paste the join token and press Enter (it is not shown): ' >&2
    saved=$(stty -g)
    trap 'stty "$saved"' INT TERM
    stty -echo
    IFS= read -r raw || true
    stty "$saved"
    trap - INT TERM
    printf '\n' >&2
  else
    IFS= read -r raw || true
  fi
  printf '%s' "$raw" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
}

token() {
  load
  value=$(read_token)
  printf '%s\n' "$value" | grep -Eq '^wafj_[0-9a-f]{16}_[0-9a-f]{64}$' || die "the text is not a join token; create one in the panel under Connect a site and paste it unchanged"
  mkdir -p "$joindir"
  chmod 755 "$joindir"
  ( umask 022; printf '%s\n' "$value" > "$joindir/token" )
  chmod 644 "$joindir/token"
  step "Stored the join token in $joindir/token"
}

origin_valid() {
  case "$1" in
    https://?*) rest="${1#https://}" ;;
    http://?*) rest="${1#http://}" ;;
    *) return 1 ;;
  esac
  case "$rest" in
    *[!]A-Za-z0-9.:_[-]*) return 1 ;;
  esac
  return 0
}

model_settings() {
  mode="${MODEL_DECISION:-}"
  [ -n "$mode" ] || mode=$(setting MODEL_DECISION enforce)
  case "$mode" in
    off|observe|enforce) ;;
    *) die "MODEL_DECISION must be off, observe or enforce, for example MODEL_DECISION=observe make install-agent" ;;
  esac
  fields="${MODEL_DECISION_FIELDS:-}"
  [ -n "$fields" ] || fields=$(setting MODEL_DECISION_FIELDS all)
  case "$fields" in
    all|offered) ;;
    *) die "MODEL_DECISION_FIELDS must be all or offered, for example MODEL_DECISION_FIELDS=offered make install-agent" ;;
  esac
  threshold="${MODEL_DECISION_THRESHOLD:-}"
  [ -n "$threshold" ] || threshold=$(setting MODEL_DECISION_THRESHOLD 0.80)
  wrong="MODEL_DECISION_THRESHOLD must be a decimal from 0.50 to 0.99, for example MODEL_DECISION_THRESHOLD=0.85 make install-agent"
  case "$threshold" in
    0.[0-9]|0.[0-9][0-9]|0.[0-9][0-9][0-9]|0.[0-9][0-9][0-9][0-9]) ;;
    *) die "$wrong" ;;
  esac
  fraction=$(printf '%s000' "${threshold#0.}" | cut -c1-4)
  [ "$fraction" -ge 5000 ] && [ "$fraction" -le 9900 ] || die "$wrong"
}

agent() {
  load
  [ -s "$joindir/token" ] || die "there is no join token in $joindir/token; create one in the panel under Connect a site and store it with: sh scripts/install.sh token"
  wanted="${ORIGIN_URL:-}"
  [ "$wanted" != "$placeholder" ] || wanted=""
  [ -n "$wanted" ] || wanted=$(setting ORIGIN_URL "")
  origin_valid "$wanted" || die "ORIGIN_URL must be the address of your application without a path, for example ORIGIN_URL=https://app.internal:8443 make install-agent, or ORIGIN_TRUST=plain ORIGIN_URL=http://10.0.4.7:8080 make install-agent"
  trust="${ORIGIN_TRUST:-}"
  [ -n "$trust" ] || trust=$(setting ORIGIN_TRUST installation)
  case "$trust" in
    installation|system|ca|plain) ;;
    *) die "ORIGIN_TRUST must be installation, system, ca or plain" ;;
  esac
  case "$wanted" in
    http://*) [ "$trust" = plain ] || die "ORIGIN_URL is an http address; forwarding without TLS has to be chosen with ORIGIN_TRUST=plain and works only towards a private address" ;;
    *) [ "$trust" != plain ] || die "ORIGIN_TRUST=plain needs an http:// address in ORIGIN_URL; for an https application choose ORIGIN_TRUST=installation, system or ca" ;;
  esac
  name="${ORIGIN_SERVER_NAME:-}"
  case "$name" in *[!A-Za-z0-9.-]*) die "ORIGIN_SERVER_NAME must be the host name in the certificate of your application" ;; esac
  [ "$trust" != plain ] || [ -z "$name" ] || die "ORIGIN_SERVER_NAME has no meaning with ORIGIN_TRUST=plain, remove it"
  authority="${ORIGIN_CA_FILE:-}"
  cadir=$(setting ORIGIN_CA_DIR ./.local/install/origin-ca)
  case "$cadir" in /*) ;; *) cadir="$root/${cadir#./}" ;; esac
  capath=""
  if [ "$trust" = ca ]; then
    capath=/run/origin-ca/ca.crt
    if [ -n "$authority" ]; then
      grep -q -- '-----BEGIN CERTIFICATE-----' "$authority" 2>/dev/null || die "ORIGIN_CA_FILE must be a readable PEM file with the certificate of the authority that issued the certificate of your application"
    else
      [ -s "$cadir/ca.crt" ] || die "ORIGIN_TRUST=ca needs ORIGIN_CA_FILE, the PEM file of the authority that issued the certificate of your application"
    fi
  else
    [ -z "$authority" ] || die "ORIGIN_CA_FILE is set, which needs ORIGIN_TRUST=ca"
  fi
  model_settings
  mkdir -p "$cadir"
  chmod 755 "$cadir"
  if [ -n "$authority" ]; then
    ( umask 022; cat "$authority" > "$cadir/ca.crt" )
    chmod 644 "$cadir/ca.crt"
  fi
  [ "$wanted" = "$(setting ORIGIN_URL "")" ] || store ORIGIN_URL "$wanted"
  [ "$trust" = "$(setting ORIGIN_TRUST installation)" ] || store ORIGIN_TRUST "$trust"
  [ "$capath" = "$(setting ORIGIN_CA_PATH "")" ] || store ORIGIN_CA_PATH "$capath"
  [ -z "$name" ] || store ORIGIN_SERVER_NAME "$name"
  [ "$trust" != plain ] || [ -z "$(setting ORIGIN_SERVER_NAME "")" ] || store ORIGIN_SERVER_NAME ""
  [ "$mode" = "$(setting MODEL_DECISION enforce)" ] || store MODEL_DECISION "$mode"
  [ "$threshold" = "$(setting MODEL_DECISION_THRESHOLD 0.80)" ] || store MODEL_DECISION_THRESHOLD "$threshold"
  [ "$fields" = "$(setting MODEL_DECISION_FIELDS all)" ] || store MODEL_DECISION_FIELDS "$fields"
  ORIGIN_URL="$wanted"
  ORIGIN_TRUST="$trust"
  ORIGIN_CA_PATH="$capath"
  ORIGIN_SERVER_NAME=$(setting ORIGIN_SERVER_NAME "")
  MODEL_DECISION="$mode"
  MODEL_DECISION_THRESHOLD="$threshold"
  MODEL_DECISION_FIELDS="$fields"
  export ORIGIN_URL ORIGIN_TRUST ORIGIN_CA_PATH ORIGIN_SERVER_NAME MODEL_DECISION MODEL_DECISION_THRESHOLD MODEL_DECISION_FIELDS
  if [ "${INSTALL_BUILD:-1}" != 0 ]; then
    step "Building the agent image"
    compose build --quiet agent
  fi
  step "Starting two agents and the NGINX entry in front of $wanted"
  compose stop nginx
  compose up -d --wait --quiet-pull agent agent2 nginx
  step "Agents are running; they join with the token and appear in the panel under Connect a site"
  address=$(setting PUBLISH_ADDRESS 127.0.0.1)
  [ "$address" != 127.0.0.1 ] || address=localhost
  entry=$(setting ENTRY_PUBLISH_ADDRESS 127.0.0.1)
  printf '\n'
  printf 'Agent at the edge  https://%s:%s\n' "$address" "$(setting GATEWAY_PORT 7445)"
  printf 'NGINX entry        https://%s:%s\n' "$address" "$(setting ENTRY_PORT 7444)"
  printf 'For your own entry %s:%s and %s:%s (mutual TLS, files from: sh scripts/install.sh entry-files nginx)\n' "$entry" "$(setting AGENT_PROXY_PORT 7448)" "$entry" "$(setting AGENT2_PROXY_PORT 7449)"
  printf 'Application        %s (trust: %s)\n' "$wanted" "$trust"
  if [ "$mode" = off ]; then
    printf 'Model decision     off\n'
  else
    printf 'Model decision     %s, threshold %s, fields %s\n' "$mode" "$threshold" "$fields"
  fi
  printf 'The join token file can be deleted once both agents are listed in the panel: %s\n' "$joindir/token"
}

secret_file() {
  compose run --rm --no-deps -T --user "$1" -v "${project}_secrets:/installation-secrets:ro" --entrypoint cat nginx "/installation-secrets/$2" > "$3" || die "the file $2 could not be read from the installation; run make install first"
  grep -q -- '-----BEGIN' "$3" || die "the file $2 of the installation is empty or not PEM"
}

entry_files() {
  load
  kind="${1:-}"
  case "$kind" in
    nginx|apache) ;;
    *) die "usage: sh scripts/install.sh entry-files nginx|apache [directory]" ;;
  esac
  target="${2:-}"
  if [ -z "$target" ]; then
    [ -n "${HOME:-}" ] || die "HOME is not set; name the directory for the files: sh scripts/install.sh entry-files $kind /path/to/directory"
    mkdir -p "$HOME/waf-entry"
    chmod 700 "$HOME/waf-entry"
    target="$HOME/waf-entry/$kind"
  fi
  case "$target" in /*) ;; *) die "name the directory for the files with its full path, for example sh scripts/install.sh entry-files $kind /srv/waf-entry" ;; esac
  parent=$(dirname -- "$target")
  [ -d "$parent" ] || die "the directory $parent does not exist; create it or name another directory for the files"
  checkout=$(pwd -P)
  inside=$(CDPATH= cd -- "$parent" && pwd -P)
  case "$inside/" in
    "$checkout"/*) die "the files hold a private key and are written outside the checkout; name a directory outside $checkout" ;;
  esac
  mkdir -p "$target"
  chmod 700 "$target"
  (
    umask 077
    if [ "$kind" = nginx ]; then
      secret_file 101:101 nginx/upstream/tls.crt "$target/client.crt"
      secret_file 101:101 nginx/upstream/tls.key "$target/client.key"
      secret_file 101:101 nginx/upstream/agents-ca.crt "$target/agents-ca.crt"
    else
      secret_file 82:82 apache/upstream/client.pem "$target/client.pem"
      secret_file 82:82 apache/upstream/agents-ca.crt "$target/agents-ca.crt"
    fi
  )
  step "Wrote the files your $kind needs to reach the agents into $target (directory 0700, files 0600)"
  printf 'Copy them to the directory the configuration draft names, by default /etc/waf/entry, then delete this copy:\n'
  printf '  sudo install -d -m 0700 /etc/waf/entry\n'
  printf '  sudo install -m 0600 %s/* /etc/waf/entry/\n' "$target"
  printf '  rm -r %s\n' "$target"
  printf 'The agents answer your entry on %s:%s and %s:%s with the certificate name agent.\n' "$(setting ENTRY_PUBLISH_ADDRESS 127.0.0.1)" "$(setting AGENT_PROXY_PORT 7448)" "$(setting ENTRY_PUBLISH_ADDRESS 127.0.0.1)" "$(setting AGENT2_PROXY_PORT 7449)"
}

mail() {
  load
  rows=$(compose exec -T --user postgres postgres psql --no-password -v ON_ERROR_STOP=1 -U postgres -d waf -q -At <<'SQL'
BEGIN TRANSACTION READ ONLY;
SELECT to_char(m.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') || ' UTC  ' || m.kind || '  ' || m.recipient || '  ' || m.state || E'\n' || coalesce((SELECT string_agg('  ' || l.link[1], E'\n') FROM regexp_matches(m.body, 'https?://[^[:space:]]+', 'g') AS l (link)), '  no link') || E'\n'
FROM waf.mailbox m ORDER BY m.id DESC LIMIT 10;
COMMIT;
SQL
  ) || die "the messages could not be read from the database of the installation; start it with make install"
  printf 'Every message is kept in the database. Without a mail server under Settings, Mail, the installation sends no e-mail. Newest first, at most 10:\n\n'
  if [ -z "$rows" ]; then
    printf 'No messages.\n'
  else
    printf '%s\n' "$rows"
  fi
}

stop() {
  load
  compose --profile setup down --remove-orphans
  step "Services stopped, persistent data kept"
}

remove() {
  load
  printf 'This deletes the installation %s with its secrets, certificates, database, agent identities and worker vault.\n' "$project" >&2
  printf 'Type the project name to continue: ' >&2
  answer=""
  IFS= read -r answer || true
  [ "$answer" = "$project" ] || die "the project name was not entered, nothing was removed"
  compose --profile setup down --volumes --remove-orphans
  step "Installation $project removed; $settings and $state are left for you to delete"
}

case "${1:-}" in
  up) up ;;
  env) create; printf 'Settings          %s\n' "$settings" ;;
  agent) agent ;;
  token) token ;;
  entry-files) entry_files "${2:-}" "${3:-}" ;;
  admin) load; link ;;
  confirm) shift; confirm "$@" ;;
  status) load; compose ps ;;
  mail) mail ;;
  stop) stop ;;
  remove) remove ;;
  config) shift; load; compose config "$@" ;;
  *) printf 'usage: install.sh up|env|agent|token|entry-files|admin|confirm|status|mail|stop|remove|config\n'; exit 2 ;;
esac
