#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
umask 077

marker=INFRA-ERROR
released=b00c464
step() { printf '==> %s\n' "$1"; }
note() { printf '    %s\n' "$1"; }
die() { printf 'drill error: %s\n' "$1" >&2; exit 1; }
infra() { printf 'drill error: %s %s\n' "$marker" "$1" >&2; exit 3; }

usage() {
  printf 'usage: drill.sh plan|park|clean|old|upgrade|rollback|remove|restore|all|status\n'
  printf '  plan      print the settings; changes nothing and does not call docker\n'
  printf '  park      estimate the disk need and refuse when it is not free; then stop the development installation, volumes kept\n'
  printf '  clean     fresh copy of the target version, empty volumes, full demo, smoke check, all four entries\n'
  printf '  old       fresh copy of the starting version, empty volumes, full demo, user data created through the API\n'
  printf '  upgrade   switch that installation to the target version with scripts/upgrade.sh and verify data, roles and new features\n'
  printf '  rollback  switch it back with the rollback script of the rollback point and verify the result\n'
  printf '  remove    remove the temporary installation: containers, networks, volumes, its images, its working copies\n'
  printf '  restore   check that the development images are unchanged and start the development installation if park stopped it\n'
  printf '  all       park, clean, remove, old, upgrade, rollback, remove, restore; remove and restore also run after a failure\n'
  printf 'settings (environment):\n'
  printf '  DRILL_TARGET            tree (default: the files git knows in this working tree) or a commit\n'
  printf '  DRILL_FROM              commit of the starting version, default %s (Stage 11, last migration 0008)\n' "$released"
  printf '  DRILL_PROJECT           Compose project name of the temporary installation, default wafdrill\n'
  printf '  DRILL_DIR               directory of the temporary installation, default .local/drill\n'
  printf '  DRILL_PORT_OFFSET       added to the default host ports, default 10000\n'
  printf '  DRILL_NET               first two octets of the fixed subnets, default 172.31 (the product defaults)\n'
  printf '  DRILL_PARK              1 (default) stops the development installation first; 0 needs another DRILL_NET\n'
  printf '  DRILL_DISK_RESERVE_MB   free space that must remain beyond the estimate, default 2048\n'
  printf '  DRILL_DISK_ASSUME_MB    use this figure for images and volumes instead of the estimate, when the estimate is known to be too high\n'
  printf '  DRILL_DOCKER_DISK       shared (default): the Docker storage grows on the disk of this host; separate: it does not\n'
  exit 2
}

main_project=$(sed -n 's/^name: //p' "$root/docker-compose.yml" | head -n 1)
project=${DRILL_PROJECT:-wafdrill}
base=${DRILL_DIR:-$root/.local/drill}
offset=${DRILL_PORT_OFFSET:-10000}
net=${DRILL_NET:-172.31}
park=${DRILL_PARK:-1}
target=${DRILL_TARGET:-tree}
reserve=${DRILL_DISK_RESERVE_MB:-2048}
storage=${DRILL_DOCKER_DISK:-shared}
assume=${DRILL_DISK_ASSUME_MB:-0}
self="$root/scripts/drill.sh"
tool="$root/tests/stage17/drill/drilltool.py"
reports="$root/reports/drill"

case "$project" in ""|*[!a-z0-9_-]*|[!a-z0-9]*) die "DRILL_PROJECT must consist of lower-case letters, digits, hyphen and underscore" ;; esac
[ "$project" != "$main_project" ] || die "the drill never works on the development project $main_project; choose another DRILL_PROJECT"
[ "$project" != waftools ] || die "the drill never works on the tools project; choose another DRILL_PROJECT"
case "$project" in waf|waf-*) die "DRILL_PROJECT $project would give the drill images the names of the development images; choose another one" ;; esac
case "$offset" in ""|*[!0-9]*) die "DRILL_PORT_OFFSET must be a number" ;; esac
[ "$offset" -ge 1000 ] && [ "$offset" -le 50000 ] || die "DRILL_PORT_OFFSET must be between 1000 and 50000"
case "$net" in [0-9]*.[0-9]*) ;; *) die "DRILL_NET must look like 172.30" ;; esac
case "$net" in *.*.*|*[!0-9.]*) die "DRILL_NET must look like 172.30" ;; esac
case "$park" in 0|1) ;; *) die "DRILL_PARK must be 0 or 1" ;; esac
case "$reserve" in ""|*[!0-9]*) die "DRILL_DISK_RESERVE_MB must be a number" ;; esac
case "$assume" in ""|*[!0-9]*) die "DRILL_DISK_ASSUME_MB must be a number" ;; esac
case "$storage" in shared|separate) ;; *) die "DRILL_DOCKER_DISK must be shared or separate" ;; esac
case "$base" in /*) ;; *) base="$root/$base" ;; esac
case "$base" in "$root"|"$root/"|/|"$root/.local"|"$root/.local/") die "DRILL_DIR must be a directory of its own" ;; esac

control_port=$((8443 + offset))
web_port=$((8442 + offset))
gateway_port=$((9443 + offset))
nginx_port=$((9444 + offset))
apache_port=$((9445 + offset))
adapter_port=$((9446 + offset))
feed_port=$((9447 + offset))
state="$base/state"
logs="$base/logs"
trees="$base/trees"
install="$base/install"
own="local/$project-"
member=drill-member@example.com

settings="COMPOSE_PROJECT_NAME CONTROL_PORT GATEWAY_PORT NGINX_PORT APACHE_PORT ADAPTER_PORT WEB_PORT FEED_PORT CELERIS_API_KEY CONTROL_AI_MONTHLY_CAP_USD PANEL_SUBNET MESH_SUBNET MESH_DYNAMIC_RANGE CDN_SUBNET HOOKS_SUBNET MODEL_SUBNET SIM_SUBNET AGENT_MESH_ADDRESS AGENT2_MESH_ADDRESS LAB_MESH_ADDRESS AGENT_POOL_ADDRESS AGENT2_POOL_ADDRESS"

inside() {
  (
    cd "$install"
    for name in $settings PRODUCT_NAME WAF_VERSION WORKER_EGRESS_ALLOW WORKER_LIVE_WRITES WORKER_FEED_URL CONTROL_AI_WORKERS; do
      unset "$name" 2>/dev/null || true
    done
    COMPOSE_PROJECT_NAME=$project
    CELERIS_API_KEY=
    export COMPOSE_PROJECT_NAME CELERIS_API_KEY
    "$@"
  )
}

write_settings() {
  pattern=$(printf '%s' "$settings" | tr ' ' '|')
  {
    grep -v -E "^($pattern)=" "$install/.env.example" || true
    printf 'COMPOSE_PROJECT_NAME=%s\n' "$project"
    printf 'CONTROL_PORT=%s\n' "$control_port"
    printf 'WEB_PORT=%s\n' "$web_port"
    printf 'GATEWAY_PORT=%s\n' "$gateway_port"
    printf 'NGINX_PORT=%s\n' "$nginx_port"
    printf 'APACHE_PORT=%s\n' "$apache_port"
    printf 'ADAPTER_PORT=%s\n' "$adapter_port"
    printf 'FEED_PORT=%s\n' "$feed_port"
    printf 'CELERIS_API_KEY=\n'
    printf 'CONTROL_AI_MONTHLY_CAP_USD=0\n'
    if [ "$net" != 172.31 ]; then
      printf 'PANEL_SUBNET=%s.248.0/28\n' "$net"
      printf 'MESH_SUBNET=%s.251.0/24\n' "$net"
      printf 'MESH_DYNAMIC_RANGE=%s.251.128/25\n' "$net"
      printf 'CDN_SUBNET=%s.250.0/24\n' "$net"
      printf 'HOOKS_SUBNET=%s.246.0/28\n' "$net"
      printf 'MODEL_SUBNET=%s.247.0/28\n' "$net"
      printf 'SIM_SUBNET=%s.249.0/24\n' "$net"
      printf 'AGENT_MESH_ADDRESS=%s.251.11\n' "$net"
      printf 'AGENT2_MESH_ADDRESS=%s.251.12\n' "$net"
      printf 'LAB_MESH_ADDRESS=%s.251.13\n' "$net"
      printf 'AGENT_POOL_ADDRESS=%s.251.11\n' "$net"
      printf 'AGENT2_POOL_ADDRESS=%s.251.12\n' "$net"
    fi
  } > "$install/.env.new"
  mv "$install/.env.new" "$install/.env"
  chmod 600 "$install/.env"
}

labelled() { docker "$1" ls -q --filter "label=com.docker.compose.project=$2" 2>/dev/null | head -n 50; }
members() { docker ps -aq --filter "label=com.docker.compose.project=$1" 2>/dev/null | head -n 200; }
own_images() { docker image ls --format '{{.Repository}}:{{.Tag}}' --filter "reference=$own*" 2>/dev/null | LC_ALL=C sort -u; }
development_images() { docker image ls --no-trunc --format '{{.Repository}}:{{.Tag}} {{.ID}}' --filter 'reference=local/waf-*' 2>/dev/null | LC_ALL=C sort -u; }

tools() {
  for name in docker git python3 gpg tar; do
    command -v "$name" >/dev/null 2>&1 || infra "the $name command is required for the drill and was not found"
  done
  docker version --format '{{.Server.Version}}' >/dev/null 2>&1 || infra "the Docker Engine cannot be reached"
  git -C "$root" rev-parse HEAD >/dev/null 2>&1 || infra "$root is not a git working tree with a commit; the drill copies committed versions"
  [ -f "$tool" ] || die "the helper $tool is missing"
}

head_commit() { git -C "$root" rev-parse HEAD; }
changed() { git -C "$root" status --porcelain 2>/dev/null | wc -l | tr -d ' '; }

from_commit() {
  wanted=${DRILL_FROM:-$released}
  git -C "$root" rev-parse --verify --quiet "${wanted}^{commit}" || infra "the starting version $wanted is not a commit of this repository. The default is the Stage 11 release $released; fetch the full history or set DRILL_FROM"
}

target_label() {
  if [ "$target" = tree ]; then
    printf 'tree at %s with %s changed or new files' "$(head_commit)" "$(changed)"
  else
    git -C "$root" rev-parse --verify --quiet "${target}^{commit}" || infra "DRILL_TARGET=$target is not a commit of this repository"
  fi
}

materialise() {
  rm -rf "$2"
  mkdir -p "$2"
  if [ "$1" = tree ]; then
    python3 "$tool" snapshot --source "$root" --target "$2" >/dev/null
  else
    python3 "$tool" archive --source "$root" --revision "$1" --target "$2" >/dev/null
  fi
  [ -f "$2/docker-compose.yml" ] && [ -f "$2/scripts/stack.sh" ] || die "the copy of $1 holds no docker-compose.yml and scripts/stack.sh; it cannot be installed"
  for file in "$2/docker-compose.yml" "$2/deploy/compose/test.yml"; do
    [ -f "$file" ] || continue
    sed "s#\(image:[[:space:]]*\)local/waf-#\1$own#" "$file" > "$file.renamed"
    mv "$file.renamed" "$file"
  done
  grep -q "image:[[:space:]]*$own" "$2/docker-compose.yml" || die "the copy of $1 names no image that could be given a drill-only name"
}

switch_to() {
  [ -d "$trees/$1" ] || die "the copy of the $1 version is missing; run the old step first"
  for entry in "$install"/* "$install"/.[!.]*; do
    [ -e "$entry" ] || continue
    case "$(basename "$entry")" in .env|.local) continue ;; esac
    rm -rf "$entry"
  done
  (cd "$trees/$1" && COPYFILE_DISABLE=1 tar -cf - .) | (cd "$install" && tar -xf -)
}

redacted() { sed -E 's/token=[A-Za-z0-9_%.~-]+/token=[redacted]/g' "$1"; }

shown() {
  printf 'last lines of %s\n' "$1" >&2
  redacted "$1" | tail -n 40 >&2
}

disk() {
  mkdir -p "$state" "$reports"
  helper=$(sed -n 's/^POSTGRES_IMAGE=//p' "$root/deploy/versions.env" | head -n 1)
  [ -n "$helper" ] || infra "POSTGRES_IMAGE is missing in deploy/versions.env"
  images=0
  for id in $(docker image ls -q --no-trunc --filter 'reference=local/waf-*' 2>/dev/null | LC_ALL=C sort -u); do
    bytes=$(docker image inspect -f '{{.Size}}' "$id" 2>/dev/null || printf '0')
    case "$bytes" in ""|*[!0-9]*) bytes=0 ;; esac
    images=$((images + bytes))
  done
  docker system df -v --format '{{json .}}' > "$state/docker-df.json" 2>/dev/null || : > "$state/docker-df.json"
  docker_free=$(docker run --rm --network none "$helper" df -Pk / 2>/dev/null | awk 'NR == 2 { print $4 }')
  case "$docker_free" in ""|*[!0-9]*) infra "the free space of the Docker storage could not be read" ;; esac
  mkdir -p "$base"
  host_free=$(df -Pk "$base" | awk 'NR == 2 { print $4 }')
  case "$host_free" in ""|*[!0-9]*) infra "the free space under $base could not be read" ;; esac
  python3 "$tool" disk --source "$root" --project "$main_project" --df "$state/docker-df.json" --images-bytes "$images" --docker-free-kb "$docker_free" --host-free-kb "$host_free" --reserve-mb "$reserve" --shared "$([ "$storage" = shared ] && printf 1 || printf 0)" --assume-mb "$assume" --save "$reports/disk.json"
  rm -f "$state/docker-df.json"
}

free() {
  [ -z "$(members "$project")$(labelled volume "$project")$(labelled network "$project")$(own_images)" ] || infra "containers, volumes, networks or images of project $project are left from an earlier drill; run sh scripts/drill.sh remove first"
  python3 "$tool" ports "$control_port" "$web_port" "$gateway_port" "$nginx_port" "$apache_port" "$adapter_port" "$feed_port"
  if [ "$net" = 172.31 ] && [ -n "$(labelled network "$main_project")" ]; then
    infra "the networks of the development project $main_project still exist and use the same subnets; run sh scripts/drill.sh park first or set DRILL_NET"
  fi
  disk
}

guard() {
  inside sh scripts/compose.sh --profile setup --profile test config --images > "$state/rendered-images" 2> "$logs/config.log" || { shown "$logs/config.log"; die "the Compose configuration of the temporary installation could not be rendered"; }
  if grep -q '^local/waf-' "$state/rendered-images"; then
    die "the temporary installation would build or use a development image name ($(grep '^local/waf-' "$state/rendered-images" | head -n 1)); nothing was built"
  fi
  grep -q "^$own" "$state/rendered-images" || die "the temporary installation renders no image under $own"
  rm -f "$state/rendered-images"
}

query() {
  inside sh scripts/compose.sh exec -T --user postgres postgres psql --no-password -v ON_ERROR_STOP=1 -U postgres -d waf -At -F ' ' -c "$1" | tr -d '\r'
}

listing() {
  query 'SELECT version, name, checksum FROM waf.schema_migrations ORDER BY version' > "$1"
  [ -s "$1" ] || die "the applied migrations could not be read from the temporary installation"
}

roles() {
  query "SELECT 'memberships', role, count(*) FROM waf.memberships GROUP BY role UNION ALL SELECT 'invitations', role, count(*) FROM waf.invitations GROUP BY role UNION ALL SELECT 'platform_staff', role, count(*) FROM waf.platform_staff GROUP BY role ORDER BY 1, 2" > "$1"
  [ -s "$1" ] || die "the role counts could not be read from the temporary installation"
}

demo() {
  step "Running the full demo of project $project in $install"
  if ! inside sh scripts/stack.sh demo > "$logs/$1-demo.raw" 2>&1; then
    redacted "$logs/$1-demo.raw" > "$logs/$1-demo.log"
    rm -f "$logs/$1-demo.raw"
    shown "$logs/$1-demo.log"
    die "the demo of the $1 installation failed"
  fi
  redacted "$logs/$1-demo.raw" > "$logs/$1-demo.log"
  note "output in $logs/$1-demo.log"
}

probe_start() {
  rm -f "$state/probe-$1.stop" "$state/probe-$1.jsonl"
  trap ": > '$state/probe-$1.stop'" EXIT
  trap 'exit 1' HUP INT TERM
  python3 "$tool" probe --authority "$install/.local/pki/ca.crt" --out "$state/probe-$1.jsonl" --stop "$state/probe-$1.stop" --control-port "$control_port" --gateway-port "$gateway_port" --nginx-port "$nginx_port" &
  probe=$!
}

probe_stop() {
  : > "$state/probe-$1.stop"
  wait "$probe" 2>/dev/null || true
}

unchanged() {
  [ -f "$state/development-images" ] || { note "the development images were not recorded by a park step, nothing to compare"; return 0; }
  development_images > "$state/development-images.now"
  if ! cmp -s "$state/development-images" "$state/development-images.now"; then
    diff "$state/development-images" "$state/development-images.now" >&2 || true
    die "the development images changed while the drill ran; the names and identifiers before and now are shown above"
  fi
  rm -f "$state/development-images.now"
  note "the development images are unchanged: $(wc -l < "$state/development-images" | tr -d ' ') names point at the same identifiers as before the drill"
}

do_plan() {
  printf 'Temporary installation\n'
  printf '  project            %s\n' "$project"
  printf '  directory          %s\n' "$base"
  printf '  image names        %s*, never local/waf-*\n' "$own"
  printf '  control plane      https://localhost:%s\n' "$control_port"
  printf '  panel              https://localhost:%s\n' "$web_port"
  printf '  agent, nginx, apache, adapter  %s %s %s %s\n' "$gateway_port" "$nginx_port" "$apache_port" "$adapter_port"
  printf '  feed               %s\n' "$feed_port"
  printf '  fixed subnets      %s.246-251\n' "$net"
  printf '  target version     %s\n' "$target"
  if [ -n "${DRILL_FROM:-}" ]; then
    printf '  starting version   %s\n' "$DRILL_FROM"
  else
    printf '  starting version   %s (Stage 11, last migration 0008)\n' "$released"
  fi
  printf 'Development installation\n'
  printf '  project            %s\n' "$main_project"
  printf '  parked first       %s\n' "$([ "$park" = 1 ] && printf 'yes, stopped with its volumes kept and started again by the restore step' || printf 'no')"
  printf 'Disk\n'
  printf '  The park, clean and old steps estimate the need from the sizes of the development images and volumes and\n'
  printf '  refuse to start unless that estimate plus a reserve of %s MiB is free. Nothing is estimated by plan.\n' "$reserve"
}

do_park() {
  tools
  mkdir -p "$state" "$logs"
  disk
  if [ ! -f "$state/development-images" ] || [ -z "$(members "$project")$(own_images)" ]; then
    development_images > "$state/development-images"
  fi
  if [ "$park" != 1 ]; then
    [ "$net" != 172.31 ] || [ -z "$(labelled network "$main_project")" ] || infra "DRILL_PARK=0 needs a DRILL_NET other than 172.31 while the development project $main_project exists"
    note "the development installation is left as it is"
    return
  fi
  if [ -n "$(docker ps -q --filter "label=com.docker.compose.project=$main_project" | head -n 1)" ]; then
    [ -f "$state/parked" ] || printf 'running\n' > "$state/parked"
  fi
  if [ -n "$(members "$main_project")$(labelled network "$main_project")" ]; then
    step "Stopping the development installation $main_project; volumes are kept"
    sh "$root/scripts/compose.sh" --profile setup --profile test down --remove-orphans > "$logs/park.log" 2>&1 || { shown "$logs/park.log"; infra "the development installation could not be stopped"; }
  fi
  [ -z "$(labelled network "$main_project")" ] || infra "networks of the development project $main_project still exist after the stop"
  note "development installation was $([ -f "$state/parked" ] && printf 'running and is stopped now' || printf 'not running')"
}

do_restore() {
  tools
  mkdir -p "$logs" "$state"
  step "Checking the development images"
  unchanged
  rm -f "$state/development-images"
  if [ -f "$state/parked" ]; then
    step "Starting the development installation $main_project again"
    sh "$root/scripts/stack.sh" up > "$logs/restore-up.log" 2>&1 || { shown "$logs/restore-up.log"; die "the development installation did not start again; run make up"; }
    rm -f "$state/parked"
    note "development installation is running again"
  else
    note "the development installation was not running before the drill and is not started"
  fi
}

do_clean() {
  tools
  mkdir -p "$state" "$logs" "$trees"
  free
  step "Copying the target version into a fresh directory"
  materialise "$target" "$trees/target"
  rm -rf "$install"
  mkdir -p "$install"
  switch_to target
  write_settings
  guard
  note "no volume of project $project exists, the module cache of its test helpers included"
  demo clean
  step "Running the smoke check"
  inside sh scripts/smoke.sh > "$logs/clean-smoke.log" 2>&1 || { shown "$logs/clean-smoke.log"; die "the smoke check failed on the clean installation"; }
  listing "$state/clean-migrations"
  docker volume ls -q --filter "label=com.docker.compose.project=$project" > "$state/clean-volumes"
  step "Checking the empty data store, the panel and all four entries"
  python3 "$tool" check-clean --install "$install" --demo-output "$logs/clean-demo.raw" --migrations "$state/clean-migrations" --volumes "$state/clean-volumes" --control-port "$control_port" --web-port "$web_port" --gateway-port "$gateway_port" --nginx-port "$nginx_port" --apache-port "$apache_port" --adapter-port "$adapter_port" --save "$state/details/clean-installation.json"
  rm -f "$logs/clean-demo.raw"
}

do_old() {
  tools
  mkdir -p "$state" "$logs" "$trees"
  free
  from=$(from_commit)
  printf '%s\n' "$from" > "$state/from"
  step "Copying the starting version $from and the target version"
  materialise "$from" "$trees/from"
  materialise "$target" "$trees/target"
  rm -rf "$install" "$state/credentials.json" "$state/seed.json" "$state/after.json"
  mkdir -p "$install"
  switch_to from
  write_settings
  guard
  if ! grep -q 'go mod download' "$install/scripts/stack.sh"; then
    step "Filling the module cache before the demo: the starting version cannot start its local test helpers from an empty module cache"
    {
      inside sh scripts/stack.sh build &&
      inside sh scripts/compose.sh --profile setup run --rm -T setup generate &&
      inside sh scripts/compose.sh run --rm -T --no-deps --quiet-pull tester go mod download
    } > "$logs/old-modules.log" 2>&1 || { shown "$logs/old-modules.log"; die "the module cache of the starting version could not be filled"; }
    note "this step is not part of the starting version; the current scripts/stack.sh does it by itself"
  fi
  demo old
  step "Running the smoke check of the starting version"
  inside sh scripts/smoke.sh > "$logs/old-smoke.log" 2>&1 || { shown "$logs/old-smoke.log"; die "the smoke check failed on the starting version"; }
  step "Creating user data through the API of the starting version"
  python3 "$tool" seed --install "$install" --state "$state" --demo-output "$logs/old-demo.raw" --control-port "$control_port" --gateway-port "$gateway_port" --save "$state/details/old-user-data.json"
  rm -f "$logs/old-demo.raw"
  step "Registering the invited member"
  query "SELECT body FROM waf.mailbox WHERE recipient = '$member' AND kind = 'invitation' ORDER BY id DESC LIMIT 1" > "$state/mail"
  status=0
  python3 "$tool" seed-member --install "$install" --state "$state" --mail "$state/mail" --control-port "$control_port" --save "$state/details/old-member.json" || status=$?
  rm -f "$state/mail"
  [ "$status" -eq 0 ] || exit "$status"
  if grep -q '"member_role": "billing"' "$state/details/old-member.json"; then
    step "Giving the member the platform staff role that the target version removes"
    inside sh scripts/compose.sh run --rm -T --no-deps control staff "$member" billing > "$logs/old-staff.log" 2>&1 || { shown "$logs/old-staff.log"; die "the staff role could not be assigned on the starting version"; }
  fi
  listing "$state/migrations-before"
  roles "$state/roles-before"
  note "roles before the upgrade: $(tr '\n' ';' < "$state/roles-before")"
  if [ ! -f "$state/backup-phrase" ]; then
    od -An -N 32 -tx1 /dev/urandom | tr -d ' \n' > "$state/backup-phrase"
    printf '\n' >> "$state/backup-phrase"
    chmod 600 "$state/backup-phrase"
  fi
}

do_upgrade() {
  tools
  [ -f "$state/seed.json" ] && [ -f "$state/roles-before" ] || die "the starting version holds no user data yet; run the old step first"
  step "Replacing the files of the installation with the target version"
  switch_to target
  [ -f "$install/scripts/upgrade.sh" ] || die "the target version holds no scripts/upgrade.sh"
  step "Running scripts/upgrade.sh while a probe sends refused requests through the agent and the NGINX entry"
  probe_start upgrade
  status=0
  inside env BACKUP_PASSPHRASE_FILE="$state/backup-phrase" sh scripts/upgrade.sh --from-tree "$trees/from" > "$logs/upgrade.log" 2>&1 || status=$?
  probe_stop upgrade
  [ "$status" -eq 0 ] || { shown "$logs/upgrade.log"; die "scripts/upgrade.sh failed"; }
  grep -q '^Upgrade finished' "$logs/upgrade.log" || { shown "$logs/upgrade.log"; die "scripts/upgrade.sh did not report a finished upgrade"; }
  grep '^Migration applied' "$logs/upgrade.log" | sed 's/^/    /' || true
  listing "$state/migrations-after"
  roles "$state/roles-after"
  note "roles after the upgrade: $(tr '\n' ';' < "$state/roles-after")"
  step "Checking the user data, the converted roles, the running policy and the features that are new"
  python3 "$tool" verify-upgrade --install "$install" --state "$state" --migrations-before "$state/migrations-before" --migrations-after "$state/migrations-after" --roles-before "$state/roles-before" --roles-after "$state/roles-after" --control-port "$control_port" --gateway-port "$gateway_port" --nginx-port "$nginx_port" --save "$state/details/upgrade-user-data.json"
  step "Checking that the agents kept enforcing during the upgrade"
  python3 "$tool" judge --rows "$state/probe-upgrade.jsonl" --save "$state/details/upgrade-enforcement.json"
}

do_rollback() {
  tools
  [ -f "$state/after.json" ] || die "the upgrade step did not finish; there is nothing to roll back"
  point=$(find "$install/.local/upgrade/points" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | LC_ALL=C sort | tail -n 1)
  [ -n "$point" ] && [ -f "$point/rollback.sh" ] || die "the upgrade left no rollback point with a rollback script"
  step "Replacing the files of the installation with the starting version"
  switch_to from
  step "Running the rollback script of the rollback point while a probe sends refused requests"
  probe_start rollback
  status=0
  inside env BACKUP_PASSPHRASE_FILE="$state/backup-phrase" sh "$point/rollback.sh" --confirm-data-loss > "$logs/rollback.log" 2>&1 || status=$?
  probe_stop rollback
  [ "$status" -eq 0 ] || { shown "$logs/rollback.log"; die "the rollback script failed"; }
  grep -q '^Images                  identical to the recorded ones' "$logs/rollback.log" || { shown "$logs/rollback.log"; die "the rollback did not report images identical to the rollback point"; }
  grep -q '^Enforcement by agents   proven' "$logs/rollback.log" || { shown "$logs/rollback.log"; die "the rollback did not prove enforcement while the control plane was stopped"; }
  listing "$state/migrations-rolled-back"
  roles "$state/roles-rolled-back"
  note "roles after the rollback: $(tr '\n' ';' < "$state/roles-rolled-back")"
  step "Checking the user data, the roles and the running policy after the rollback"
  python3 "$tool" verify-rollback --install "$install" --state "$state" --migrations-before "$state/migrations-before" --migrations-after "$state/migrations-rolled-back" --roles-before "$state/roles-before" --roles-after "$state/roles-rolled-back" --control-port "$control_port" --gateway-port "$gateway_port" --nginx-port "$nginx_port" --save "$state/details/rollback-user-data.json"
  step "Checking that the agents kept enforcing during the rollback"
  python3 "$tool" judge --rows "$state/probe-rollback.jsonl" --save "$state/details/rollback-enforcement.json"
}

do_remove() {
  tools
  mkdir -p "$state/details" "$logs"
  before="$(members "$project" | wc -l | tr -d ' ') containers, $(labelled volume "$project" | wc -l | tr -d ' ') volumes, $(labelled network "$project" | wc -l | tr -d ' ') networks, $(own_images | wc -l | tr -d ' ') image names"
  step "Removing the temporary installation $project: $before"
  if [ -f "$install/scripts/compose.sh" ]; then
    inside sh scripts/compose.sh --profile setup --profile test down --volumes --remove-orphans > "$logs/remove.log" 2>&1 || true
  fi
  for id in $(members "$project"); do docker rm -f "$id" >/dev/null 2>&1 || true; done
  for id in $(labelled volume "$project"); do docker volume rm "$id" >/dev/null 2>&1 || true; done
  for id in $(labelled network "$project"); do docker network rm "$id" >/dev/null 2>&1 || true; done
  for name in $(own_images); do
    case "$name" in "$own"*) docker image rm "$name" >/dev/null 2>&1 || true ;; esac
  done
  left="$(members "$project")$(labelled volume "$project")$(labelled network "$project")$(own_images)"
  [ -z "$left" ] || die "containers, volumes, networks or images of project $project are still present after the removal"
  rm -rf "$install" "$trees"
  rm -f "$state/credentials.json" "$state/backup-phrase" "$state/seed.json" "$state/after.json" "$state/mail" "$state/rendered-images" "$state/docker-df.json"
  unchanged
  printf '{"removed": "%s", "left": "nothing"}\n' "$before" > "$state/details/remove-installation.json"
  note "nothing of project $project is left; the development volumes were not touched"
  note "layers in the build cache of Docker are not removed by the drill"
}

record() {
  name=$1
  started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  mkdir -p "$state/details" "$logs" "$reports"
  rm -f "$reports/$name.json" "$state/details/$name"-*.json
  status=0
  sh "$self" "run-$name" || status=$?
  outcome=passed
  message="the step finished"
  if [ "$status" -ne 0 ]; then
    outcome=failed
    message="the step exited with $status, see the output above and $logs"
  fi
  from_label=$(cat "$state/from" 2>/dev/null || printf 'not resolved')
  python3 "$tool" result --step "$name" --status "$outcome" --started "$started" --project "$project" --target-label "$(target_label 2>/dev/null || printf '%s' "$target")" --from-label "$from_label" --message "$message" --details "$state/details" --reports "$reports"
  return "$status"
}

case "${1:-}" in
  plan) do_plan ;;
  status)
    for name in clean old upgrade rollback remove; do
      if [ -f "$reports/$name.json" ]; then
        printf '%s %s\n' "$name" "$(sed -n 's/^ *"status": "\([a-z]*\)".*/\1/p' "$reports/$name.json" | head -n 1)"
      else
        printf '%s not run\n' "$name"
      fi
    done
    ;;
  park) do_park ;;
  restore) do_restore ;;
  clean|old|upgrade|rollback|remove) record "$1" ;;
  run-clean) do_clean ;;
  run-old) do_old ;;
  run-upgrade) do_upgrade ;;
  run-rollback) do_rollback ;;
  run-remove) do_remove ;;
  all)
    status=0
    {
      sh "$self" park &&
      record clean &&
      record remove &&
      record old &&
      record upgrade &&
      record rollback
    } || status=$?
    record remove || status=$?
    sh "$self" restore || status=$?
    exit "$status"
    ;;
  *) usage ;;
esac
