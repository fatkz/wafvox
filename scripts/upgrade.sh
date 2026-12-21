#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
umask 077

compose() { sh "$root/scripts/compose.sh" "$@"; }
step() { printf '==> %s\n' "$1"; }
note() { printf '    %s\n' "$1"; }
die() { printf 'upgrade error: %s\n' "$1" >&2; exit 1; }

usage() {
  printf 'usage: upgrade.sh [--from REVISION | --from-tree DIR | --from-unknown] [--allow-modified-tree] [--accept-undecrypted-backup]\n'
  printf '  Run it from the working tree of the new version while the previous version is still running.\n'
  printf '  --from REVISION              git revision the installation runs now; needed once, later upgrades read the record of the last one\n'
  printf '  --from-tree DIR              unpacked copy of the version the installation runs now, for installations without git\n'
  printf '  --from-unknown               continue without knowing the previous version; a rollback then cannot verify the working tree\n'
  printf '  --allow-modified-tree        continue although git reports changed tracked files\n'
  printf '  --accept-undecrypted-backup  continue although no key was given to open the backup once after it was written\n'
  printf 'backup encryption, exactly one of (see scripts/backup.sh):\n'
  printf '  BACKUP_RECIPIENT, BACKUP_RECIPIENTS_FILE (age) or BACKUP_PASSPHRASE_FILE (gpg)\n'
  printf 'to open the backup once after it was written:\n'
  printf '  BACKUP_IDENTITY_FILE for age; the passphrase file is used for gpg\n'
  exit 2
}

from_revision=
from_tree=
from_unknown=0
allow_modified=0
accept_undecrypted=0
while [ $# -gt 0 ]; do
  case "$1" in
    --from) [ $# -ge 2 ] || usage; from_revision=$2; shift 2 ;;
    --from-tree) [ $# -ge 2 ] || usage; from_tree=$2; shift 2 ;;
    --from-unknown) from_unknown=1; shift ;;
    --allow-modified-tree) allow_modified=1; shift ;;
    --accept-undecrypted-backup) accept_undecrypted=1; shift ;;
    *) usage ;;
  esac
done

command -v docker >/dev/null 2>&1 || die "the docker command was not found"
if command -v sha256sum >/dev/null 2>&1; then
  digest() { sha256sum "$1" | cut -d ' ' -f 1; }
  digest_stream() { sha256sum | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
  digest() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
  digest_stream() { shasum -a 256 | cut -d ' ' -f 1; }
else
  die "sha256sum or shasum is required"
fi

fingerprint() {
  (
    cd "$1"
    [ -f docker-compose.yml ] || exit 1
    find docker-compose.yml deploy scripts/compose.sh -type f 2>/dev/null | grep -v '^deploy/helm/' | LC_ALL=C sort | while IFS= read -r file; do
      printf '%s  %s\n' "$(digest "$file")" "$file"
    done
  ) | digest_stream
}

field() { sed -n "s/^$1 //p" "$2" | head -n 1; }
done_step() { grep -qx "$1" "$point/steps" 2>/dev/null; }
mark() { printf '%s\n' "$1" >> "$point/steps"; }
short() { printf '%s' "$1" | sed 's/^sha256://' | cut -c 1-12; }

home="$root/.local/upgrade"
work=$(mktemp -d /tmp/waf-upgrade.XXXXXX)
cleanup() {
  gpgconf --homedir "$work/gnupg" --kill all >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/gnupg"

containers() {
  for id in $(compose ps -aq); do
    docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}} oneoff={{index .Config.Labels "com.docker.compose.oneoff"}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} {{.Image}} {{.Config.Image}} {{.Id}}' "$id"
  done | awk 'NF == 7 && $2 != "oneoff=True"' | LC_ALL=C sort
}

backup_settings() {
  chosen=0
  [ -z "${BACKUP_RECIPIENT:-}" ] || chosen=$((chosen + 1))
  [ -z "${BACKUP_RECIPIENTS_FILE:-}" ] || chosen=$((chosen + 1))
  [ -z "${BACKUP_PASSPHRASE_FILE:-}" ] || chosen=$((chosen + 1))
  [ "$chosen" -eq 1 ] || die "set exactly one of BACKUP_RECIPIENT, BACKUP_RECIPIENTS_FILE or BACKUP_PASSPHRASE_FILE; an upgrade never starts without an encrypted backup. Nothing was changed"
  if [ -z "${BACKUP_PASSPHRASE_FILE:-}" ] && [ -z "${BACKUP_IDENTITY_FILE:-}" ] && [ "$accept_undecrypted" -eq 0 ]; then
    die "the backup would be written for an age recipient and could not be opened here: set BACKUP_IDENTITY_FILE so that it is decrypted once, or pass --accept-undecrypted-backup. Nothing was changed"
  fi
}

troubled() {
  containers | awk '$3 != "running" || ($4 != "healthy" && $4 != "none") { printf "%s(%s,%s) ", $1, $3, $4 }'
}

running() { [ -n "$(compose ps -q --status running "$1" 2>/dev/null)" ]; }

applied() {
  compose exec -T --user postgres postgres psql --no-password -v ON_ERROR_STOP=1 -U postgres -d waf -At -F ' ' -c 'SELECT version, name, checksum FROM waf.schema_migrations ORDER BY version' > "$1.raw" || die "the applied migrations could not be read from the database"
  tr -d '\r' < "$1.raw" > "$1"
  rm -f "$1.raw"
}

enforcement() {
  compose run --rm -T --no-deps --quiet-pull tester go test -count=1 ./tests/stage02 -run 'TestValidSearchIsForwardedExactlyOnce|TestInvalidPageIsRejectedWithoutReachingOrigin|TestSecurityViolationsAreBlockedWithoutReachingOrigin'
}

defined() { printf '%s\n' "$services" | grep -qx "$1"; }

step "Checking the prerequisites"
sh "$root/scripts/preflight.sh" >/dev/null || die "the prerequisites are not met, run sh scripts/preflight.sh"
project=$(compose config 2>/dev/null | sed -n 's/^name: //p' | head -n 1)
[ -n "$project" ] || die "the compose project name could not be read"
services=$(compose config --services) || die "the service list could not be read"
to_fingerprint=$(fingerprint "$root") || die "the deployment files of this working tree could not be read"
to_label=unlabelled
if [ -d "$root/.git" ] && command -v git >/dev/null 2>&1; then
  to_label=$(git -C "$root" rev-parse HEAD 2>/dev/null || printf 'unlabelled')
fi

mkdir -p "$home/points"
resumed=0
if [ -f "$home/current" ]; then
  stamp=$(head -n 1 "$home/current")
  point="$home/points/$stamp"
  [ -f "$point/state" ] || die "unknown state: $home/current names an upgrade whose record $point is missing"
  [ "$(field to-fingerprint "$point/state")" = "$to_fingerprint" ] || die "dirty state: an unfinished upgrade to another version is recorded in $point; finish it from that working tree or roll it back with sh $point/rollback.sh"
  resumed=1
  step "Resuming the unfinished upgrade $stamp"
  note "completed so far: $(tr '\n' ' ' < "$point/steps" 2>/dev/null)"
else
  step "Checking the state of the installation"
  backup_settings
  for service in postgres redis control; do
    running "$service" || die "unknown state: the $service service of project $project is not running. An upgrade starts from a running installation; a first installation is done with make demo"
  done
  bad=$(troubled)
  [ -z "$bad" ] || die "dirty state: these services are not running and healthy: $bad"
  if [ -d "$root/.git" ] && command -v git >/dev/null 2>&1; then
    changed=$(git -C "$root" status --porcelain --untracked-files=no 2>/dev/null | head -n 5)
    if [ -n "$changed" ] && [ "$allow_modified" -eq 0 ]; then
      die "dirty state: tracked files of the working tree are modified; commit or restore them, or pass --allow-modified-tree"
    fi
  fi
  from_label=
  from_fingerprint=
  if [ -n "$from_revision" ]; then
    command -v git >/dev/null 2>&1 || die "--from needs the git command"
    git -C "$root" cat-file -e "$from_revision^{commit}" 2>/dev/null || die "--from $from_revision is not a commit of this repository"
    mkdir "$work/previous"
    git -C "$root" archive "$from_revision" docker-compose.yml deploy scripts/compose.sh | tar -x -C "$work/previous" || die "the deployment files of $from_revision could not be read"
    from_fingerprint=$(fingerprint "$work/previous") || die "the deployment files of $from_revision could not be read"
    from_label=$(git -C "$root" rev-parse "$from_revision^{commit}")
  elif [ -n "$from_tree" ]; then
    [ -f "$from_tree/docker-compose.yml" ] || die "--from-tree $from_tree holds no docker-compose.yml"
    from_fingerprint=$(fingerprint "$from_tree") || die "the deployment files under $from_tree could not be read"
    from_label="tree:$(CDPATH= cd -- "$from_tree" && pwd)"
  elif [ -f "$home/installed" ]; then
    from_fingerprint=$(field fingerprint "$home/installed")
    from_label=$(field label "$home/installed")
  elif [ "$from_unknown" -eq 1 ]; then
    from_fingerprint=unknown
    from_label=unknown
  else
    die "unknown state: the version this installation runs is not recorded. Pass --from REVISION (git), --from-tree DIR (unpacked previous release) or, to continue without it, --from-unknown"
  fi
  [ -n "$from_fingerprint" ] || die "unknown state: the record $home/installed is incomplete"
  applied "$work/migrations.before"
  [ -s "$work/migrations.before" ] || die "unknown state: the database holds no applied migration"
  while read -r version name checksum; do
    file=$(printf '%s/migrations/%04d_%s.sql' "$root" "$version" "$name")
    [ -f "$file" ] || die "dirty state: the database holds migration $version ($name) that this version does not contain; the database is newer than this working tree"
    [ "$(digest "$file")" = "$checksum" ] || die "dirty state: applied migration $version ($name) differs from the file in this working tree"
  done < "$work/migrations.before"

  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  point="$home/points/$stamp"
  [ ! -e "$point" ] || die "$point already exists"
  step "Recording the rollback point $stamp"
  mkdir "$point.partial"
  containers > "$work/containers"
  if ! grep -q '^control ' "$work/containers"; then
    rm -rf "$point.partial"
    die "unknown state: the containers of project $project could not be inspected"
  fi
  : > "$point.partial/images"
  while read -r service oneoff status health image reference id; do
    printf '%s %s %s\n' "$service" "$image" "$reference" >> "$point.partial/images"
  done < "$work/containers"
  for reference in $(compose --profile setup config --images | LC_ALL=C sort -u); do
    case "$reference" in local/*) ;; *) continue ;; esac
    if ! grep -q " $reference\$" "$point.partial/images"; then
      image=$(docker image inspect -f '{{.Id}}' "$reference" 2>/dev/null) || continue
      printf -- '- %s %s\n' "$image" "$reference" >> "$point.partial/images"
    fi
  done
  cut -d ' ' -f 2,3 "$point.partial/images" | LC_ALL=C sort -u > "$work/pairs"
  mixed=$(cut -d ' ' -f 2 "$work/pairs" | LC_ALL=C sort | uniq -d | tr '\n' ' ')
  if [ -n "$mixed" ]; then
    rm -rf "$point.partial"
    die "dirty state: containers of one image name run different builds ($mixed); restart the installation with the version it was installed from first"
  fi
  : > "$point.partial/tags"
  while read -r image reference; do
    case "$reference" in
      local/*)
        tag="${reference%:*}:rollback-$stamp"
        docker tag "$image" "$tag" || { rm -rf "$point.partial"; die "the running image of $reference could not be tagged for rollback"; }
        printf '%s %s %s\n' "$image" "$reference" "$tag" >> "$point.partial/tags"
        ;;
    esac
  done < "$work/pairs"
  cp "$work/migrations.before" "$point.partial/migrations"
  cp "$work/containers" "$point.partial/containers"
  [ ! -f "$root/scripts/rollback.sh" ] || cp "$root/scripts/rollback.sh" "$point.partial/rollback.sh"
  {
    printf 'format 1\n'
    printf 'created %s\n' "$stamp"
    printf 'project %s\n' "$project"
    printf 'from-label %s\n' "$from_label"
    printf 'from-fingerprint %s\n' "$from_fingerprint"
    printf 'to-label %s\n' "$to_label"
    printf 'to-fingerprint %s\n' "$to_fingerprint"
  } > "$point.partial/state"
  : > "$point.partial/steps"
  mv "$point.partial" "$point"
  printf '%s\n' "$stamp" > "$home/current"
  mark point
  note "previous version $from_label"
  note "running images and applied migrations recorded in $point"
fi

applied_before=$(wc -l < "$point/migrations" | tr -d ' ')

if done_step backup; then
  backup=$(field backup "$point/state")
  note "backup already taken and verified: $backup"
else
  backup_settings
  running postgres || die "the postgres service is not running and no verified backup exists yet for this upgrade; start it with sh scripts/compose.sh up -d --wait postgres redis and run the upgrade again"
  step "Taking a backup before anything is changed"
  rm -rf "$point/backup"
  mkdir "$point/backup"
  sh "$root/scripts/backup.sh" --output "$point/backup" || die "the backup failed; nothing was changed"
  backup=$(find "$point/backup" -mindepth 1 -maxdepth 1 -type d ! -name '*.partial' | head -n 1)
  [ -n "$backup" ] && [ -f "$backup/MANIFEST" ] || die "the backup script reported success and left no backup under $point/backup"
  step "Verifying the backup"
  count=0
  sed -n 's/^file //p' "$backup/MANIFEST" > "$work/files"
  while read -r sum size name; do
    [ -f "$backup/$name" ] || die "backup file $name is listed and missing"
    [ "$(wc -c < "$backup/$name" | tr -d ' ')" = "$size" ] || die "backup file $name has a different size than recorded"
    [ "$(digest "$backup/$name")" = "$sum" ] || die "backup file $name does not match its recorded checksum"
    count=$((count + 1))
  done < "$work/files"
  for needed in postgres.dump.enc secrets.audit.enc volume-secrets.tar.enc; do
    grep -q " $needed\$" "$work/files" || die "the backup holds no $needed"
  done
  [ "$(field 'note migrations' "$backup/MANIFEST")" = "$applied_before" ] || die "the backup records $(field 'note migrations' "$backup/MANIFEST") migrations and the rollback point $applied_before; the database changed while the backup ran"
  mode=$(field encryption "$backup/MANIFEST")
  key=
  case "$mode" in
    gpg) key=${BACKUP_PASSPHRASE_FILE:-} ;;
    age) key=${BACKUP_IDENTITY_FILE:-} ;;
  esac
  if [ -n "$key" ] && [ -f "$key" ]; then
    decrypt() {
      if [ "$mode" = gpg ]; then
        gpg --homedir "$work/gnupg" --batch --quiet --no-tty --pinentry-mode loopback --passphrase-file "$key" --decrypt "$1"
      else
        age --decrypt --identity "$key" "$1"
      fi
    }
    decrypt "$backup/secrets.audit.enc" > "$work/audit" || die "the backup could not be opened with the given key"
    [ -s "$work/audit" ] || die "the checksum listing inside the backup is empty"
    rm -f "$work/failed"
    { decrypt "$backup/postgres.dump.enc" || : > "$work/failed"; } | compose exec -T --user postgres postgres pg_restore --list > "$work/toc" || die "the database dump inside the backup could not be read by pg_restore"
    [ ! -e "$work/failed" ] || die "the database dump inside the backup could not be decrypted"
    [ -s "$work/toc" ] || die "the database dump inside the backup lists no objects"
    note "$count files match their checksums, the key opens the backup, pg_restore reads the dump"
  elif [ "$accept_undecrypted" -eq 1 ]; then
    note "$count files match their checksums; the backup was NOT opened because no key was given"
  else
    die "the backup was written but cannot be opened here: set BACKUP_IDENTITY_FILE (age) so that it is decrypted once, or pass --accept-undecrypted-backup. Nothing was changed"
  fi
  printf 'backup %s\n' "$backup" >> "$point/state"
  mark backup
fi

step "Building the images of the new version"
compose --profile setup build --quiet || die "the build failed; the previous version keeps running, nothing was changed. Run the upgrade again after fixing the build"
compose --profile setup pull --quiet --ignore-buildable --policy missing || die "an image of the new version could not be pulled; the previous version keeps running, nothing was changed"
done_step build || mark build

step "Adding secrets and certificates that the new version needs"
compose --profile setup run --rm -T setup generate || die "the setup step failed; the previous version keeps running. Existing secrets are never replaced by this step"
mkdir -p "$root/.local/pki"
compose --profile setup run --rm -T setup export-ca > "$root/.local/pki/ca.crt.new" || die "the root certificate could not be exported"
mv "$root/.local/pki/ca.crt.new" "$root/.local/pki/ca.crt"
chmod 644 "$root/.local/pki/ca.crt"
done_step secrets || mark secrets

if compose --profile test config --services 2>/dev/null | grep -qx tester; then
  step "Filling the module cache of the local test helpers for the new version"
  compose run --rm -T --no-deps --quiet-pull tester go mod download || die "the modules of the new version could not be fetched; the previous version keeps running, nothing was changed. The local test helpers of the new version cannot start without them"
fi

step "Stopping the writers: panel, workers, control plane"
stopped=
for service in web labworker2 labworker worker control; do
  if defined "$service" && running "$service"; then
    compose stop "$service" || die "the $service service could not be stopped"
    stopped="$stopped $service"
  fi
done
note "agents, entry servers and data services keep running"
done_step stop || mark stop

if done_step migrate; then
  note "enforcement check and migrations were completed in an earlier run"
else
  step "Proving that the agents enforce their last policy while the control plane is stopped"
  if ! enforcement; then
    restarted="no service had been stopped by this run"
    if [ -n "$stopped" ]; then
      compose start $stopped || true
      restarted="the services stopped by this run were started again unchanged:$stopped"
    fi
    die "allow and block could not be proven while the control plane was stopped. The database was not migrated; $restarted"
  fi
  step "Applying database migrations"
  compose --profile setup run --rm -T migrate || die "a migration failed. Each migration runs in its own transaction, so the database is at the last migration that succeeded. The writers stay stopped. Fix the cause and run the upgrade again, or return to the previous version with sh $point/rollback.sh"
  mark migrate
fi

step "Starting the control plane of the new version"
compose up -d --wait --quiet-pull postgres redis || die "the data services did not become healthy"
compose up -d --wait --quiet-pull control || die "the control plane of the new version did not become healthy; see sh scripts/compose.sh logs control. Rollback: sh $point/rollback.sh"
for service in agent2 agent; do
  if defined "$service"; then
    step "Replacing $service while the other agent serves"
    compose up -d --wait --quiet-pull --no-deps "$service" || die "$service of the new version did not become healthy; the other agent keeps serving. Rollback: sh $point/rollback.sh"
  fi
done
for service in nginx apache; do
  if defined "$service" && running "$service"; then
    step "Recreating the $service entry so that it reads the configuration of the new version"
    compose up -d --wait --quiet-pull --no-deps --force-recreate "$service" || die "the $service entry did not become healthy with the new configuration. Rollback: sh $point/rollback.sh"
  fi
done
step "Starting the remaining services"
compose up -d --wait --quiet-pull --remove-orphans || die "a service of the new version did not become healthy; see sh scripts/compose.sh ps. Rollback: sh $point/rollback.sh"
bad=$(troubled)
[ -z "$bad" ] || die "these services are not running and healthy after the start: $bad"
done_step start || mark start

step "Running the smoke check"
sh "$root/scripts/smoke.sh" || die "the smoke check failed on the new version. Rollback: sh $point/rollback.sh"
done_step smoke || mark smoke

applied "$work/migrations.after"
containers > "$work/containers.after"
{
  printf 'fingerprint %s\n' "$to_fingerprint"
  printf 'label %s\n' "$to_label"
  printf 'at %s\n' "$(date -u +%Y%m%dT%H%M%SZ)"
} > "$home/installed.new"
mv "$home/installed.new" "$home/installed"
mark finished
rm -f "$home/current"

printf '\n'
printf 'Upgrade finished\n'
printf 'Previous version        %s\n' "$(field from-label "$point/state")"
printf 'New version             %s\n' "$to_label"
printf 'Rollback point          %s\n' "$point"
printf 'Backup                  %s\n' "$backup"
printf 'Migrations before       %s\n' "$applied_before"
printf 'Migrations now          %s\n' "$(wc -l < "$work/migrations.after" | tr -d ' ')"
while read -r version name checksum; do
  grep -q "^$version " "$point/migrations" || printf 'Migration applied       %s %s\n' "$version" "$name"
done < "$work/migrations.after"
cut -d ' ' -f 1,5 "$work/containers.after" | LC_ALL=C sort -u > "$work/now"
while read -r service image; do
  before=$(awk -v s="$service" '$1 == s { print $2; exit }' "$point/images")
  if [ -z "$before" ]; then
    printf 'Service added           %s %s\n' "$service" "$(short "$image")"
  elif [ "$before" != "$image" ]; then
    printf 'Image replaced          %s %s -> %s\n' "$service" "$(short "$before")" "$(short "$image")"
  else
    printf 'Image unchanged         %s %s\n' "$service" "$(short "$image")"
  fi
done < "$work/now"
if [ "$resumed" -eq 1 ]; then
  printf 'This run resumed an upgrade that had stopped earlier.\n'
fi
printf 'No volume was removed. Data written from now on is lost if this upgrade is rolled back.\n'
printf 'Rollback                restore the working tree of the previous version, then sh %s/rollback.sh --confirm-data-loss\n' "$point"
