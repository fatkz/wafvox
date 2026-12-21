#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ -f "$here/compose.sh" ]; then
  root=$(CDPATH= cd -- "$here/.." && pwd)
  point=
elif [ -f "$here/state" ]; then
  root=$(CDPATH= cd -- "$here/../../../.." && pwd)
  point=$here
else
  printf 'rollback error: run this script from scripts/ or from a rollback point under .local/upgrade/points/\n' >&2
  exit 1
fi
cd "$root"
umask 077

compose() { sh "$root/scripts/compose.sh" "$@"; }
step() { printf '==> %s\n' "$1"; }
note() { printf '    %s\n' "$1"; }
die() { printf 'rollback error: %s\n' "$1" >&2; exit 1; }

usage() {
  printf 'usage: rollback.sh --confirm-data-loss [--point DIR] [--tree-unverified] [--rebuild-images]\n'
  printf '  Returns the installation to the rollback point recorded by scripts/upgrade.sh: the images that ran\n'
  printf '  before the upgrade and the database as it was in the backup taken by the upgrade.\n'
  printf '  --confirm-data-loss   required; everything written to the database after the rollback point is lost\n'
  printf '  --point DIR           rollback point, default the unfinished upgrade or else the newest point\n'
  printf '  --tree-unverified     continue although the working tree cannot be shown to be the previous version\n'
  printf '  --rebuild-images      build the images from the working tree when the recorded images are gone\n'
  printf 'decryption, matching the backup of the upgrade:\n'
  printf '  BACKUP_IDENTITY_FILE=FILE (age) or BACKUP_PASSPHRASE_FILE=FILE (gpg)\n'
  exit 2
}

confirmed=0
tree_unverified=0
rebuild=0
while [ $# -gt 0 ]; do
  case "$1" in
    --confirm-data-loss) confirmed=1; shift ;;
    --point) [ $# -ge 2 ] || usage; point=$2; shift 2 ;;
    --tree-unverified) tree_unverified=1; shift ;;
    --rebuild-images) rebuild=1; shift ;;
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
short() { printf '%s' "$1" | sed 's/^sha256://' | cut -c 1-12; }

home="$root/.local/upgrade"
if [ -z "$point" ]; then
  if [ -f "$home/current" ]; then
    point="$home/points/$(head -n 1 "$home/current")"
  else
    for candidate in $(ls -1 "$home/points" 2>/dev/null | LC_ALL=C sort -r); do
      if ! grep -qx rolled-back "$home/points/$candidate/steps" 2>/dev/null; then
        point="$home/points/$candidate"
        break
      fi
    done
  fi
fi
[ -n "$point" ] && [ -f "$point/state" ] || die "no rollback point was found under $home/points; a rollback point is recorded by scripts/upgrade.sh"
point=$(CDPATH= cd -- "$point" && pwd)
state="$point/state"
[ "$(field format "$state")" = 1 ] || die "unsupported rollback point format"
created=$(field created "$state")
from_label=$(field from-label "$state")
from_fingerprint=$(field from-fingerprint "$state")
to_fingerprint=$(field to-fingerprint "$state")
backup=$(field backup "$state")

clear_marker() {
  if [ -f "$home/current" ] && [ "$(head -n 1 "$home/current")" = "$(basename "$point")" ]; then
    rm -f "$home/current"
  fi
}

if [ -z "$backup" ]; then
  clear_marker
  printf 'The upgrade recorded in %s stopped before its backup was complete, so it changed nothing. There is nothing to roll back.\n' "$point"
  exit 0
fi

if [ "$confirmed" -ne 1 ]; then
  printf 'Rollback point   %s\n' "$point"
  printf 'Recorded at      %s\n' "$created"
  printf 'Previous version %s\n' "$from_label"
  printf 'This replaces the database with the backup taken at that time. Accounts, sites, policy versions, events and\n'
  printf 'every other row written after it are lost. The state store, the secrets volume and the agent volumes are kept.\n'
  printf 'Nothing was changed. To continue pass --confirm-data-loss.\n'
  exit 2
fi

[ -f "$backup/MANIFEST" ] || die "the backup $backup of this rollback point is missing"
manifest="$backup/MANIFEST"
mode=$(field encryption "$manifest")
case "$mode" in
  age) key=${BACKUP_IDENTITY_FILE:-}; [ -n "$key" ] || die "this backup needs BACKUP_IDENTITY_FILE" ;;
  gpg) key=${BACKUP_PASSPHRASE_FILE:-}; [ -n "$key" ] || die "this backup needs BACKUP_PASSPHRASE_FILE" ;;
  *) die "unknown encryption in the backup MANIFEST" ;;
esac
[ -f "$key" ] && [ -s "$key" ] || die "the key file must be a non-empty file"
[ -z "$(find "$key" -prune \( -perm -040 -o -perm -004 \))" ] || die "the key file must not be readable by group or others"
command -v "$mode" >/dev/null 2>&1 || die "the $mode command is required to decrypt the backup and was not found"

work=$(mktemp -d /tmp/waf-rollback.XXXXXX)
cleanup() {
  gpgconf --homedir "$work/gnupg" --kill all >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/gnupg"

decrypt() {
  if [ "$mode" = gpg ]; then
    gpg --homedir "$work/gnupg" --batch --quiet --no-tty --pinentry-mode loopback --passphrase-file "$key" --decrypt "$1"
  else
    age --decrypt --identity "$key" "$1"
  fi
}

containers() {
  for id in $(compose ps -aq); do
    docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}} oneoff={{index .Config.Labels "com.docker.compose.oneoff"}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} {{.Image}} {{.Config.Image}} {{.Id}}' "$id"
  done | awk 'NF == 7 && $2 != "oneoff=True"' | LC_ALL=C sort
}

troubled() {
  containers | awk '$3 != "running" || ($4 != "healthy" && $4 != "none") { printf "%s(%s,%s) ", $1, $3, $4 }'
}

running() { [ -n "$(compose ps -q --status running "$1" 2>/dev/null)" ]; }

enforcement() {
  compose run --rm -T --no-deps --quiet-pull tester go test -count=1 ./tests/stage02 -run 'TestValidSearchIsForwardedExactlyOnce|TestInvalidPageIsRejectedWithoutReachingOrigin|TestSecurityViolationsAreBlockedWithoutReachingOrigin'
}

step "Verifying the backup of the rollback point"
count=0
sed -n 's/^file //p' "$manifest" > "$work/files"
while read -r sum size name; do
  case "$name" in */*|""|.*) die "the backup MANIFEST lists an unsafe file name" ;; esac
  [ -f "$backup/$name" ] || die "backup file $name is listed and missing"
  [ "$(wc -c < "$backup/$name" | tr -d ' ')" = "$size" ] || die "backup file $name has a different size than recorded"
  [ "$(digest "$backup/$name")" = "$sum" ] || die "backup file $name does not match its recorded checksum"
  count=$((count + 1))
done < "$work/files"
grep -q ' postgres.dump.enc$' "$work/files" || die "the backup holds no database dump"
decrypt "$backup/secrets.audit.enc" > "$work/audit" || die "the backup could not be decrypted with the given key; nothing was changed"
[ -s "$work/audit" ] || die "the checksum listing inside the backup is empty; nothing was changed"
note "$count files match their checksums and the key opens the backup"

step "Checking the working tree"
project=$(compose config 2>/dev/null | sed -n 's/^name: //p' | head -n 1)
[ -n "$project" ] || die "the compose project name could not be read"
[ "$project" = "$(field project "$state")" ] || die "the rollback point belongs to project $(field project "$state") and this working tree renders project $project; nothing was changed"
services=$(compose config --services) || die "the service list could not be read"
defined() { printf '%s\n' "$services" | grep -qx "$1"; }
tree=$(fingerprint "$root") || die "the deployment files of this working tree could not be read"
if [ "$tree" = "$from_fingerprint" ]; then
  note "the deployment files are those of the previous version $from_label"
elif [ "$tree_unverified" -eq 1 ]; then
  note "the deployment files were NOT verified against the previous version, as requested"
elif [ "$tree" = "$to_fingerprint" ]; then
  die "the working tree still holds the upgraded version. Restore the files of the previous version ($from_label) first, for a git checkout with git checkout <previous revision>, then run: sh $point/rollback.sh --confirm-data-loss. Nothing was changed"
else
  die "the deployment files of this working tree match neither the previous version ($from_label) nor the upgraded one. Restore the previous version, or pass --tree-unverified if you restored it by other means. Nothing was changed"
fi

step "Checking the recorded images"
gone=
while read -r image reference tag; do
  found=$(docker image inspect -f '{{.Id}}' "$tag" 2>/dev/null || true)
  [ "$found" = "$image" ] || gone="$gone $reference"
done < "$point/tags"
if [ -n "$gone" ] && [ "$rebuild" -eq 0 ]; then
  die "the images recorded at the rollback point are no longer on this host:$gone. Pass --rebuild-images to build them from this working tree instead; the result is the same source and not the same image. Nothing was changed"
fi

step "Stopping the writers: panel, workers, control plane"
for service in web labworker2 labworker worker control; do
  if defined "$service" && running "$service"; then
    compose stop "$service" || die "the $service service could not be stopped"
  fi
done
proof="not proven, no agent was running"
if running agent || running agent2; then
  step "Proving that the agents enforce their last policy while the control plane is stopped"
  if enforcement; then
    proof="proven while the control plane was stopped"
  else
    proof="NOT PROVEN, the check failed while the control plane was stopped"
    printf 'WARNING: allow and block could not be proven while the control plane was stopped; the rollback continues\n' >&2
  fi
fi

if [ -n "$gone" ]; then
  step "Building the images from the working tree"
  compose --profile setup build --quiet || die "the build failed; the writers are stopped, the database was not touched. Fix the build and run the rollback again"
else
  step "Pointing the image names back at the recorded images"
  while read -r image reference tag; do
    docker tag "$tag" "$reference" || die "the image $tag could not be tagged as $reference"
    note "$reference -> $(short "$image")"
  done < "$point/tags"
fi

step "Replacing the database with the backup of the rollback point"
compose up -d --wait --quiet-pull postgres redis || die "the data services did not become healthy"
compose exec -T --user postgres postgres psql --no-password -v ON_ERROR_STOP=1 -U postgres -d waf -q -c 'DROP SCHEMA IF EXISTS waf CASCADE' || die "the schema could not be dropped; the database is unchanged"
rm -f "$work/failed"
{ decrypt "$backup/postgres.dump.enc" || : > "$work/failed"; } | compose exec -T --user postgres postgres pg_restore --no-password --exit-on-error --single-transaction -U postgres -d waf || die "the dump could not be loaded. The schema is absent until the rollback is run again; the backup is intact"
[ ! -e "$work/failed" ] || die "the dump could not be decrypted. The schema is absent until the rollback is run again; the backup is intact"
step "Checking the restored migrations against the previous version"
compose --profile setup run --rm -T migrate || die "the previous version does not accept the restored database"
compose exec -T --user postgres postgres psql --no-password -v ON_ERROR_STOP=1 -U postgres -d waf -At -F ' ' -c 'SELECT version, name, checksum FROM waf.schema_migrations ORDER BY version' > "$work/migrations.raw" || die "the applied migrations could not be read from the database"
tr -d '\r' < "$work/migrations.raw" > "$work/migrations"
cmp -s "$work/migrations" "$point/migrations" || die "the applied migrations differ from the list recorded at the rollback point; the working tree is not the previous version"

step "Writing the starter policy and the other derived files again with the previous version"
compose --profile setup run --rm -T setup generate || die "the previous version could not write its derived files; existing secrets are never replaced by this step"
note "starter policy and the other derived files were written again by the previous version"

step "Starting the previous version"
compose up -d --wait --quiet-pull control || die "the control plane of the previous version did not become healthy; see sh scripts/compose.sh logs control"
for service in agent2 agent; do
  if defined "$service"; then
    step "Replacing $service while the other agent serves"
    compose up -d --wait --quiet-pull --no-deps "$service" || die "$service of the previous version did not become healthy"
  fi
done
for service in nginx apache; do
  if defined "$service"; then
    step "Recreating the $service entry so that it reads the configuration of the previous version"
    compose up -d --wait --quiet-pull --no-deps --force-recreate "$service" || die "the $service entry did not become healthy"
  fi
done
step "Starting the remaining services"
compose up -d --wait --quiet-pull --remove-orphans || die "a service of the previous version did not become healthy; see sh scripts/compose.sh ps"
bad=$(troubled)
[ -z "$bad" ] || die "these services are not running and healthy after the start: $bad"

step "Comparing the running images with the rollback point"
containers > "$work/containers"
differing=
while read -r service image reference; do
  [ "$service" != "-" ] || continue
  now=$(awk -v s="$service" '$1 == s { print $5; exit }' "$work/containers")
  [ "$now" = "$image" ] || differing="$differing $service"
done < "$point/images"
if [ -n "$differing" ] && [ -z "$gone" ]; then
  die "these services do not run the image recorded at the rollback point:$differing"
fi

step "Running the smoke check"
sh "$root/scripts/smoke.sh" || die "the smoke check failed on the previous version"

printf 'rolled-back\n' >> "$point/steps"
clear_marker
if [ "$from_fingerprint" = unknown ]; then
  rm -f "$home/installed"
else
  {
    printf 'fingerprint %s\n' "$from_fingerprint"
    printf 'label %s\n' "$from_label"
    printf 'at %s\n' "$(date -u +%Y%m%dT%H%M%SZ)"
  } > "$home/installed.new"
  mv "$home/installed.new" "$home/installed"
fi

printf '\n'
printf 'Rollback finished\n'
printf 'Rollback point          %s\n' "$point"
printf 'Version running now     %s\n' "$from_label"
printf 'Database                as in the backup taken at %s, %s migrations\n' "$created" "$(wc -l < "$work/migrations" | tr -d ' ')"
if [ -n "$gone" ]; then
  printf 'Images                  rebuilt from the working tree, not the recorded ones:%s\n' "$differing"
else
  printf 'Images                  identical to the recorded ones for every service\n'
fi
printf 'Enforcement by agents   %s\n' "$proof"
printf 'Not rolled back         state store (restrictions, counters, queues), secrets volume, agent volumes, worker vault\n'
printf 'Lost                    every database row written after %s\n' "$created"
printf 'Agents that received a policy after the rollback point keep enforcing it and reject older bundles; publish a new version.\n'
