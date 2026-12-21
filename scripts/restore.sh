#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
umask 077

compose() { sh "$root/scripts/compose.sh" "$@"; }
step() { printf '==> %s\n' "$1"; }
die() { printf 'restore error: %s\n' "$1" >&2; exit 1; }

usage() {
  printf 'usage: restore.sh [--overwrite] [--skip-state] BACKUP_DIR\n'
  printf '  --overwrite    stop the stack and delete the existing volumes before restoring; without it a non-empty installation is refused\n'
  printf '  --skip-state   do not restore the state store; restrictions, queues and ledgers start empty\n'
  printf 'decryption, matching the backup:\n'
  printf '  BACKUP_IDENTITY_FILE=FILE       age identity file for a backup made for a recipient\n'
  printf '  BACKUP_PASSPHRASE_FILE=FILE     passphrase file for a backup made with a passphrase\n'
  exit 2
}

overwrite=0
with_state=1
source=
while [ $# -gt 0 ]; do
  case "$1" in
    --overwrite) overwrite=1; shift ;;
    --skip-state) with_state=0; shift ;;
    -*) usage ;;
    *) [ -z "$source" ] || usage; source=$1; shift ;;
  esac
done
[ -n "$source" ] || usage
[ -f "$source/MANIFEST" ] || die "$source holds no MANIFEST, it is not a complete backup"
source=$(CDPATH= cd -- "$source" && pwd)
manifest="$source/MANIFEST"

field() { sed -n "s/^$1 //p" "$manifest" | head -n 1; }
[ "$(field format)" = 1 ] || die "unsupported backup format"
mode=$(field encryption)
project_saved=$(field project)
case "$mode" in
  age) key=${BACKUP_IDENTITY_FILE:-}; [ -n "$key" ] || die "this backup needs BACKUP_IDENTITY_FILE" ;;
  gpg) key=${BACKUP_PASSPHRASE_FILE:-}; [ -n "$key" ] || die "this backup needs BACKUP_PASSPHRASE_FILE" ;;
  *) die "unknown encryption in MANIFEST" ;;
esac
[ -f "$key" ] && [ -s "$key" ] || die "the key file must be a non-empty file"
[ -z "$(find "$key" -prune \( -perm -040 -o -perm -004 \))" ] || die "the key file must not be readable by group or others"
command -v "$mode" >/dev/null 2>&1 || die "the $mode command is required to decrypt this backup and was not found"
command -v docker >/dev/null 2>&1 || die "the docker command was not found"

if command -v sha256sum >/dev/null 2>&1; then
  digest() { sha256sum "$1" | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
  digest() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
else
  die "sha256sum or shasum is required"
fi

work=$(mktemp -d /tmp/waf-restore.XXXXXX)
cleanup() {
  [ "$mode" != gpg ] || gpgconf --homedir "$work/gnupg" --kill all >/dev/null 2>&1 || true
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

feed() {
  name=$1
  shift
  rm -f "$work/failed"
  { decrypt "$source/$name" || : > "$work/failed"; } | "$@" || die "the step that reads $name failed"
  [ ! -e "$work/failed" ] || die "$name could not be decrypted"
}

listed() { grep -q "^file [0-9a-f]* [0-9]* $1\$" "$manifest"; }

step "Verifying the checksums of the backup"
count=0
sed -n 's/^file //p' "$manifest" > "$work/files"
while read -r sum size name; do
  case "$name" in */*|""|.*) die "MANIFEST lists an unsafe file name" ;; esac
  [ -f "$source/$name" ] || die "$name is listed in MANIFEST and missing"
  [ "$(wc -c < "$source/$name" | tr -d ' ')" = "$size" ] || die "$name has a different size than recorded"
  [ "$(digest "$source/$name")" = "$sum" ] || die "$name does not match its recorded checksum"
  count=$((count + 1))
done < "$work/files"
[ "$count" -gt 0 ] || die "MANIFEST lists no files"
listed postgres.dump.enc || die "the backup holds no database dump"
listed secrets.audit.enc || die "the backup holds no checksum listing of the secrets volume"
listed volume-secrets.tar.enc || die "the backup holds no secrets volume"
if [ "$with_state" -eq 1 ] && ! listed valkey.rdb.enc; then
  die "the backup holds no state store snapshot, pass --skip-state to restore without it"
fi

step "Checking that the key opens the backup"
feed secrets.audit.enc cat > "$work/audit.expected"
[ -s "$work/audit.expected" ] || die "the checksum listing of the secrets volume is empty"

helper=$(sed -n 's/^POSTGRES_IMAGE=//p' "$root/deploy/versions.env" | head -n 1)
[ -n "$helper" ] || die "POSTGRES_IMAGE is missing in deploy/versions.env"
project=$(compose config 2>/dev/null | sed -n 's/^name: //p' | head -n 1)
[ -n "$project" ] || die "the compose project name could not be read"
[ "$project" = "$project_saved" ] || printf 'note: the backup was taken from project %s and is restored into %s\n' "$project_saved" "$project"

cut -d ' ' -f 3 "$work/files" > "$work/files.names"
saved=$(sed -n 's/^volume-\([a-z0-9_-]*\)\.tar\.enc$/\1/p' "$work/files.names" | tr '\n' ' ')
targets="pgdata redisdata $saved"

inside() {
  docker run --rm --network none --read-only --cap-drop ALL --cap-add DAC_READ_SEARCH --user 0:0 -v "$1:/volume:ro" "$helper" sh -c 'ls -A /volume | head -n 1'
}

step "Checking that the installation is empty"
found=
[ -z "$(compose ps -q --status running)" ] || found="running services"
for volume in $targets; do
  if docker volume inspect "${project}_$volume" >/dev/null 2>&1 && [ -n "$(inside "${project}_$volume")" ]; then
    found="$found volume:$volume"
  fi
done
if [ -n "$found" ]; then
  [ "$overwrite" -eq 1 ] || die "this installation is not empty ($found); nothing was changed. Pass --overwrite to delete it and restore the backup in its place"
  step "Stopping the stack and deleting the existing data as requested by --overwrite"
  compose --profile setup down --remove-orphans
  for volume in $targets; do
    ! docker volume inspect "${project}_$volume" >/dev/null 2>&1 || docker volume rm "${project}_$volume" >/dev/null
  done
fi

step "Building images and creating empty volumes"
sh "$root/scripts/stack.sh" build
compose up --no-start --quiet-pull

unpack='if tar --help 2>&1 | grep -q numeric-owner; then exec tar --numeric-owner -xpf - -C /volume; else exec tar -xpf - -C /volume; fi'
for volume in $saved; do
  step "Restoring volume $volume"
  feed "volume-$volume.tar.enc" docker run --rm -i --network none --read-only --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --user 0:0 -v "${project}_$volume:/volume" "$helper" sh -c "$unpack"
done

step "Comparing the restored secrets volume with the recorded listing"
compose --profile setup run --rm -T setup audit > "$work/audit.actual"
cmp -s "$work/audit.expected" "$work/audit.actual" || die "the restored secrets volume differs from the recorded listing (paths, modes, owners or checksums)"

load='set -eu
cat > /data/dump.rdb
REDISCLI_AUTH=$(sed -n "s/^requirepass //p" /run/secrets/waf/auth.conf)
export REDISCLI_AUTH
valkey-server /etc/valkey/valkey.conf --appendonly no --bind 127.0.0.1 >&2 &
server=$!
tries=0
until valkey-cli -h 127.0.0.1 --no-auth-warning ping 2>/dev/null | grep -q PONG; do
  tries=$((tries + 1))
  [ "$tries" -lt 180 ] || exit 1
  sleep 1
done
valkey-cli -h 127.0.0.1 --no-auth-warning config set appendonly yes >/dev/null
tries=0
until ls /data/appendonlydir/*.manifest >/dev/null 2>&1 && valkey-cli -h 127.0.0.1 --no-auth-warning info persistence | tr -d "\r" | grep -q "^aof_rewrite_in_progress:0" && valkey-cli -h 127.0.0.1 --no-auth-warning info persistence | tr -d "\r" | grep -q "^aof_last_bgrewrite_status:ok"; do
  tries=$((tries + 1))
  [ "$tries" -lt 600 ] || exit 1
  sleep 1
done
valkey-cli -h 127.0.0.1 --no-auth-warning dbsize
valkey-cli -h 127.0.0.1 --no-auth-warning shutdown >/dev/null 2>&1 || true
wait "$server" || true
rm -f /data/dump.rdb'

state_keys=skipped
if [ "$with_state" -eq 1 ]; then
  step "Loading the state store snapshot and rebuilding its append-only file"
  feed valkey.rdb.enc compose run --rm -T --no-deps --user 999:1000 --entrypoint sh redis -c "$load" > "$work/state.keys"
  state_keys=$(tr -dc '0-9' < "$work/state.keys")
fi

step "Starting the data services"
compose up -d --wait --quiet-pull postgres redis
step "Preparing roles with the restored passwords"
compose --profile setup run --rm -T migrate
step "Replacing the schema with the dump in a single transaction"
compose exec -T --user postgres postgres psql --no-password -v ON_ERROR_STOP=1 -U postgres -d waf -q -c 'DROP SCHEMA IF EXISTS waf CASCADE'
feed postgres.dump.enc compose exec -T --user postgres postgres pg_restore --no-password --exit-on-error --single-transaction -U postgres -d waf
step "Checking the restored migrations against this version and applying newer ones"
compose --profile setup run --rm -T migrate
migrations=$(compose exec -T --user postgres postgres psql --no-password -U postgres -d waf -At -c 'SELECT count(*) FROM waf.schema_migrations' | tr -d '\r')

step "Starting every service and waiting for the health checks"
sh "$root/scripts/stack.sh" up

printf '\n'
printf 'Restore finished from %s\n' "$source"
printf 'Secrets volume          identical to the recorded listing\n'
printf 'Migrations at backup    %s\n' "$(field 'note migrations')"
printf 'Migrations now          %s\n' "$migrations"
printf 'State keys at backup    %s\n' "$(field 'note state-keys')"
printf 'State keys loaded       %s (keys that expired since the backup are dropped)\n' "$state_keys"
printf 'Next check              sh scripts/smoke.sh\n'
