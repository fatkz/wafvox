#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
umask 077

compose() { sh "$root/scripts/compose.sh" "$@"; }
step() { printf '==> %s\n' "$1"; }
die() { printf 'backup error: %s\n' "$1" >&2; exit 1; }

usage() {
  printf 'usage: backup.sh [--output DIR] [--skip-state]\n'
  printf '  --output DIR   parent directory of the backup, default %s\n' "$root/.local/backups"
  printf '  --skip-state   leave the state store out; restrictions, queues and ledgers are then rebuilt empty on restore\n'
  printf 'encryption, exactly one of:\n'
  printf '  BACKUP_RECIPIENT=age1...        age public key of the operator\n'
  printf '  BACKUP_RECIPIENTS_FILE=FILE     file with age public keys\n'
  printf '  BACKUP_PASSPHRASE_FILE=FILE     file that holds a passphrase, readable only by its owner (gpg, AES-256)\n'
  printf 'optional:\n'
  printf '  BACKUP_VOLUMES="secrets agentstate agentstate2 workervault"   compose volumes stored next to the database\n'
  exit 2
}

parent="$root/.local/backups"
with_state=1
while [ $# -gt 0 ]; do
  case "$1" in
    --output) [ $# -ge 2 ] || usage; parent=$2; shift 2 ;;
    --skip-state) with_state=0; shift ;;
    *) usage ;;
  esac
done

private_file() {
  [ -f "$1" ] && [ -s "$1" ] || die "$2 must name a non-empty file"
  [ -z "$(find "$1" -prune \( -perm -040 -o -perm -004 \))" ] || die "$2 must not be readable by group or others"
}

chosen=0
mode=
[ -z "${BACKUP_RECIPIENT:-}" ] || { chosen=$((chosen + 1)); mode=age; }
[ -z "${BACKUP_RECIPIENTS_FILE:-}" ] || { chosen=$((chosen + 1)); mode=age; }
[ -z "${BACKUP_PASSPHRASE_FILE:-}" ] || { chosen=$((chosen + 1)); mode=gpg; }
[ "$chosen" -eq 1 ] || die "set exactly one of BACKUP_RECIPIENT, BACKUP_RECIPIENTS_FILE or BACKUP_PASSPHRASE_FILE; nothing is written without encryption"
command -v "$mode" >/dev/null 2>&1 || die "the $mode command is required for the chosen encryption and was not found"
[ -z "${BACKUP_RECIPIENTS_FILE:-}" ] || [ -f "$BACKUP_RECIPIENTS_FILE" ] || die "BACKUP_RECIPIENTS_FILE must name a file"
[ "$mode" != gpg ] || private_file "$BACKUP_PASSPHRASE_FILE" BACKUP_PASSPHRASE_FILE
command -v docker >/dev/null 2>&1 || die "the docker command was not found"

if command -v sha256sum >/dev/null 2>&1; then
  digest() { sha256sum "$1" | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
  digest() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
else
  die "sha256sum or shasum is required"
fi

helper=$(sed -n 's/^POSTGRES_IMAGE=//p' "$root/deploy/versions.env" | head -n 1)
[ -n "$helper" ] || die "POSTGRES_IMAGE is missing in deploy/versions.env"
volumes=${BACKUP_VOLUMES:-secrets agentstate agentstate2 workervault}
project=$(compose config 2>/dev/null | sed -n 's/^name: //p' | head -n 1)
[ -n "$project" ] || die "the compose project name could not be read"
[ -n "$(compose ps -q --status running postgres)" ] || die "the postgres service is not running, start the stack first"
[ "$with_state" -eq 0 ] || [ -n "$(compose ps -q --status running redis)" ] || die "the redis service is not running, start the stack first or pass --skip-state"

stamp=$(date -u +%Y%m%dT%H%M%SZ)
final="$parent/$stamp"
partial="$final.partial"
[ ! -e "$final" ] || die "$final already exists"
mkdir -p "$parent"
rm -rf "$partial"
mkdir "$partial"
work=$(mktemp -d /tmp/waf-backup.XXXXXX)
cleanup() {
  [ "$mode" != gpg ] || gpgconf --homedir "$work/gnupg" --kill all >/dev/null 2>&1 || true
  rm -rf "$work" "$partial"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/gnupg"

encrypt() {
  if [ "$mode" = gpg ]; then
    gpg --homedir "$work/gnupg" --batch --quiet --no-tty --pinentry-mode loopback --passphrase-file "$BACKUP_PASSPHRASE_FILE" --symmetric --cipher-algo AES256 --output -
  elif [ -n "${BACKUP_RECIPIENT:-}" ]; then
    age --encrypt --recipient "$BACKUP_RECIPIENT"
  else
    age --encrypt --recipients-file "$BACKUP_RECIPIENTS_FILE"
  fi
}

store() {
  name=$1
  shift
  rm -f "$work/failed"
  { "$@" || : > "$work/failed"; } | encrypt > "$partial/$name"
  [ ! -e "$work/failed" ] || die "the source command for $name failed, the backup is incomplete and was removed"
  [ -s "$partial/$name" ] || die "$name is empty"
  printf 'file %s %s %s\n' "$(digest "$partial/$name")" "$(wc -c < "$partial/$name" | tr -d ' ')" "$name" >> "$work/files"
}

pack='if tar --help 2>&1 | grep -q numeric-owner; then exec tar --numeric-owner -C /volume -cf - .; else exec tar -C /volume -cf - .; fi'
keys='REDISCLI_AUTH=$(sed -n "s/^requirepass //p" /run/secrets/waf/auth.conf) valkey-cli -h 127.0.0.1 --no-auth-warning'

: > "$work/files"
step "Dumping PostgreSQL in one consistent snapshot"
store postgres.dump.enc compose exec -T --user postgres postgres pg_dump --no-password -U postgres -d waf --format=custom
migrations=$(compose exec -T --user postgres postgres psql --no-password -U postgres -d waf -At -c 'SELECT count(*) FROM waf.schema_migrations' | tr -d '\r')

state_keys=skipped
if [ "$with_state" -eq 1 ]; then
  step "Saving a point-in-time snapshot of the state store"
  store valkey.rdb.enc compose exec -T --user 999:1000 redis sh -c "$keys --rdb -"
  state_keys=$(compose exec -T --user 999:1000 redis sh -c "$keys dbsize" | tr -dc '0-9')
fi

for volume in $volumes; do
  docker volume inspect "${project}_$volume" >/dev/null 2>&1 || die "volume ${project}_$volume does not exist; adjust BACKUP_VOLUMES if this installation has no such volume"
  step "Archiving volume $volume"
  store "volume-$volume.tar.enc" docker run --rm --network none --read-only --cap-drop ALL --cap-add DAC_READ_SEARCH --user 0:0 -v "${project}_$volume:/volume:ro" "$helper" sh -c "$pack"
done

step "Recording the checksum listing of the secrets volume"
store secrets.audit.enc compose --profile setup run --rm -T setup audit

{
  printf 'format 1\n'
  printf 'created %s\n' "$stamp"
  printf 'project %s\n' "$project"
  printf 'encryption %s\n' "$mode"
  printf 'note migrations %s\n' "$migrations"
  printf 'note state-keys %s\n' "$state_keys"
  cat "$work/files"
} > "$partial/MANIFEST"

mv "$partial" "$final"
step "Backup written to $final"
printf 'Every payload file is encrypted; MANIFEST lists SHA-256 checksums of the encrypted files.\n'
printf 'Keep the decryption key outside this machine. Restore with: sh scripts/restore.sh %s\n' "$final"
