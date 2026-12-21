#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
umask 077

compose() { sh "$root/scripts/compose.sh" "$@"; }
step() { printf '==> %s\n' "$1"; }
die() { printf 'support error: %s\n' "$1" >&2; exit 1; }

usage() {
  printf 'usage: support.sh [--output DIR] [--lines N] [--include FILE]...\n'
  printf '  Collects a redacted support bundle: versions, rendered configuration, health and recent logs.\n'
  printf '  --output DIR    parent directory of the bundle, default %s\n' "$root/.local/support"
  printf '  --lines N       log lines per service, default 400, at most 5000\n'
  printf '  --include FILE  add one more text file; secret files are refused and nothing is collected\n'
  printf 'Secrets, tokens, e-mail addresses and network addresses are masked. Nothing is sent anywhere.\n'
  exit 2
}

parent="$root/.local/support"
lines=400
work=$(mktemp -d /tmp/waf-support.XXXXXX)
bundle=
archive=
finished=0
cleanup() {
  rm -rf "$work"
  if [ "$finished" -ne 1 ]; then
    [ -z "$bundle" ] || rm -rf "$bundle"
    [ -z "$archive" ] || rm -f "$archive"
  fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
: > "$work/includes"
while [ $# -gt 0 ]; do
  case "$1" in
    --output) [ $# -ge 2 ] || usage; parent=$2; shift 2 ;;
    --lines) [ $# -ge 2 ] || usage; lines=$2; shift 2 ;;
    --include)
      [ $# -ge 2 ] || usage
      [ "$(printf '%s\n' "$2" | wc -l | tr -d ' ')" = 1 ] || die "--include takes one file name without line breaks"
      printf '%s\n' "$2" >> "$work/includes"
      shift 2
      ;;
    *) usage ;;
  esac
done
case "$lines" in ""|*[!0-9]*) die "--lines takes a number" ;; esac
[ "$lines" -ge 1 ] && [ "$lines" -le 5000 ] || die "--lines must be between 1 and 5000"

if command -v sha256sum >/dev/null 2>&1; then
  digest() { sha256sum "$1" | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
  digest() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
else
  die "sha256sum or shasum is required"
fi

refuse() { die "refusing to include $1: $2. Nothing was collected"; }

same_file() { [ -n "$2" ] && [ -e "$2" ] && [ "$1" -ef "$2" ]; }

check_include() {
  file=$1
  [ -e "$file" ] || refuse "$file" "it does not exist"
  [ ! -L "$file" ] || refuse "$file" "it is a symbolic link"
  [ -f "$file" ] || refuse "$file" "it is not a regular file"
  name=$(basename -- "$file")
  case "$name" in
    .env.example) ;;
    .env|.env.*|*.pem|*.key|*.p12|*.pfx|*.jks|*.kdbx|*.enc|*.age|*.gpg|id_rsa*|id_ed25519*|id_ecdsa*|MANIFEST) refuse "$file" "files with this name hold secrets or backup material" ;;
  esac
  case "$name" in
    *[Pp]assphrase*|*[Pp]assword*|*[Ss]ecret*|*[Ii]dentity*|*[Tt]oken*|*[Cc]redential*) refuse "$file" "its name says that it holds a secret" ;;
  esac
  absolute=$(CDPATH= cd -- "$(dirname -- "$file")" && pwd)/$name
  case "$absolute" in
    "$root/.local/pki/ca.crt") ;;
    "$root/.local/"*) refuse "$file" "everything under .local/ is local state, backups or keys" ;;
  esac
  for key in "${BACKUP_PASSPHRASE_FILE:-}" "${BACKUP_IDENTITY_FILE:-}"; do
    ! same_file "$file" "$key" || refuse "$file" "it is the key of the backups"
  done
  size=$(wc -c < "$file" | tr -d ' ')
  [ "$size" -le 5242880 ] || refuse "$file" "it is larger than 5 MiB"
  if LC_ALL=C grep -q -e 'PRIVATE KEY' -e 'AGE-SECRET-KEY-' "$file"; then
    refuse "$file" "it contains a private key"
  fi
  if [ -s "$file" ] && ! LC_ALL=C grep -Iq . "$file"; then
    refuse "$file" "it is not a text file"
  fi
}

while IFS= read -r file; do
  check_include "$file"
done < "$work/includes"

command -v docker >/dev/null 2>&1 || die "the docker command was not found"

stamp=$(date -u +%Y%m%dT%H%M%SZ)
[ ! -e "$parent/$stamp" ] || die "$parent/$stamp already exists"
mkdir -p "$parent"
bundle="$parent/$stamp"
archive="$parent/support-$stamp.tar.gz"
mkdir "$bundle" "$bundle/logs"

: > "$work/needles"
if [ -f "$root/.env" ]; then
  sed -n -E 's/^[A-Za-z0-9_]*(PASSWORD|SECRET|TOKEN|PRIVATE_KEY|API_KEY|PASSPHRASE)=(.{4,})$/\2/p' "$root/.env" >> "$work/needles"
fi

mask_light() {
  awk -v file="$work/needles" '
    BEGIN { while ((getline line < file) > 0) if (length(line) >= 4) needle[++count] = line }
    {
      for (i = 1; i <= count; i++) {
        while ((at = index($0, needle[i])) > 0) $0 = substr($0, 1, at - 1) "[redacted]" substr($0, at + length(needle[i]))
      }
      print
    }' | sed -E \
    -e '/-----BEGIN /,/-----END /d' \
    -e 's/(([Aa]uthorization|AUTHORIZATION|[Cc]ookie|COOKIE)[A-Za-z-]*"?[[:space:]]*[:=][[:space:]]*).*/\1[redacted]/' \
    -e 's/([Bb]earer[[:space:]]+)[A-Za-z0-9._~+\/=-]+/\1[redacted]/g' \
    -e 's/(([Pp]ass(word|wd|phrase)|PASS(WORD|WD|PHRASE)|[Ss]ecret|SECRET|[Tt]oken|TOKEN|[Aa]pi[_-]?[Kk]ey|API[_-]?KEY|[Pp]rivate[_-]?[Kk]ey|PRIVATE[_-]?KEY)[A-Za-z0-9_.-]*"?[[:space:]]*[:=][[:space:]]*)("[^"]*"|[^[:space:],;&"]+)/\1[redacted]/g' \
    -e 's/(apr|csrf|inv|own|rst|ses|set|vfy|wafk|wafj)_[A-Za-z0-9_-]{20,}/[token]/g' \
    -e 's/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/[email]/g' \
    -e 's/([0-9]{1,3}\.){3}[0-9]{1,3}/[ipv4]/g' \
    -e 's/([0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{1,4}/[ipv6]/g' \
    -e 's/[0-9A-Fa-f]{0,4}(:[0-9A-Fa-f]{1,4})*::([0-9A-Fa-f]{1,4}(:[0-9A-Fa-f]{1,4})*)?/[ipv6]/g'
}

mask() {
  mask_light | sed -E -e 's/[A-Za-z0-9+\/_-]{40,}/[long-value]/g'
}

store() {
  target=$1
  shift
  if "$@" > "$work/raw" 2> "$work/err"; then
    mask < "$work/raw" > "$bundle/$target"
  else
    {
      printf 'not available: the command failed\n'
      mask < "$work/err" | tail -n 5
    } > "$bundle/$target"
  fi
  rm -f "$work/raw" "$work/err"
}

step "Collecting versions"
{
  printf 'collected %s\n' "$stamp"
  printf 'system %s\n' "$(uname -srm)"
  printf 'docker engine %s\n' "$(docker version --format '{{.Server.Version}}' 2>/dev/null || printf 'not available')"
  printf 'docker compose %s\n' "$(docker compose version --short 2>/dev/null || printf 'not available')"
  if [ -d "$root/.git" ] && command -v git >/dev/null 2>&1; then
    printf 'source revision %s\n' "$(git -C "$root" rev-parse HEAD 2>/dev/null || printf 'not available')"
    printf 'modified tracked files %s\n' "$(git -C "$root" status --porcelain --untracked-files=no 2>/dev/null | wc -l | tr -d ' ')"
  else
    printf 'source revision not available, no git metadata\n'
  fi
  if [ -f "$root/.local/upgrade/installed" ]; then
    printf 'last upgrade record:\n'
    sed 's/^/  /' "$root/.local/upgrade/installed"
  fi
  if [ -d "$root/.local/upgrade/points" ]; then
    for point in "$root/.local/upgrade/points"/*; do
      [ -f "$point/state" ] || continue
      printf 'rollback point %s: from %s, steps %s\n' "$(basename "$point")" "$(sed -n 's/^from-label //p' "$point/state" | head -n 1)" "$(tr '\n' ' ' < "$point/steps" 2>/dev/null)"
    done
  fi
  printf 'image pins:\n'
  sed 's/^/  /' "$root/deploy/versions.env"
} | mask_light > "$bundle/versions.txt"
for service in control agent worker adapter; do
  if [ -n "$(compose ps -q --status running "$service" 2>/dev/null)" ]; then
    printf '%s binary: %s\n' "$service" "$(compose exec -T "$service" "/app/$service" version 2>/dev/null | head -n 1 || printf 'not available')"
  else
    printf '%s binary: not available, the service is not running\n' "$service"
  fi
done | mask_light >> "$bundle/versions.txt"

step "Rendering the configuration without secrets"
store config.txt compose config

step "Collecting health"
store services.txt compose ps -a
{
  for id in $(compose ps -aq 2>/dev/null); do
    docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}} state={{.State.Status}} health={{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} restarts={{.RestartCount}} started={{.State.StartedAt}} image={{.Image}}' "$id" 2>/dev/null || printf 'not available: a container could not be inspected\n'
  done
} | LC_ALL=C sort | mask_light > "$bundle/health.txt"
[ -s "$bundle/health.txt" ] || printf 'not available: no container of this project was found\n' > "$bundle/health.txt"
if [ -n "$(compose ps -q --status running postgres 2>/dev/null)" ]; then
  store migrations.txt compose exec -T --user postgres postgres psql --no-password -U postgres -d waf -At -F ' ' -c 'SELECT version, name, applied_at FROM waf.schema_migrations ORDER BY version'
else
  printf 'not available: the postgres service is not running\n' > "$bundle/migrations.txt"
fi

step "Collecting the last $lines log lines of every service"
for service in $(compose config --services 2>/dev/null | LC_ALL=C sort); do
  case "$service" in *[!A-Za-z0-9_-]*) continue ;; esac
  store "logs/$service.log" compose logs --no-color --no-log-prefix --timestamps --tail "$lines" "$service"
done

if [ -s "$work/includes" ]; then
  step "Adding the files named with --include"
  mkdir "$bundle/included"
  number=0
  while IFS= read -r file; do
    number=$((number + 1))
    mask < "$file" > "$bundle/included/$number-$(basename -- "$file" | tr -c 'A-Za-z0-9._\n-' '_')"
  done < "$work/includes"
fi

step "Checking the bundle for anything that should have been masked"
leaks=
if LC_ALL=C grep -rIl -e 'PRIVATE KEY' -e 'AGE-SECRET-KEY-' "$bundle" >/dev/null 2>&1; then
  leaks="$leaks private-key"
fi
if LC_ALL=C grep -rIlE '([0-9]{1,3}\.){3}[0-9]{1,3}' "$bundle" >/dev/null 2>&1; then
  leaks="$leaks network-address"
fi
if LC_ALL=C grep -rIlE '(apr|csrf|inv|own|rst|ses|set|vfy|wafk|wafj)_[A-Za-z0-9_-]{20,}' "$bundle" >/dev/null 2>&1; then
  leaks="$leaks token"
fi
if [ -s "$work/needles" ] && LC_ALL=C grep -rIlF -f "$work/needles" "$bundle" >/dev/null 2>&1; then
  leaks="$leaks configured-secret"
fi
[ -z "$leaks" ] || die "the bundle still contained:$leaks. It was deleted; report this as a defect of scripts/support.sh"

(
  cd "$bundle"
  find . -type f ! -name MANIFEST | LC_ALL=C sort | while IFS= read -r file; do
    file=${file#./}
    printf 'file %s %s %s\n' "$(digest "$file")" "$(wc -c < "$file" | tr -d ' ')" "$file"
  done > MANIFEST
)
COPYFILE_DISABLE=1 tar -czf "$archive" -C "$parent" "$stamp"
chmod 600 "$archive"
finished=1

printf '\n'
printf 'Collected (bytes, lines, masked lines, file):\n'
(
  cd "$bundle"
  find . -type f ! -name MANIFEST | LC_ALL=C sort | while IFS= read -r file; do
    file=${file#./}
    masked=$(LC_ALL=C grep -c -E '\[(redacted|token|email|ipv4|ipv6|long-value)\]' "$file" || true)
    printf '  %8s %6s %6s  %s\n' "$(wc -c < "$file" | tr -d ' ')" "$(wc -l < "$file" | tr -d ' ')" "$masked" "$file"
  done
)
printf 'Not collected: secret files, the secrets volume, database rows other than the migration list, backups, .env.\n'
printf 'Directory  %s\n' "$bundle"
printf 'Archive    %s\n' "$archive"
printf 'Read the files before you send the archive. This script sends nothing.\n'
