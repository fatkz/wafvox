#!/bin/sh
set -u
missing=0
ok() { printf 'OK: %s\n' "$1"; }
bad() { printf 'MISSING: %s\n' "$1"; missing=1; }
at_least() {
  have_major=$(printf '%s' "$1" | cut -d. -f1 | tr -cd '0-9')
  have_minor=$(printf '%s' "$1" | cut -d. -f2 | tr -cd '0-9')
  [ -n "$have_major" ] || return 1
  [ -n "$have_minor" ] || have_minor=0
  [ "$have_major" -gt "$2" ] && return 0
  [ "$have_major" -eq "$2" ] && [ "$have_minor" -ge "$3" ] && return 0
  return 1
}
if ! command -v docker >/dev/null 2>&1; then
  bad "Docker Engine (docker command not found). To install see https://docs.docker.com/engine/install/"
else
  engine=$(docker version --format '{{.Server.Version}}' 2>/dev/null || true)
  if [ -z "$engine" ]; then
    bad "Docker Engine is not running or access is denied (docker version could not reach the server)"
  elif at_least "$engine" 28 0; then
    ok "Docker Engine $engine"
  else
    bad "Docker Engine $engine is too old, at least 28.0 is required"
  fi
  compose=$(docker compose version --short 2>/dev/null || true)
  compose=${compose#v}
  if [ -z "$compose" ]; then
    bad "Docker Compose plugin (docker compose command does not work). To install see https://docs.docker.com/compose/install/"
  elif at_least "$compose" 2 26; then
    ok "Docker Compose $compose"
  else
    bad "Docker Compose $compose is too old, at least 2.26 is required"
  fi
fi
if ! command -v make >/dev/null 2>&1; then
  bad "GNU Make (make command not found)"
else
  mk=$(make --version 2>/dev/null | head -n 1)
  case "$mk" in
    "GNU Make"*) ok "$mk" ;;
    *) bad "GNU Make (the make found is not GNU)" ;;
  esac
fi
if [ "$(uname -s 2>/dev/null)" = Linux ]; then
  root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
  closed=$(cd "$root" && { find . -prune ! -perm -005 -print; find go.mod go.sum cmd internal migrations tests tools deploy \( -name node_modules -o -name __pycache__ \) -prune -o \( -type d ! -perm -005 -print \) -o \( -type f ! -perm -004 -print \); } 2>/dev/null | head -n 3)
  if [ -n "$closed" ]; then
    bad "Source files are not readable by other users, the services read them under their own user ids, for example: $(printf '%s' "$closed" | tr '\n' ' ')Run: chmod o+rx . && chmod -R o+rX cmd internal migrations tests tools deploy go.mod go.sum"
  else
    ok "Source files are readable by the service users"
  fi
fi
if [ "$missing" -ne 0 ]; then
  printf 'Installation cannot start until the prerequisites are met.\n'
  exit 1
fi
printf 'The first run needs an internet connection to download images and dependencies.\n'
