#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
exec docker compose --env-file "$root/deploy/versions.env" -f "$root/deploy/compose/tools.yml" run --rm -T --quiet-pull "$@"
