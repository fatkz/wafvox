#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
config="$root/.env"
[ -f "$config" ] || config="$root/.env.example"
case "${1:-}" in
  run)
    AGENT_MESH_ADDRESS=
    AGENT2_MESH_ADDRESS=
    LAB_MESH_ADDRESS=
    export AGENT_MESH_ADDRESS AGENT2_MESH_ADDRESS LAB_MESH_ADDRESS
    ;;
esac
exec docker compose --project-directory "$root" --env-file "$root/deploy/versions.env" --env-file "$config" -f "$root/docker-compose.yml" -f "$root/deploy/compose/test.yml" "$@"
