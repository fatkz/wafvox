#!/bin/sh
set -u
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
pin() { sed -n "s/^$1=//p" "$root/deploy/versions.env" | head -n 1; }
dind=$(pin DIND_IMAGE)
ubuntu=$(pin UBUNTU_IMAGE)
[ -n "$dind" ] && [ -n "$ubuntu" ] || { printf 'DIND_IMAGE or UBUNTU_IMAGE is missing in deploy/versions.env\n' >&2; exit 2; }
platform=${PLATFORM:-}
if [ -n "$platform" ]; then
  arch=${platform#linux/}
  set -- --platform "$platform"
else
  arch=$(docker version --format '{{.Server.Arch}}')
  set --
fi
id=wafplatform-$arch-$$
daemon=$id-daemon
client=$id-client
work=/work/wafvox
out="$root/reports/platform"
report="$out/linux-$arch.txt"
logs="$out/linux-$arch"
mkdir -p "$out"
rm -rf "$logs"
mkdir -p "$logs"
status=0
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)

cleanup() {
  docker rm -fv "$client" "$daemon" > /dev/null 2>&1
  docker volume rm "$id-docker" "$id-src" "$id-sock" > /dev/null 2>&1
  rm -f "$out/.$id.list"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

note() { printf '%s\n' "$*" | tee -a "$report"; }
inside() { docker exec "$client" sh -c "$1"; }
as_user() { docker exec -u ubuntu -w "$work" -e HOME=/home/ubuntu "$client" sh -c "$1"; }
check() {
  name=$1
  shift
  printf '==> %s\n' "$name"
  if "$@" > "$logs/$name.log" 2>&1; then
    note "PASS $name"
  else
    note "FAIL $name (exit code $?), last lines:"
    tail -n 30 "$logs/$name.log" | sed 's/^/    /' | tee -a "$report"
    status=1
  fi
}
infra() {
  note "HARNESS ERROR $1"
  tail -n 30 "$logs/harness.log" 2>/dev/null | sed 's/^/    /' | tee -a "$report"
  exit 3
}

: > "$report"
note "Linux clean installation harness, started $started"
note "host daemon: $(docker version --format '{{.Server.Os}}/{{.Server.Arch}} {{.Server.Version}}')"
note "platform: linux/$arch${platform:+ (emulated by request)}"
note "daemon image: $dind"
note "client image: $ubuntu"

docker volume create "$id-docker" > /dev/null && docker volume create "$id-src" > /dev/null && docker volume create "$id-sock" > /dev/null || infra "volumes could not be created"
docker run -d "$@" --privileged --name "$daemon" -e DOCKER_HOST=unix:///sock/docker.sock -v "$id-docker:/var/lib/docker" -v "$id-src:/work" -v "$id-sock:/sock" "$dind" > "$logs/harness.log" 2>&1 || infra "the Docker daemon container did not start"
tries=0
until docker exec "$daemon" docker version > /dev/null 2>&1; do
  tries=$((tries + 1))
  [ "$tries" -le 90 ] || { docker logs "$daemon" > "$logs/harness.log" 2>&1; infra "the inner Docker daemon did not answer within 90 seconds"; }
  sleep 1
done
docker exec "$daemon" chmod 666 /sock/docker.sock || infra "the socket of the inner daemon could not be opened to the client"
docker run -d "$@" --name "$client" --network "container:$daemon" -e DOCKER_HOST=unix:///sock/docker.sock -v "$id-src:/work" -v "$id-sock:/sock" --entrypoint sleep "$ubuntu" infinity >> "$logs/harness.log" 2>&1 || infra "the Ubuntu client container did not start"

printf '==> Installing the client tools\n'
docker cp "$daemon:/usr/local/bin/docker" - | docker cp - "$client:/usr/local/bin/" >> "$logs/harness.log" 2>&1 || infra "the docker command could not be copied from the daemon image"
inside 'mkdir -p /usr/local/libexec/docker' || infra "the plugin folder could not be created"
docker cp "$daemon:/usr/local/libexec/docker/cli-plugins" - | docker cp - "$client:/usr/local/libexec/docker/" >> "$logs/harness.log" 2>&1 || infra "the compose and buildx plugins could not be copied from the daemon image"
inside 'apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends make curl ca-certificates git' >> "$logs/harness.log" 2>&1 || infra "make, curl and git could not be installed from the Ubuntu archive"
note "client tools: $(inside 'docker --version; docker compose version; docker buildx version' | tr '\n' ';')"
note "client packages from the Ubuntu archive: $(inside "dpkg-query -W -f '\${Package}=\${Version} ' make curl git ca-certificates")"
note "inner daemon: $(inside "docker version --format '{{.Server.Os}}/{{.Server.Arch}} {{.Server.Version}}'")"

printf '==> Copying the working tree\n'
(
  cd "$root" || exit 1
  git ls-files -co --exclude-standard | while IFS= read -r file; do
    [ -f "$file" ] && printf '%s\n' "$file"
  done > "$out/.$id.list"
  COPYFILE_DISABLE=1 tar -cf - -T "$out/.$id.list"
) | docker exec -i "$client" sh -c "mkdir -p $work && tar -xf - -C $work --no-same-owner" >> "$logs/harness.log" 2>&1 || infra "the working tree could not be copied"
note "working tree: $(wc -l < "$out/.$id.list" | tr -d ' ') files from git ls-files -co --exclude-standard"
inside "chown -R ubuntu:ubuntu $work" || infra "the working tree could not be given to the ubuntu user"
as_user 'rm -f .env' || infra "the copied .env could not be removed"

restricted=$(as_user 'find go.mod go.sum cmd internal migrations tests tools deploy -type f ! -perm -004 | wc -l' | tr -d ' ')
if [ "${restricted:-0}" -gt 0 ]; then
  check preflight-names-closed-files as_user 'out=$(sh scripts/preflight.sh 2>&1); printf "%s\n" "$out"; printf "%s\n" "$out" | grep -q "MISSING: Source files are not readable"'
else
  note "SKIP preflight-names-closed-files (the copied tree has no file closed to other users)"
fi
as_user 'chmod -R go+rX,go-w .' || infra "permissions of the copy could not be set like a fresh checkout"
as_user 'git init -q && git add -A && git -c user.name=harness -c user.email=harness@example.com commit -q -m tree' >> "$logs/harness.log" 2>&1 || infra "the copy could not be turned into a repository"
note "owner of the tree: $(inside "stat -c %U:%G $work"), commands run as $(as_user 'id -un'), umask of a fresh checkout simulated with chmod go+rX"

check preflight as_user 'make preflight'
check vcs-failure-reproduced as_user 'out=$(sh scripts/tools.sh -e GOFLAGS=-mod=readonly gotools go build ./... 2>&1); printf "%s\n" "$out"; printf "%s\n" "$out" | grep -q "error obtaining VCS status"'
check tools-go-build as_user 'sh scripts/tools.sh gotools go build ./...'
check tools-file-ownership as_user 'sh scripts/tools.sh webtools sh -c "mkdir -p test-results/platform && touch test-results/platform/probe" && owner=$(stat -c %U web/test-results/platform/probe) && printf "owner %s\n" "$owner" && [ "$owner" = ubuntu ] && rm -rf web/test-results/platform'
check clean-install as_user 'sh tests/platform/install.sh'
inside "cd $work/reports/platform/install 2>/dev/null && tar -cf - *.log" 2>/dev/null | tar -xf - -C "$logs" 2>/dev/null
for file in "$logs"/*.log; do
  [ -f "$file" ] || continue
  sed 's/token=[A-Za-z0-9_-]*/token=[redacted]/g' "$file" > "$file.clean" && mv "$file.clean" "$file"
done
check removal as_user 'sh scripts/compose.sh --profile setup down --volumes --remove-orphans'

note "finished $(date -u +%Y-%m-%dT%H:%M:%SZ)"
if [ "$status" -eq 0 ]; then
  note "RESULT PASS"
else
  note "RESULT FAIL"
fi
exit "$status"
