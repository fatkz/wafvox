# Supported platforms

wafvox installs and runs with Docker Compose on Linux and macOS. Windows is not supported.

| Host | Processor | Docker | Status |
|---|---|---|---|
| Linux (Ubuntu, Debian, Fedora and similar) | x86_64 (amd64) | Docker Engine 28.0 or later with the Compose plugin | supported, verified by the clean-installation job of CI on ubuntu-24.04 (Docker 28.0.4, Compose 2.38.2), which runs on every push |
| Linux (Ubuntu, Debian, Fedora and similar) | arm64 | Docker Engine 28.0 or later with the Compose plugin | supported, verified in a Linux userland on an arm64 virtual machine, not on arm64 hardware |
| macOS | Apple Silicon (arm64) | Docker Desktop, OrbStack or Colima | supported, this is the development machine |
| macOS | Intel (amd64) | Docker Desktop, OrbStack or Colima | expected to work, not verified on Intel hardware |

Every image in `deploy/versions.env` is pinned to a multi-platform index that contains both `linux/amd64` and `linux/arm64`, so Docker pulls the variant of the host on its own.

## Prerequisites

The installation commands (`make demo`, `make admin`, `make smoke`, `make up`, `make down`, `make build`) need only these programs on the host:

| Program | Minimum | Why |
|---|---|---|
| Docker Engine | 28.0 | the internal networks use the bridge option `gateway_mode_ipv4=isolated`, which Docker Engine 27 rejects with `unknown gateway mode isolated` |
| Docker Compose plugin | 2.26 | `docker compose` with volume subpaths and `--wait` |
| GNU Make | 3.81 | the version shipped with macOS |
| POSIX shell and base tools | as shipped by the system | `sh`, `cp`, `chmod`, `mkdir`, `mv`, `grep`, `sed`, `cut`, `tr`, `head`, `tail`, `find`, `uname` |

Go, Node, PostgreSQL, OpenSSL and the browser tests run inside containers. `make preflight` checks the versions above and names whatever is missing.

`curl` is used only by `tests/platform/install.sh`. Python 3.10 or later, `git`, `gpg` or `age` are needed only for development and operations scripts (the stage suites, the gate, backups, upgrades and drills), not for the installation.

### macOS

- Docker Desktop, OrbStack or Colima. The development machine runs Colima with 8 CPUs, 8 GiB of memory and a 40 GiB disk; smaller virtual machines were not measured.
- Install GNU Make with the Xcode command line tools (`xcode-select --install`); it provides GNU Make 3.81, which is enough.
- File ownership needs no care: the virtual machine shares the working tree with the user's identity.

### Linux

- Docker Engine from the Docker repositories (https://docs.docker.com/engine/install/) with the `docker-compose-plugin` package, and the user in the `docker` group (or `sudo` for every command).
- Distribution packages of Docker may be older than 28.0; `make preflight` refuses them.
- The services read the source tree under their own user ids (for example the NGINX entry runs as user 101). A checkout made with the usual umask 022 is readable. With a stricter umask `make preflight` names the closed files and the command that opens them for reading: `chmod o+rx . && chmod -R o+rX cmd internal migrations tests tools deploy go.mod go.sum`.
- Tool containers that write into the working tree (`gofmt -w`, Prettier, Playwright results under `web/test-results/`) run as root and hand every file they create back to the owner of the working tree when they finish, so the host user can change and delete them.
- Rootless Docker was not tested.

## Building the images for another architecture

The Go services cross-compile: the build stage of `deploy/docker/core.Dockerfile` runs on the platform of the builder and produces binaries for `TARGETOS` and `TARGETARCH`, so a build for the other architecture costs about as much as a native one. The panel image (`web/Dockerfile`) is built on the target platform, because `npm ci` installs native packages for the platform it runs on; on a host of the other architecture that build runs under emulation and takes several minutes.

```
docker buildx build --platform linux/amd64 -f deploy/docker/core.Dockerfile --build-arg GO_IMAGE=... --build-arg RUNTIME_IMAGE=... --target control .
```

## What was verified and how

| Check | Where | Evidence |
|---|---|---|
| Every pinned image is an index with `linux/amd64` and `linux/arm64` | `docker buildx imagetools inspect` for each line of `deploy/versions.env` | all ten product images and the two harness images list both platforms |
| Every image builds for `linux/amd64` | macOS arm64 with Colima, `docker buildx build --platform linux/amd64` | `reports/platform/amd64-build.txt`: the six Go images and the panel build, every Go binary carries the x86-64 ELF machine field, the panel runs `node` as `linux/x64` |
| Clean installation on Linux arm64 | `tests/platform/linux.sh` on the arm64 Colima virtual machine: a Docker 29.10 daemon in a `docker:dind` container and an Ubuntu 24.04 client in its network namespace, the working tree owned by an ordinary user and copied in with `git ls-files -co --exclude-standard` | `reports/platform/linux-arm64.txt`: preflight, the former CI failure reproduced and fixed, file ownership of tool containers, `make demo`, `make smoke`, setup status `GET /api/v1/setup`, the printed setup link answering 200 on the panel, `make down`, removal |
| Clean installation on Linux x86_64 | GitHub Actions job `install` of `.github/workflows/ci.yml` on ubuntu-24.04, on pushes to `main` and on pull requests | run 50534703440 on commit 78dcfce (19 December 2026): Docker 28.0.4, Compose 2.38.2, GNU Make 4.3; `make demo`, `make smoke`, `GET /api/v1/setup` answered `{"needed":true}`, the printed setup link pointed at the panel and answered 200, `make down`; 4 min 35 s. The run before it (50533754496) failed and led to the Compose fix below. Logs are uploaded as `install-<sha>` when the job fails |
| Daily use on macOS arm64 | the development machine (Colima) | the development stack and the stage suites |
| Docker Engine 27 rejects the isolated gateway mode | `docker:27.5.1-dind` | `failed to parse com.docker.network.bridge.gateway_mode_ipv4 value: isolated (unknown gateway mode isolated)` |
| The Compose configuration is the same on Compose 2.26.0, 2.38.2 and 5.8.1 | `docker compose config --format json` of the demo and test profiles rendered by the three released binaries | the first CI run on ubuntu-24.04 (Compose 2.38.2) failed with `Bind for 127.0.0.1:9447 failed: port is already allocated`: `labworker2` took the published port of `worker` because Compose 2.x drops the `!reset` tag of a key copied through a YAML merge key. `labworker2` now extends `labworker` and resets its ports itself; after the change no host port is published twice on any of the three versions and the services differ only in their absolute paths |

Not verified: macOS on Intel hardware, Linux on arm64 hardware (only an arm64 virtual machine), Fedora and Debian hosts (only Ubuntu 24.04 userlands), rootless Docker, Docker Desktop and OrbStack (only Colima).

## Running the Linux harness

```
make platform-linux
PLATFORM=linux/amd64 sh tests/platform/linux.sh
```

The harness needs only Docker on the host. It leaves the running development stack alone, uses its own privileged daemon container with its own storage volume, writes `reports/platform/linux-<arch>.txt` with the logs under `reports/platform/linux-<arch>/`, and removes its containers and volumes when it ends. A full run downloads and builds every image inside the inner daemon, so it needs room in the Docker storage for a second copy of the images and build cache; that storage is released when the run ends. `PLATFORM=linux/amd64` runs the same steps under emulation on an arm64 host and takes much longer.

## Continuous integration

`.github/workflows/ci.yml` runs on pushes to `main` and on pull requests:

- `checks`: preflight, gate self-tests, shell syntax, Go formatting, vet and build, licences, the secret, comment and language scans, web type check, lint and formatting.
- `install`: the clean installation of `tests/platform/install.sh` on ubuntu-24.04.

The full gate (`make verify`, several hours) runs only when the workflow is started by hand (`workflow_dispatch`).
