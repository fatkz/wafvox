import json
import os

import lib

ROOT = lib.ROOT


def settings():
    values = {}
    path = ROOT / ".env"
    if not path.is_file():
        path = ROOT / ".env.example"
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


def control_port():
    return int(os.environ.get("CONTROL_PORT") or settings().get("CONTROL_PORT") or 8443)


def audit():
    proc = lib.compose("--profile", "setup", "run", "--rm", "-T", "setup", "audit")
    if proc.returncode != 0:
        raise RuntimeError("setup audit could not be read " + proc.stderr[-500:])
    return [json.loads(line) for line in proc.stdout.splitlines() if line.startswith("{")]


def containers():
    ids = lib.compose("ps", "-aq").stdout.split()
    if not ids:
        raise RuntimeError("no running containers")
    proc = lib.sh(["docker", "inspect", *ids])
    if proc.returncode != 0:
        raise RuntimeError("container details could not be read")
    return json.loads(proc.stdout)


def service_of(container):
    return container["Config"]["Labels"].get("com.docker.compose.service", "")


def project_of(container):
    return container["Config"]["Labels"].get("com.docker.compose.project", "")


def networks():
    project = project_of(containers()[0])
    ids = lib.sh(["docker", "network", "ls", "-q", "--filter", "label=com.docker.compose.project=" + project]).stdout.split()
    return json.loads(lib.sh(["docker", "network", "inspect", *ids]).stdout)


def psql(statement):
    return lib.compose("exec", "-T", "postgres", "psql", "-U", "postgres", "-d", "waf", "-v", "ON_ERROR_STOP=1", "-Atc", statement)
