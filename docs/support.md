# Support

How to report a problem and what to attach. Security problems are reported privately, see [SECURITY.md](../SECURITY.md); do not attach a support bundle to a public report of a vulnerability.

## Before you report

1. `make preflight` and `sh scripts/stack.sh ps`.
2. The outage sections in [operations.md](operations.md).
3. `make smoke`: it tells whether the request path allows and blocks.

## What a report needs

- What you did, what you expected and what happened, with the time in UTC.
- A request identifier (`req_...`) from the `X-Request-Id` response header if a single request is affected.
- The version: the commit of the working tree, and for an upgraded installation the last lines printed by `scripts/upgrade.sh`.
- The support bundle described below, after you have read its files.

Open an issue in the repository of the project. Do not paste secrets, setup links, session cookies, management keys, customer data or raw request bodies into an issue.

## The support bundle

```
sh scripts/support.sh
sh scripts/support.sh --lines 1000 --output /tmp/bundles
sh scripts/support.sh --include deploy/nginx/conf.d/waf.conf
```

The script writes a directory and an archive `support-<time>.tar.gz` under `.local/support/` (or under `--output`), both readable by the owner only, and prints what it collected: for every file its size, its number of lines and the number of lines in which something was masked. It sends nothing anywhere.

| File | Content |
|---|---|
| `versions.txt` | time, operating system, Docker Engine and Compose versions, source revision and number of modified tracked files, the last upgrade record and rollback points, the image pins of `deploy/versions.env`, the version line of the control plane, agent, worker and adapter binaries |
| `config.txt` | the rendered Compose configuration, masked |
| `services.txt` | `docker compose ps -a` |
| `health.txt` | per container: service, state, health, restart count, start time, image identifier |
| `migrations.txt` | version, name and time of every applied migration |
| `logs/<service>.log` | the last lines of every service, 400 by default, at most 5000 with `--lines` |
| `included/` | files named with `--include`, masked |
| `MANIFEST` | SHA-256, size and name of every file |

A command that fails does not stop the collection; its file says `not available` and carries the masked last lines of the error. A stopped installation still gives versions and configuration.

### What is masked

| In the text | Replaced by |
|---|---|
| values of secret-named settings from `.env` (names ending in `PASSWORD`, `SECRET`, `TOKEN`, `PRIVATE_KEY`, `API_KEY`, `PASSPHRASE`), wherever they appear | `[redacted]` |
| `Authorization` and `Cookie` headers, to the end of the line | `[redacted]` |
| values after names that contain password, passphrase, secret, token, API key or private key | `[redacted]` |
| bearer values | `[redacted]` |
| product tokens: setup, session, CSRF, invitation, ownership, reset, verification, approval tokens, management keys, join tokens | `[token]` |
| e-mail addresses | `[email]` |
| IPv4 addresses, including private ones and subnets | `[ipv4]` |
| IPv6 addresses and hardware addresses | `[ipv6]` |
| PEM blocks | removed |
| any run of 40 or more letters, digits, `+`, `/`, `_`, `-`, in the configuration, the logs and included files | `[long-value]` |

Request identifiers, route identifiers, reason codes, status codes, times and container names stay readable. Image digests stay readable in `versions.txt` and `health.txt`.

After writing, the script searches the whole bundle once more for private keys, network addresses, product tokens and the secret values of `.env`. If it finds any, it deletes the bundle and stops with an error; that is a defect of the script and worth a report of its own.

### What is not collected

Secret files, the secrets volume, the worker vault, agent volumes, backups, `.env`, database rows other than the migration list, the state store, request bodies. The script never mounts a volume, never runs the setup container and never reads a file under `/run/secrets`.

### Files you add

`--include FILE` adds one more text file, masked like the rest. The script refuses the whole run, before it collects anything, when a named file

- is called `.env` or `.env.<anything>` (except `.env.example`), ends in `.pem`, `.key`, `.p12`, `.pfx`, `.jks`, `.kdbx`, `.enc`, `.age` or `.gpg`, is an SSH private key by name, or is a backup `MANIFEST`;
- has `password`, `passphrase`, `secret`, `identity`, `token` or `credential` in its name;
- lies under `.local/`, except the public root certificate `.local/pki/ca.crt`;
- is the key or passphrase file of the backups, under any name;
- contains a private key;
- is a symbolic link, not a regular file, not text, larger than 5 MiB, or absent.

### Limits

- Masking works on patterns. A secret that looks like an ordinary word, a customer name in a route path or a host name in a configuration file is not recognised. Read the files before you send the archive.
- Host names are not masked.
- The script was exercised on the host with a stand-in for the `docker` command (`tests/stage17/host/test_support.py`); it was not run against real containers in the work that produced this document.
