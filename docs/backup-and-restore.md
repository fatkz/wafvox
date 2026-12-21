# Backup and restore

`scripts/backup.sh` and `scripts/restore.sh` back up and restore the Docker Compose installation. They cover the database, the state store, the secrets volume and the local state of the agents and the worker.

Status of the evidence: the control flow of both scripts is exercised on the host by `tests/stage15/host/test_backup.py` with a stand-in for the `docker` command and real `gpg` encryption. The scripts have **not** been run against real containers in this repository. The commands that talk to PostgreSQL, Valkey and the volumes are listed under "First real run" and must be verified there before the scripts are relied on.

## What is saved

| Part | File in the backup | How it is taken | Why |
|---|---|---|---|
| PostgreSQL database `waf` | `postgres.dump.enc` | `pg_dump --format=custom` through the running `postgres` container; one transaction snapshot, so the dump is consistent while the stack serves | accounts, sites, agents, certificates, policy versions, connector versions, audit |
| State store (Valkey) | `valkey.rdb.enc` | point-in-time snapshot streamed with `valkey-cli --rdb -` from the running `redis` container | active restrictions, session revocations, external action queue, connector registry and the ledger of entries written to provider firewalls |
| Volume `secrets` | `volume-secrets.tar.enc` | `tar` in a one-off container, read-only mount, no network | root certificate, service certificates, database and state store passwords, policy signing key, agent certificate authority |
| Volumes `agentstate`, `agentstate2` | `volume-agentstate.tar.enc`, `volume-agentstate2.tar.enc` | same | agent identities, last verified policy bundles, sequence numbers |
| Volume `workervault` | `volume-workervault.tar.enc` | same | provider credentials |
| Checksum listing of the secrets volume | `secrets.audit.enc` | `setup audit`: path, mode, owner and SHA-256 of every file | verification after restore |
| `MANIFEST` | clear text | | format, time, project, encryption method, SHA-256 and size of every encrypted file, number of migrations and of state keys |

The volume list can be changed with `BACKUP_VOLUMES`. Volumes of the test overlay are not saved.

### Decision on the state store

The state store is backed up and restored, not rebuilt. Restrictions, queues and the membership ledger exist only there; without the ledger the product no longer knows which entries it wrote to a provider firewall and cannot remove them when they expire. Counters and replay records in the snapshot are short-lived; keys that expired since the backup are dropped when the snapshot is loaded.

`--skip-state` exists on both scripts for the case that an empty state store is wanted. After such a restore no restriction is active, queued external actions are gone and provider entries that were written before must be checked by hand in the provider consoles.

Held uploads in the agent quarantine are part of the agent state volumes, but an agent empties its quarantine at every start, so they do not survive a restore.

## Encryption

Nothing is written unless exactly one encryption setting is present. Every payload is piped from the container into the encryption program; no clear text file is created on the host. The directory and the files are created with mode 0700 and 0600.

| Setting | Program | Meaning |
|---|---|---|
| `BACKUP_RECIPIENT` | `age` | public key of the operator (`age1...`); only the matching identity can decrypt |
| `BACKUP_RECIPIENTS_FILE` | `age` | file with several public keys |
| `BACKUP_PASSPHRASE_FILE` | `gpg` | file with a passphrase chosen by the operator, AES-256; the file must not be readable by group or others |

The key or passphrase is supplied by the operator and is never stored in the backup or in the repository. A backup is useless without it, and a backup together with it opens the whole installation. Keep them apart.

`MANIFEST` is not encrypted and not signed. Its checksums detect damage and accidental mix-ups. Protection against deliberate changes comes from the authenticated encryption of the payload files; an attacker who can rewrite the backup can still remove it.

## Making a backup

```
BACKUP_PASSPHRASE_FILE=/secure/place/passphrase sh scripts/backup.sh
BACKUP_RECIPIENT=age1... sh scripts/backup.sh --output /mnt/backups
```

The stack must be running. The result is a directory named after the UTC time, by default under `.local/backups/`. While the backup is being written the directory ends in `.partial`; if any source command fails, the partial directory is removed and the script exits with an error. A backup is therefore either complete or absent.

Copy the directory off the machine. Retention and off-site storage are the operator's responsibility; the script does not delete old backups.

## Restoring

```
BACKUP_PASSPHRASE_FILE=/secure/place/passphrase sh scripts/restore.sh .local/backups/20261218T101500Z
```

The script works in this order and stops at the first failure.

1. Reads `MANIFEST` and checks size and SHA-256 of every listed file. Nothing has been touched yet.
2. Decrypts the checksum listing to prove that the key opens the backup. Nothing has been touched yet.
3. Checks that the installation is empty: no running service of the project, and the volumes `pgdata`, `redisdata` and every saved volume are absent or empty. Otherwise it refuses and changes nothing.
4. Builds the images and creates the empty volumes (`docker compose up --no-start`).
5. Unpacks the saved volumes with their owners and modes.
6. Runs `setup audit` on the restored secrets volume and compares the result with the listing from the backup. Any difference in path, mode, owner or content stops the restore before a service starts.
7. Loads the state store snapshot in a one-off Valkey process that is bound to the loopback address, switches the append-only file on so that the regular configuration finds the data, and stops it.
8. Starts PostgreSQL and Valkey, runs the migration command to create the database roles with the restored passwords, drops the freshly created schema and loads the dump with `pg_restore --single-transaction --exit-on-error`.
9. Runs the migration command again. It verifies the checksums of the restored migrations against the running version, applies newer ones, and stops if the dump is newer than the binaries.
10. Starts every service with `scripts/stack.sh up` and waits for the health checks.
11. Prints the migration count and the number of state keys next to the values recorded at backup time.

Then run `sh scripts/smoke.sh` (or `make smoke`) and sign in to the panel.

### Refusal and `--overwrite`

Without a flag the script never deletes anything. If the installation is not empty it prints what it found and exits. `--overwrite` is the explicit request to replace the installation: the script stops the stack, deletes the volumes `pgdata`, `redisdata` and every volume contained in the backup, and continues with step 4. The data that was there is gone. Take a backup of the current state first if it has any value.

### What a restore does not bring back

- Entries on provider firewalls. The ledger is restored; the worker reconciles it with the providers at start and every five minutes, in live mode only.
- Agent certificates that were issued after the backup. An agent that renewed its certificate later is unknown to the restored database and must be enrolled again.
- Policy versions published after the backup. An agent whose state volume holds a newer sequence number than the restored control plane rejects older bundles; publish a new version after the restore.
- Account changes made after the backup. Panel sessions and passwords are rows of the database and return to their state at backup time.

## Verification steps after a restore

| Check | Command | Expected |
|---|---|---|
| Archive integrity | done by the script, step 1 | no checksum error |
| Secrets identical | done by the script, step 6 | "identical to the recorded listing" |
| Schema matches the binaries | done by the script, step 9 | second migration run succeeds |
| Services healthy | `sh scripts/stack.sh ps` | every service healthy |
| Request path | `sh scripts/smoke.sh` | allow and block proven against the origin counter |
| Same root certificate | compare `.local/pki/ca.crt` with the copy kept by clients | identical |
| Agents connected | panel, agent list | both demo agents are shown as connected |

## First real run

These commands were written from the compose file and the image documentation and have not been executed here. Run them once on a disposable installation.

```
make up
BACKUP_PASSPHRASE_FILE=/secure/place/passphrase sh scripts/backup.sh
sh scripts/compose.sh exec -T --user postgres postgres pg_dump --no-password -U postgres -d waf --format=custom | wc -c
sh scripts/compose.sh exec -T --user 999:1000 redis sh -c 'REDISCLI_AUTH=$(sed -n "s/^requirepass //p" /run/secrets/waf/auth.conf) valkey-cli -h 127.0.0.1 --no-auth-warning --rdb -' | wc -c
BACKUP_PASSPHRASE_FILE=/secure/place/passphrase sh scripts/restore.sh .local/backups/<time>
sh scripts/compose.sh --profile setup down --volumes
BACKUP_PASSPHRASE_FILE=/secure/place/passphrase sh scripts/restore.sh .local/backups/<time>
make smoke
BACKUP_PASSPHRASE_FILE=/secure/place/passphrase sh scripts/restore.sh --overwrite .local/backups/<time>
make smoke
```

Expected: the first restore refuses because the installation is running; the second restores into the empty installation; the third replaces it. Points to watch on the first run:

- `valkey-cli --rdb -` must write the snapshot to standard output and its progress to standard error.
- The one-off Valkey process must be able to write `/data` as user 999; the load step waits for the append-only manifest before it stops the process.
- `tar` in the helper image must restore numeric owners; the script uses `--numeric-owner` when the image supports it.
- `pg_restore` must recreate the schema `waf` with its owner and grants from the dump after the schema was dropped.

## Kubernetes

The scripts are for the compose installation. In the scale profile PostgreSQL and Valkey are external services and are backed up with the means of their operator; the Secrets are the operator's own objects. See [scaling-and-resilience.md](scaling-and-resilience.md).
