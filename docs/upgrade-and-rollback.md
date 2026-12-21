# Upgrade and rollback

`scripts/upgrade.sh` upgrades a Docker Compose installation in place and records a rollback point. `scripts/rollback.sh` returns the installation to that point. `scripts/drill.sh` rehearses both on one Docker host with a temporary installation.

Status of the evidence: the control flow of the three scripts is exercised on the host by `tests/stage17/host` with a stand-in for the `docker` command and real `gpg` encryption. Against real containers they are run by the drill (`python3 tools/qa/run.py 17`). In the work that produced this document the drill was NOT RUN, because that work was not allowed to start Docker; the result of a run is in `reports/drill/` and in `reports/evidence.md`. Until those files show `passed`, treat every command that talks to Docker here as unverified.

## Before an upgrade

- The installation is running and healthy with the version it was installed from.
- An encryption setting for the backup is present, exactly one of `BACKUP_RECIPIENT`, `BACKUP_RECIPIENTS_FILE` (age) or `BACKUP_PASSPHRASE_FILE` (gpg); see [backup-and-restore.md](backup-and-restore.md). For age also set `BACKUP_IDENTITY_FILE` so that the fresh backup can be opened once, or pass `--accept-undecrypted-backup`.
- The working tree holds the new version. For a git checkout: note the current revision, then check out the new one.

```
previous=$(git rev-parse HEAD)
git fetch
git checkout <new revision>
BACKUP_PASSPHRASE_FILE=/secure/place/passphrase sh scripts/upgrade.sh --from "$previous"
```

For an installation without git, keep the unpacked previous release in another directory, replace the files of the installation directory with the new release (keep `.env` and `.local/`), and run:

```
BACKUP_PASSPHRASE_FILE=/secure/place/passphrase sh scripts/upgrade.sh --from-tree /path/to/previous-release
```

`--from` or `--from-tree` is needed for the first upgrade only. Every finished upgrade writes `.local/upgrade/installed`, and the next one reads the previous version from it. `--from-unknown` continues without that knowledge; a later rollback then cannot verify the working tree.

## What the upgrade does

| Step | Action | If it fails |
|---|---|---|
| 1 | Checks the prerequisites and the backup settings | nothing was changed |
| 2 | Refuses a dirty or unknown state: `postgres`, `redis` or `control` not running; any service not healthy; containers of one image name running different builds; modified tracked files (override: `--allow-modified-tree`); a database that holds a migration this version does not contain; an applied migration whose file differs; a previous version that is not known; an unfinished upgrade to another version | nothing was changed |
| 3 | Records the rollback point under `.local/upgrade/points/<time>/`: image identifier of every running service, a tag `local/waf-<name>:rollback-<time>` on each locally built image, the applied migration list with checksums, the fingerprints of the previous and the new deployment files, a copy of `scripts/rollback.sh` | nothing was changed |
| 4 | Takes a backup with `scripts/backup.sh` into the rollback point and verifies it: size and SHA-256 of every file, the required parts, the migration count, one decryption with the key, `pg_restore --list` on the dump | nothing was changed; the backup step runs again on the next run |
| 5 | Builds the images of the new version and pulls missing pinned images | the previous version keeps running |
| 6 | Runs `setup generate` so that secrets and certificates the new version needs exist; existing ones are never replaced. Where the development overlay is part of the installation, downloads the Go modules of the new version into the module cache volume, because the local test helpers build on networks without a way out | the previous version keeps running |
| 7 | Stops the writers in this order: panel, workers, control plane. Agents, entry servers, the origin, the database and the state store keep running | run again |
| 8 | Proves allow and block against the origin counter while the control plane is stopped | the stopped services are started again unchanged, the database is not migrated |
| 9 | Applies the migrations. They are forward-only SQL files; each one runs in its own transaction | the database is at the last migration that succeeded and the writers stay stopped; fix and run again, or roll back |
| 10 | Starts the control plane, replaces `agent2` and then `agent` so that one agent always serves the entry servers, recreates the NGINX and Apache entries so that they read the configuration files of the new version, starts everything else | run again or roll back |
| 11 | Waits for the health checks and runs the smoke check | roll back |
| 12 | Writes `.local/upgrade/installed` and prints what changed: migrations applied, image replaced or unchanged per service, services added | |

The script is safe to re-run after a failure at any step. The rollback point and the verified backup are recorded once and are not overwritten by a second run; the other steps are repeated. An unfinished upgrade is remembered in `.local/upgrade/current`; a run from another working tree refuses to continue while it exists.

The upgrade never deletes a volume, never runs `down` and never removes a container except by replacing it with its successor. Orphan containers of services that the new version no longer defines are removed.

Short interruptions that the upgrade causes on one host: the panel and the control plane API from step 7 to step 10; the direct agent port while `agent` is replaced; each entry for the few seconds its container is recreated. Their length was not measured.

## What changes between the Stage 11 release and this version

Migrations 0009 to 0014 are applied by an upgrade from the Stage 11 release (`b00c464`, last migration 0008): the usage ledger, alerts, join tokens, the removal of one role, panel indexes and the platform health view.

- Migration `0012_roles` removes the `billing` role. Members and pending invitations that held it become `read_only`; platform staff that held it become `support`. Nobody loses the ability to sign in. A rollback restores the database from the backup, so the old role is back afterwards, together with a version that still knows it.
- Agents of the Stage 11 release do not send refusal records or usage records to the control plane. After the upgrade the same agents, replaced by the new version and keeping their identity and their policy, start to send both; see [usage-and-alerts.md](usage-and-alerts.md).
- An upgrade applies the migrations to the product database only. The scratch database that `scripts/stack.sh up` prepares for the store tests of the development stack is created by the next `make up`.

## Rollback

A rollback restores the images that ran before the upgrade and replaces the database with the backup of the rollback point. Everything written to the database after the upgrade started is lost: accounts, sessions, sites, policy versions, events, usage records, audit entries. That is why the script does nothing without `--confirm-data-loss`.

```
git checkout <previous revision>
BACKUP_PASSPHRASE_FILE=/secure/place/passphrase sh .local/upgrade/points/<time>/rollback.sh --confirm-data-loss
```

The rollback runs from the copy inside the rollback point because the working tree of the previous version may not contain the script. Without `--confirm-data-loss` it prints the rollback point, what is lost, and changes nothing.

| Step | Action |
|---|---|
| 1 | Verifies the backup: checksums, and that the key opens it. Nothing has been touched yet |
| 2 | Compares the deployment files of the working tree (`docker-compose.yml`, `deploy/` without the chart, `scripts/compose.sh`) with the fingerprint of the previous version. A tree that still holds the upgraded version is refused. A tree that matches neither needs `--tree-unverified` |
| 3 | Checks that every recorded image is still on the host under its rollback tag. If not, it refuses; `--rebuild-images` builds from the working tree instead, which gives the same source and not the same image |
| 4 | Stops the writers: panel, workers, control plane |
| 5 | Proves allow and block against the origin counter while the control plane is stopped, and reports the result |
| 6 | Points the image names back at the recorded images |
| 7 | Drops the schema, loads the dump in a single transaction, lets the previous version check the restored migrations, and compares the applied migration list with the one recorded at the rollback point |
| 8 | Starts the control plane, replaces the agents one at a time, recreates the entries, starts everything else, removes containers of services the previous version does not define |
| 9 | Compares the image of every running service with the rollback point and runs the smoke check |

If step 7 fails after the schema was dropped, the schema is absent until the rollback is run again; the backup is not changed by a rollback and the script can be re-run.

## What a rollback returns

- The images of every service, identical to those recorded (verified by image identifier).
- The database: schema, migration list and every row as of the backup.
- The record `.local/upgrade/installed`, so that the next upgrade knows the version again.

## What a rollback does not return

- The state store. Restrictions, counters, queues and the ledger of entries written to provider firewalls stay as they are, so enforcement is not interrupted. Keys written by the newer version remain.
- The secrets volume. Files that the newer version added stay; nothing existing was replaced by the upgrade.
- The agent volumes and the worker vault.
- Policy sequence numbers on the agents. An agent that received a policy after the rollback point keeps enforcing it and rejects older bundles; publish a new version after the rollback.
- Agent certificates issued after the rollback point. Such an agent is unknown to the restored database and must be enrolled again.
- Entries on provider firewalls. The worker reconciles its ledger with the providers at start, in live mode only.
- The working tree and `.env`. The operator restores them.
- A PostgreSQL major version. If a release changes the PostgreSQL major version of the image, the data directory cannot be read by the older image; such a release needs its own procedure and this script does not cover it.

To return the state store, the secrets and the agent volumes as well, use `scripts/restore.sh --overwrite` with the same backup instead. It stops the whole installation, including the agents, and deletes the volumes before restoring them; see [backup-and-restore.md](backup-and-restore.md).

## Agents during the procedure

Design: agents keep enforcing their last verified policy while the control plane, the panel and the database are stopped. They hold the policy in memory and in their state volume, and they need the control plane only for policy changes, enrollment and certificate renewal. During an upgrade or a rollback the two agents are replaced one after the other, so the NGINX and Apache entries always have one agent; the direct agent port has no second agent and is interrupted while its container is replaced. What else stops working while the control plane is away is listed under "Behaviour when a component is lost" in [scaling-and-resilience.md](scaling-and-resilience.md).

How this is verified:

1. Inside both scripts. After the writers are stopped, the script runs the smoke check with `--no-deps`, so that the control plane stays down: a valid search answers 200 and the origin counter grows by exactly one, an invalid page answers 400 and a security rejection 403 with the origin counter unchanged. The upgrade stops before the migration if this fails. The rollback reports `Enforcement by agents   proven` or `NOT PROVEN` and continues.
2. In the drill. A probe on the host sends two requests that the policy refuses, a search with an out-of-range page (400) and a search with a script tag (403), through the direct agent port and the NGINX entry once a second during the whole upgrade and the whole rollback, and notes whether the control plane answers. The probe sends no request that reaches the origin, because the smoke check of the scripts counts origin requests exactly. The drill fails if any of the refused requests is answered with success, if the probe never saw the control plane stopped, or if during that time no entry answered 400 and 403. The counts are written to `reports/drill/upgrade.json` and `reports/drill/rollback.json`.
3. In the drill, for the policy itself. Before the upgrade the drill publishes a policy to the agents of the demo site that holds a route no other policy has. After the upgrade and again after the rollback the control plane must report that version as the running one for every connected agent, and a request to that route must be refused with the reason of that route through the direct agent port and through the NGINX entry.
4. Not verified: enforcement by agents on other hosts, behaviour when the state store image changes, and the length of each interruption.

## The drill

`scripts/drill.sh` rehearses a clean installation, a schema upgrade, a rollback and the removal on one Docker host. It needs `docker`, `git`, `python3`, `gpg` and `tar`.

| Step | What it does |
|---|---|
| `park` | Estimates the disk need and refuses when it is not free. Records the names and identifiers of the development images. Stops the development installation (project `wafdemo`) with `down`, because both installations use the same fixed subnets and the host may not have memory for two. Volumes are kept |
| `clean` | Copies the target version into `.local/drill/install`, writes its own `.env` (project `wafdrill`, host ports 18442, 18443 and 19443 to 19447), refuses to continue if any volume of the project exists, runs the full demo, the smoke check, and checks the control plane, the panel and all four entries from the host. The module cache of the local test helpers is one of the volumes, so it starts empty as well |
| `remove` | Removes the temporary installation with its containers, volumes, networks, images and working copies, checks that nothing of the project is left and that the development images are the same as before |
| `old` | Installs the starting version the same way and creates user data through its API. It prints which kinds of data were seeded and which were not, with the reason |
| `upgrade` | Replaces the files with the target version, runs `scripts/upgrade.sh --from-tree`, and checks data, roles, the running policy and the features that are new |
| `rollback` | Replaces the files with the starting version, runs the rollback script of the rollback point, and checks that data, roles, migration list and images are those of the rollback point |
| `restore` | Checks the development images once more and starts the development installation again if `park` stopped it |

```
sh scripts/drill.sh plan
sh scripts/drill.sh all
python3 tools/qa/run.py 17
```

`plan` prints the settings and changes nothing. `all` (also `make drill`) runs every step; `remove` and `restore` run even after a failed step. The stage suite runs the same steps as separate tests, removes the installation in its own test whatever happened before, and writes a JUnit report. The gate needs a long time allowance for stage 17, for example `python3 quality/gate.py check 17 --timeout 14400`.

### Starting version and seeded data

The default starting version is the Stage 11 release `b00c464`, whose last migration is 0008; `DRILL_FROM` names another commit. The target is the working tree (`DRILL_TARGET=tree`, the files git knows, uncommitted ones included) or a commit.

What the `old` step seeds is decided by asking the control plane of the starting version, not by a list of commits: it requests the usage ledger and the alert rule list and reads 200 or 404.

| Kind | Seeded | Checked after the upgrade | Checked after the rollback |
|---|---|---|---|
| First administrator, organisation | always, with the setup link of the demo | the same account signs in | the same account signs in |
| Project, environment, site, policy draft, built policy version | always | present, same checksum, a new version can be built | present; the version built after the upgrade is gone |
| Policy published to the agents of the demo site: the search route of the starter bundle plus one route of its own | always | reported as running by every connected agent, its own route enforced through agent and NGINX | the same |
| Member and pending invitation with the role that migration 0012 removes, the same member as platform staff with that role | when the starting version accepts the role | the member signs in and holds `read_only`, the invitation is `read_only`, the staff role is `support`, no row with the old role is left | the old role is back on all three |
| Refusal record | only when the starting version has the usage ledger, because older agents send none | present; a new refusal is recorded | present when it was seeded |
| Usage records, alert rules | never seeded on a version without them | the agents of the demo site deliver usage records and the ledger shows them for that site; the alert rule list holds default rules | the control plane answers 404 for both again |

The invitation link of the member is read from the mailbox table of the installation, where a local installation stores its e-mails. Passwords, the setup link and the invitation link are kept in files readable by the owner only and are removed by `remove`.

The Stage 11 release cannot start the local test helpers of its development stack from an empty module cache. The `old` step therefore fills the cache with one extra command before the demo of that version and says so in its output; the current `scripts/stack.sh` does this by itself.

### Disk

Before anything is started, `park`, `clean` and `old` print an estimate and compare it with the free space.

| Part | Estimate |
|---|---|
| Images and build stages | four times the size of the development images `local/waf-*` plus 1024 MiB: two versions are built, each build keeps the final images and a build stage of about the same size, nothing is assumed to be cached |
| Volumes | the size of the volumes of the development installation as reported by `docker system df -v`; one temporary installation exists at a time. 3072 MiB when the sizes cannot be read |
| Working copies | three times the size of the files git knows |
| Reserve | `DRILL_DISK_RESERVE_MB`, default 2048 MiB, on top of the estimate |

The estimate is an upper bound from sizes read at run time, not a measurement of the drill. The drill refuses to start unless the Docker storage has the estimate plus the reserve free and, because the storage of a Docker virtual machine grows on the disk of the host, the host has the same free (`DRILL_DOCKER_DISK=separate` drops the second condition). The reserve exists because the volumes of the development installation live on the same storage: PostgreSQL and the state store stop accepting writes on a full disk, and a Docker virtual machine with a full disk has to be repaired by hand. The figures of the last check are in `reports/drill/disk.json`. The volume figure can be far too high when the module cache of the development installation has grown over many test runs; `DRILL_DISK_ASSUME_MB` replaces the figure for images and volumes with one stated by the operator, and the output says that it did.

### What the drill never touches

- Volumes, containers and networks of the development installation. The drill refuses the project names `wafdemo` and `waftools` and removes only what carries the label of its own project.
- The development images. In its own copies of the Compose files the drill renames `local/waf-<name>` to `local/wafdrill-<name>`, checks the rendered configuration for the old names before it builds anything, and removes only images that match `local/wafdrill-*`. The names and identifiers of `local/waf-*` are recorded by `park` and compared by `remove` and `restore`; a difference fails the step.
- The Docker build cache. Layers that the builds of the drill left in the cache are not removed; `docker builder prune` removes them together with the cache of the development builds, which costs build time and no data.

A run that is killed leaves the temporary installation behind. The next `clean` or `old` refuses to start until `sh scripts/drill.sh remove` has been run.

### Known limits of the drill

- With `DRILL_PARK=0` the development installation keeps running and `DRILL_NET` must name other subnets; the trusted proxy ranges in the entry configuration then do not match (see [installation.md](installation.md)).
- Renaming the images changes one word per service in the copied Compose files. Everything else in the copies is the committed version.
- Duration and peak memory of the drill were not measured.

Before it starts the previous version, the rollback runs the previous version's `setup generate` once more. Secrets are never replaced by that step, but the files derived from the code are written again, above all the signed starter policy that agents load at start; without it an agent of the previous version would read the starter policy of the newer version and refuse to start (found by the stage 17 drill).
