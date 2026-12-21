# Installation

This document covers the Docker Compose installation on one host. For a first installation, step by step from installing Docker to an application behind your own NGINX, follow [getting-started.md](getting-started.md). Settings of every component are listed in [configuration.md](configuration.md), upgrades in [upgrade-and-rollback.md](upgrade-and-rollback.md), daily operation in [operations.md](operations.md), backups in [backup-and-restore.md](backup-and-restore.md), the Kubernetes profile in [scaling-and-resilience.md](scaling-and-resilience.md), usage records and alerts in [usage-and-alerts.md](usage-and-alerts.md), measurements in [performance.md](performance.md).

There are two installations, and both can exist on one host:

| Command | What it is | Starts with |
|---|---|---|
| `make install` | The installation for your own application: control plane, worker and panel, nothing else | no site, no agent, no sample application |
| `make demo` | A sample for trying the product: the same services plus a sample shop, its site `shop.example.com`, two agents that enrol by themselves, three entries, test hooks and simulators | a protected shop that answers at once |

## Prerequisites

| Requirement | Minimum | Checked by |
|---|---|---|
| Docker Engine | 28.0 | `make preflight` |
| Docker Compose plugin | 2.26 | `make preflight` |
| GNU Make | any GNU version | `make preflight` |
| Internet access | first run only, for images and dependencies | not checked |
| Operating system | Linux (x86_64, arm64) or macOS (Apple Silicon, Intel) with Docker; details and verification state in `docs/platforms.md` | not checked |
| `gpg` or `age` on the host | only for `scripts/backup.sh`, `scripts/restore.sh`, `scripts/upgrade.sh` and `scripts/rollback.sh` | the scripts themselves |
| Python 3.10 or later | only for development: the stage suites, the gate, `tools/qa/evidence.py` and `scripts/drill.sh` | not needed to install or run the product |

Go, Node, PostgreSQL and TLS tools are not needed on the host; they run in containers. `make preflight` names whatever is missing.

| Resource | Minimum | Known to work |
|---|---|---|
| Processor cores | NOT MEASURED | 8 cores in the development virtual machine |
| Memory | NOT MEASURED | 8 GiB in the development virtual machine |
| Disk for images, build cache and volumes | NOT MEASURED | 40 GiB in the development virtual machine |

No file in this repository holds a measurement of the smallest machine on which the installation runs, so no minimum is stated. The rendered Compose configuration of the demo sets no CPU or memory limit for any service (the control and agent profiles below do); `python3 tools/qa/evidence.py` lists the limits and one usage sample per container of a running installation in `reports/evidence.md`. The resource use of `make install` is NOT MEASURED.

## Installation for your own application

```
make install
```

The command, in order, checks the prerequisites, creates the settings file `.local/install/install.env` with mode 0600 when it is missing (a copy of `deploy/compose/install.env.example`), builds the images, generates the secrets and certificates, applies the database migrations, starts PostgreSQL, the state store, the control plane, the worker and the panel from `deploy/compose/control.yml`, and waits for their health checks. It then prints the panel address, the control plane address, the Compose project, the path of the settings file and of the local root certificate and, as the next step, a single-use setup link for the first administrator. Running it again is safe; the secrets and the installation ID do not change, and once an administrator exists no further link is produced.

Nothing of the demo is part of it: no `CONTROL_DEMO` setting, no sample shop, no site, no agent that enrols by itself, no test hook, no simulator, no published database or state store port. The control plane reports this with `"demo": false` in `GET /api/v1/setup`, and the panel uses that to lead the first administrator to the steps below.

| Command | Result |
|---|---|
| `make install` | Prepares and starts the installation and prints the setup link |
| `make install-admin` | Prints a new single-use setup link while no administrator exists |
| `make install-confirm HOST=<host name>` | Marks the unverified site with that host name as verified by the operator of the installation, see step 4 below |
| `make install-agent` | Starts two agents and the NGINX entry for the site whose join token was stored, see "From the empty panel to a protected application" |
| `make install-status` | Lists the services of the installation |
| `make install-mail` | Prints the newest ten stored messages (password resets, invitations, alerts) with their delivery state and links; read-only |
| `make install-stop` | Stops the services; volumes and the settings file are kept |
| `make install-remove` | Asks for the project name, then deletes the services with all of their data |
| `sh scripts/install.sh env` | Only creates the settings file, to edit it before the first start |
| `sh scripts/install.sh token` | Asks for a join token without showing it and stores it for the agents |
| `sh scripts/install.sh config` | Renders the Compose configuration of the installation |

### Names, ports and files

| Item | Value | Where it is set |
|---|---|---|
| Compose project | `wafvox` | `COMPOSE_PROJECT_NAME` in the settings file; the script refuses `wafdemo`, `waftools` and the project of the demo in this working copy |
| Settings file | `.local/install/install.env`, mode 0600, ignored by git | `INSTALL_ENV` in the environment of the command selects another file |
| Local root certificate | `.local/install/pki/ca.crt`, next to the settings file | written at every `make install` |
| Join token of the agents | `.local/install/join/token` | `JOIN_TOKEN_DIR` in the settings file |
| Fixed subnets | `172.31.240.0/28` (panel), `172.31.241.0/24` (agents and entry) | `PANEL_SUBNET`, `MESH_SUBNET`, `MESH_DYNAMIC_RANGE`, `AGENT_MESH_ADDRESS`, `AGENT2_MESH_ADDRESS` |

The published ports of the installation, all bound to `PUBLISH_ADDRESS` (default `127.0.0.1`):

| Setting | Default | Service | Content |
|---|---|---|---|
| `WEB_PORT` | 7442 | web | panel |
| `CONTROL_PORT` | 7443 | control | control plane API and `/healthz` |
| `ENTRY_PORT` | 7444 | nginx | NGINX entry in front of the agents, after `make install-agent` |
| `GATEWAY_PORT` | 7445 | agent | first agent directly at the edge, after `make install-agent` |
| `FEED_PORT` | 7447 | worker | pull-list feed for firewalls that fetch a list |
| `AGENT_PROXY_PORT` | 7448 | agent | listener of the first agent for your own NGINX or Apache HTTP Server (mutual TLS), bound to `ENTRY_PUBLISH_ADDRESS`, default `127.0.0.1` |
| `AGENT2_PROXY_PORT` | 7449 | agent2 | the same listener of the second agent |

The project name, the ports and the subnets differ from those of the demo, so `make install` and `make demo` can run next to each other in one working copy. Both use the image names `local/waf-*:dev`; a build in either one moves the names for both, and a running container keeps its image until it is recreated.

`PANEL_PUBLIC_URL` and `CONTROL_PUBLIC_URL` in the settings file are the addresses people and browsers use; the defaults are `https://localhost:7442` and `https://localhost:7443`. The certificates of the panel and the control plane are issued for `localhost`, so a panel that is reached under another name needs your own reverse proxy or tunnel with its own certificate in front, and the two settings must name that address.

An installation started with `make install` has no public sign-up: the first administrator is created with the setup link, and everyone else joins through an invitation from Team. `CONTROL_SIGNUP` stays at its default `closed`; see [configuration.md](configuration.md). Every invitation, password reset and alert mail is stored in the database. It is also sent once an owner or admin connects a mail server under Settings, Mail in the panel; without one, `make install-mail` prints it with its link. The control plane then needs outbound access to the mail server on the chosen port; see [accounts.md](accounts.md), "E-mail".

### From the empty panel to a protected application

1. `make install`, then open the printed setup link. The setup screen asks for the language and appearance, the organisation name and the administrator's name, e-mail address and password, and signs you in. `make install-admin` prints a new link if the first one expired.
2. The panel opens "Connect a site" with the first-run note, because the organisation has no site. The same happens after every sign-in without an explicit destination while the organisation has no site and the role of the person may create one. The page can be left at any time; it stays in the navigation under "Connect a site" and the overview links to it.
3. Step "Add a site", part "Your application": a name, the public host name and the origin address where the application itself answers, `https://…` or, for an application without TLS on a private address, `http://…`. Part "Where the firewall sits" lists the four placements with a sentence on when to choose each: the agent at the edge, behind NGINX, behind Apache HTTP Server, or the server adapter with the decision service. Project and environment names are optional; left empty, the project takes the site name and the environment the name of its kind.
4. Step "Register an agent": prove that the domain is yours with the DNS record or the HTTPS file that the page shows. The local demo verification is not offered in this installation. For a host name without a public DNS record, an internal or local one, the page shows a third way under the two proofs, a command for the host of the installation:

   ```
   make install-confirm HOST=shop.internal
   ```

   It runs `control confirm-site <hostname>` in the installation and marks the one unverified site with exactly that host name as verified with the method `operator`; the audit log of the organisation gets the entry `site.verify` by the actor `system`. The command answers with exit code 0 when the site was confirmed or was already verified, with 1 when no site has that host name or more than one unverified site has it, and with 2 for a text that is not a host name. Whoever can run it controls the installation and its database, which is why it is accepted as proof; the panel and the management API cannot request this method. Then press "Check again" on the page. After the verification the page shows the numbered guide for the chosen placement, described under "Put your application behind it": a button that creates a join token for two agents, valid for 24 hours, and the commands for the host of the installation, for example:

   ```
   sh scripts/install.sh token
   ORIGIN_URL=https://app.internal:8443 make install-agent
   ```

   The first command asks for the token without showing it and writes it to `.local/install/join/token`. The second stores `ORIGIN_URL` in the settings file, builds the agent image and starts the services `agent`, `agent2` and `nginx` of `deploy/compose/agent.yml` in the same project; `deploy/compose/install.yml` publishes the first agent on `GATEWAY_PORT`. The agents enrol with the token and appear in the panel. A single agent that is installed by hand can still use a single-use enrollment code from the same page.
5. The remaining steps of the page are the first endpoint, a sample request with the publication of that endpoint, and the connection proof. The firewall step counts as done when a connected agent has counted a request. The connection proof needs a POST route that the published policy allows and is required only before a production site refuses requests.

## Put your application behind it

The panel shows the same steps on "Connect a site" after the site was added, with the values of the site filled in and a copy button on every block. All commands run on the host of the installation, in the directory of the repository, unless a step names your own server.

### Analyse first or protect now

The first step of the guide is the choice between "Analyse first" and "Protect now". "Analyse first" switches the learning mode of the site on and publishes it: requests to paths that have no route yet pass to the application and are recorded, so the events and the route suggestions fill up while the application keeps working. Learning mode does not protect unknown paths; routes that exist keep their own mode. "Protect now" leaves it off: a path without a route is refused. While learning is on, the Endpoints page shows it in a line with the switch to turn it off. In a production environment the publication needs the approval of a second person, as every policy version does; the page then says that the change is saved in the draft. Details: [policy.md](policy.md), "Learning mode of a site".

### How the agents reach your application

The address of the application is `ORIGIN_URL`. How the agents trust it is `ORIGIN_TRUST`; `make install-agent` stores both in the settings file and passes them to the agents as `AGENT_ORIGIN_URL` and `AGENT_ORIGIN_TRUST`.

| Your application | Command |
|---|---|
| Plain `http://` on a private address, for example behind your own NGINX or Apache | `ORIGIN_TRUST=plain ORIGIN_URL=http://10.0.4.7:8080 make install-agent` |
| `https://` with a publicly trusted certificate | `ORIGIN_TRUST=system ORIGIN_URL=https://app.example.org make install-agent` |
| `https://` with a certificate of your own authority | `ORIGIN_TRUST=ca ORIGIN_CA_FILE=/path/to/your-ca.pem ORIGIN_URL=https://app.internal:8443 make install-agent` |
| `https://` with a certificate issued by the installation root (the default, as in the demo) | `ORIGIN_URL=https://app.internal:8443 make install-agent` |

- Plain http has to be chosen explicitly. The agents then refuse to connect to anything but a private or loopback address (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7, 127.0.0.0/8, ::1); the check is made on the address the name resolved to, at every connection.
- With `system` and `ca` the agents present no client certificate. With `ca` the file is copied to `.local/install/origin-ca/ca.crt` and mounted read-only into the agents.
- There is no setting that skips the verification of an https certificate. A combination that does not fit, such as an http address without `ORIGIN_TRUST=plain`, a CA file without `ORIGIN_TRUST=ca` or a server name with plain http, stops the command and the agent with a message that names the setting.
- An application on the Docker host itself is reached as `host.docker.internal`, for example `ORIGIN_TRUST=plain ORIGIN_URL=http://host.docker.internal:8080`; it has to listen on an address the containers can reach, not only on `127.0.0.1`.
- `ORIGIN_SERVER_NAME` sets the name expected in the certificate when it differs from the host of `ORIGIN_URL`.

### Agent at the edge

1. Create the join token on "Connect a site" and store it: `sh scripts/install.sh token`.
2. Start the agents with the command of the table above.
3. Clients reach the first agent on `GATEWAY_PORT` (7445) of the host; point your load balancer or DNS record at it. The agent presents a certificate that the installation issued for local names such as `localhost`, so a public host name needs a load balancer of your own with its certificate in front.

### In front of an existing NGINX or Apache HTTP Server

Your own server keeps its certificate and its place; it sends every request of the site through the agents, and the agents forward what is allowed to the application.

```
client -> your NGINX or Apache (TLS, your certificate) -> agents (mutual TLS, 127.0.0.1:7448 and :7449) -> your application
```

1. Create the join token and store it: `sh scripts/install.sh token`.
2. Start the agents with the command of the table above. If the application is served by the same NGINX or Apache, give it a listener that only the agents reach, for example `127.0.0.1` or a private address on another port, and use that as `ORIGIN_URL`.
3. Export the files your server needs to reach the agents:

   ```
   sh scripts/install.sh entry-files nginx
   sudo install -d -m 0700 /etc/waf/entry
   sudo install -m 0600 ~/waf-entry/nginx/* /etc/waf/entry/
   rm -r ~/waf-entry/nginx
   ```

   The first command writes `client.crt`, `client.key` and `agents-ca.crt` (for `apache`: `client.pem` and `agents-ca.crt`) into `waf-entry/<server>/` in your home directory, directory 0700 and files 0600. The files hold a private key, so they are never written into the checkout; another place is named as a third argument with its full path, for example `sh scripts/install.sh entry-files nginx /srv/handover/nginx`. Delete the copy once the files are on the server. The agents accept exactly this client certificate on their listener for entry servers. `agents-ca.crt` is the authority of that listener; it signs nothing else, so your server trusts only the agents with it.
4. On "Connect a site" build the configuration for the site. The agent addresses `127.0.0.1:7448` and `127.0.0.1:7449` are filled in; set the paths of your own site certificate, check the stream paths (WebSocket and SSE, taken from the published policy), generate the draft and copy it.
5. Save the draft on the server (NGINX: `/etc/nginx/conf.d/entry-<host name>.conf`; Apache: the directory your installation includes, for example `/etc/apache2/sites-enabled` or `/etc/httpd/conf.d`), check and reload: `sudo nginx -t` and `sudo nginx -s reload`, or `sudo httpd -t` and `sudo httpd -k graceful`. The draft does not open its port: Apache needs a `Listen` line for it in the main configuration, NGINX does not. Apache needs `mod_ssl` built with OpenSSL 1.1.1 or later; the `httpd` that ships with macOS does not qualify.
6. The last step of the guide turns green when both agents are connected and the first request through them was counted.

For a server on another machine set `ENTRY_PUBLISH_ADDRESS` in the settings file to an address that machine reaches, run `make install-agent` again and use that address in the draft. The listener accepts only the exported client certificate, but it is then reachable from that network.

### Analyse first, enforce later

A route in observe mode lets its requests pass and records what its rules would have refused; routes added on "Connect a site" start in observe mode, and a route is switched to enforce on the Endpoints page (`/app/endpoints`), one by one or many at once. A request to a path that has no route is refused with `ROUTE_UNKNOWN` unless the learning mode of the site is on; in both cases the agents send its shape to the control plane, and "Connect a site" offers it as a route suggestion. When the routes are written, switch learning off on the Endpoints page. Until a policy is published the agents answer 503.

### Let the model decide

The agents of `make install-agent` run the model decision mode of [model-decision.md](model-decision.md) in enforce mode for every eligible parameter. The model starts checking requests as soon as a provider is connected in the panel with traffic review on; until then the local rules decide alone. `make install-agent` stores a different choice in the settings file, keeps it on later runs and passes it to both agents.

| Setting | Default | Content |
|---|---|---|
| `MODEL_DECISION` | `enforce` | `enforce` refuses what the model judges a contradiction, `observe` only records the answer, `off` never asks; passed to the agents as `AGENT_MODEL_DECISION` |
| `MODEL_DECISION_THRESHOLD` | `0.80` | Score from which a request is refused, 0.50 to 0.99; passed to the agents as `AGENT_MODEL_DECISION_THRESHOLD` |
| `MODEL_DECISION_FIELDS` | `all` | `all` asks about every eligible string parameter with a purpose taken from its route, `offered` only about parameters the policy offers for review; passed to the agents as `AGENT_MODEL_DECISION_FIELDS` |

For example `MODEL_DECISION=observe make install-agent` to watch the answers first, `MODEL_DECISION_FIELDS=offered make install-agent` to limit the check to offered parameters, and `MODEL_DECISION=off make install-agent` to stop asking. An invalid value stops the command with a message that names the setting, before any container is touched. A settings file without these lines gets the defaults.

### What is not covered

- The agents and the bundled NGINX entry present certificates that the installation issued for local names such as `localhost`. A public host name needs your own server or load balancer with its certificate in front, as in the NGINX and Apache steps above.
- The installation starts no Apache HTTP Server and no server adapter of its own. The decision listener of the agents (8445) is not published; the server adapter path of the demo was not carried over to this installation.
- The agent listeners for entry servers are published for a server on the same host by default. Agents on other hosts than the control plane are the subject of the Helm chart in [scaling-and-resilience.md](scaling-and-resilience.md).
- `scripts/backup.sh`, `scripts/upgrade.sh`, `scripts/rollback.sh`, `scripts/restore.sh` and `scripts/support.sh` act on the demo project through `scripts/compose.sh` and were not adapted to this installation.
- The Apache HTTP Server path was run by hand against Apache HTTP Server 2.4.72 from Homebrew (OpenSSL) on macOS; the automated test below runs the export of its files and the whole NGINX path.

Status: `tests/stage17/host/test_install.py` runs the script against a stand-in for Docker (order of the steps, the settings file and its mode, refusal of foreign project names, the token and origin checks, the model decision settings, stop and removal) and renders the three Compose files (project name, services, no demo setting, ports, subnets, limits). `tests/stage17/host/test_install_live.py` starts the installation under the project name `wafinstalltest` on free ports, creates the first administrator through the panel, checks that the organisation has no project, site or agent and that only the five services run, creates a site and a join token through the panel API, stores the token with `sh scripts/install.sh token`, starts the agents with `sh scripts/install.sh agent`, waits until both are listed as connected for the site, checks that the agent at the edge and the NGINX entry answer 503 on their published ports while no policy is published, then starts a throwaway plain http application and a throwaway NGINX container that plays the operator's own server: it restarts the agents with `ORIGIN_TRUST=plain`, publishes a policy with one search route, exports the entry files, generates the NGINX configuration of the site through the panel API, starts the NGINX with exactly these files and sends a valid search (200, answered by the application) and a SQL injection probe (403) through it. It then checks the learning mode through the same NGINX: a path without a route is refused, passes to the application once learning is published and appears among the events as an observed `ROUTE_UNKNOWN`, while the enforced route still refuses an invalid value; after learning is switched off the path is refused again. At the end it stops and removes the installation. In that test the domain is marked as verified in the database, because no DNS record exists for a test name, and the agent listeners are published on all addresses so that the NGINX container reaches them.

## Local demo

```
make demo
```

The demo is a sample, not the installation for your own application: it starts with the sample shop, the site `shop.example.com` in the first organisation and two agents that enrolled by themselves, so that allow and block can be seen at once. The command, in order, checks the prerequisites, builds the images, generates local secrets and certificates, applies the database migrations, prepares a scratch database and the module cache that the local test helpers of the development stack need, starts the services and waits for the health checks. Running it again is safe; the secrets and the installation ID do not change.

| Command | Result |
|---|---|
| `make up` | Starts the services and waits for them to be healthy |
| `make down` | Stops the services; volumes are kept |
| `make build` | Builds the images |
| `make smoke` | Proves allow and block with the request counter of the origin |
| `make admin` | Prints a new single-use setup link while no administrator exists |
| `make test` | Runs the unit, contract, integration and counter tests |
| `make test-e2e` | Runs the browser journey through the panel on the running stack (`tests/stage14/panel.sh`) |
| `make bench` | Runs the short local performance measurement |
| `make integration-nginx` | Runs the shared matrix on the local NGINX entry |
| `make integration-apache` | Runs the shared matrix on the local Apache HTTP Server entry |

## First start of the demo

1. `cp .env.example .env` and adjust the ports or the product name if needed. Without the file, `make demo` creates it from the example with mode 0600.
2. `make demo`. At the end it prints the addresses (landing page, panel sign-in, protected shop and its entries, control plane) and, as the next step, a single-use setup link for the first administrator on the panel address (`https://localhost:8442/setup?token=…`). The setup link is valid for 30 minutes; `make admin` prints a new one. The link is written only to the terminal, never to a service log.
3. Open the printed panel link. The setup screen asks only general information: language and appearance, the organisation name, and the administrator's name, e-mail address and password. There is no e-mail or password-reset step; after "Complete setup" you are signed in and on the overview page. Sites and agents are connected later with "Connect a site". Once an administrator exists, no further link is produced and the setup endpoint answers 404. The sign-in page shows only the setup link until then.
4. `make smoke` proves a valid search (200, origin counter +1), an invalid page (400, +0) and a security rejection (403, +0).
5. Sign in at the panel address. The demo site `shop.example.com` and its two agents appear in the first organisation.

There is no built-in account and no default password.

## Run profiles

| Profile | Files | Contains |
|---|---|---|
| Demo | `docker-compose.yml`, plus `deploy/compose/test.yml` through `scripts/compose.sh` | Everything, the sample shop, `CONTROL_DEMO=1`, self-enrolling demo agents and, with the overlay, test hooks and simulators |
| Control | `deploy/compose/control.yml` | Control plane, PostgreSQL, state store, worker, panel, and the one-off `setup` and `migrate` steps |
| Agent | `deploy/compose/agent.yml` | Two agents in managed mode and one NGINX entry |
| Installation overlay | `deploy/compose/install.yml` | Publishes the first agent on `GATEWAY_PORT`; used by `scripts/install.sh` together with the two files above |

The control and agent files are production-style: no demo setting, no test hook, no sample shop, no simulator, no published database or state store port, every credential a file from the `secrets` volume, and a CPU and memory limit on every service. Demo aids are therefore off in these profiles by construction, not by a switch. `make install` and `make install-agent` start exactly these files; the commands below are the same steps by hand, for an operator who keeps an own settings file.

Status: both profiles are started together by `tests/stage15/host/test_profiles_live.py`, which generates secrets, starts the control plane, creates an administrator and organisation through the API, publishes a policy, issues a join token and starts the agent profile. The test verifies that agents enrol, that a valid search reaches the agent and that a SQL injection probe is refused with 403. `tests/stage15/host/test_profiles.py` renders the files and checks properties (no demo settings, credentials as files, limits, hardening).

```
docker compose --project-directory . --env-file deploy/versions.env --env-file prod.env -f deploy/compose/control.yml --profile setup run --rm -T setup generate
docker compose --project-directory . --env-file deploy/versions.env --env-file prod.env -f deploy/compose/control.yml up -d --wait postgres redis
docker compose --project-directory . --env-file deploy/versions.env --env-file prod.env -f deploy/compose/control.yml --profile setup run --rm -T migrate
docker compose --project-directory . --env-file deploy/versions.env --env-file prod.env -f deploy/compose/control.yml up -d --wait
docker compose --project-directory . --env-file deploy/versions.env --env-file prod.env -f deploy/compose/control.yml run --rm -T --no-deps control setup-link
docker compose --project-directory . --env-file deploy/versions.env --env-file prod.env -f deploy/compose/control.yml -f deploy/compose/agent.yml up -d --wait
```

`prod.env` is the operator's own file outside git. Rendering fails with a message that names the setting when a required one is missing.

| Setting | Required | Used by | Meaning |
|---|---|---|---|
| `CONTROL_PUBLIC_URL` | yes | control | Address users reach the control plane at |
| `PANEL_PUBLIC_URL` | yes | control | Address users reach the panel at; the accepted browser origin and the base of every link that a person opens (setup, e-mail verification, password reset, invitation, alert mails) |
| `WAF_TENANT`, `WAF_ENVIRONMENT` | yes | worker, agents | Labels of the protected scope; worker and agents must agree |
| `WAF_SITE` | yes | agents | Site label of the scope; a bundle of another site is refused |
| `ORIGIN_URL` | yes | agents | `https` base address of the application |
| `ORIGIN_SERVER_NAME` | no | agents | Name expected in the application certificate; default is the host of `ORIGIN_URL` |
| `JOIN_TOKEN_DIR` | no, default `./.local/join` | agents | Host directory mounted read-only at `/run/join`; the file `token` in it holds a join token created in the panel ([agent-enrollment.md](agent-enrollment.md)) and must be readable by the agent's user |
| `PUBLISH_ADDRESS` | no, default `127.0.0.1` | control, web, worker, nginx | Host address the published ports bind to |
| `CONTROL_PORT`, `WEB_PORT`, `FEED_PORT`, `ENTRY_PORT` | no, defaults 8443, 8442, 9447, 9444 | control, web, worker, nginx | Published host ports |
| `ENTRY_CONF_DIR` | no, default `./deploy/nginx/conf.d` | nginx | Directory with the entry's server configuration |

The product services use the images built by `make build` (`local/waf-setup:dev`, `local/waf-control:dev`, `local/waf-worker:dev`, `local/waf-web:dev`, `local/waf-agent:dev`); every other image is pinned by tag and digest in `deploy/versions.env`. To run the profiles on another host, load or retag those images there under the same names.

| Service | CPU limit | Memory limit |
|---|---|---|
| postgres | 2 | 2 GiB |
| redis | 1 | 512 MiB |
| control | 2 | 1 GiB |
| worker | 1 | 512 MiB |
| web | 1 | 768 MiB |
| agent, agent2 | 2 each | 2560 MiB each |
| nginx | 1 | 256 MiB |
| setup, migrate | 1 each | 256 MiB each |

The limits are starting values chosen from the defaults of the components (an agent runs up to two image workers of 768 MiB each); they are not derived from a measurement.

Limits of the two files as written:

- Both carry the project name `waf` and identical definitions of the shared `state` and `ctl` networks and of the `secrets` volume, so on one host they form one project and the agents reach the state store and the agent listener of the control plane. `agent.yml` alone renders, but on a host without the control file it has no state store, no control plane and an empty `secrets` volume. Running agents on another host needs reachable addresses in `STATE_STORE_ADDR` and `AGENT_CONTROL_URL`, networks that are not internal and a copy of the `agent` and `nginx` directories of the `secrets` volume; none of that is provided or tested here. The Helm chart in [scaling-and-resilience.md](scaling-and-resilience.md) is the multi-host path.
- `setup generate` issues the entry and agent certificates for the names `localhost` and `shop.example.com`, and the shipped `deploy/nginx/conf.d/waf.conf` names the same hosts. A real domain needs the operator's own server configuration through `ENTRY_CONF_DIR` and its own certificate; the files do not automate that.
- The agents verify the application with the trust material in the `origin` directory of their secrets, so the application certificate must chain to the installation root.
- The worker keeps `WORKER_LIVE_WRITES=0` unless the operator sets it; writes to real provider firewalls were never verified ([waf-connectors.md](waf-connectors.md)).
- `scripts/backup.sh`, `scripts/upgrade.sh` and the other scripts act on the demo project through `scripts/compose.sh` and were not adapted to these files.

## Where secrets live

| Item | Place | Written by | Read by |
|---|---|---|---|
| Root certificate and its private key, service certificates, database and state store passwords, policy signing key, session key, agent certificate authority | the `secrets` volume (`<project>_secrets`), one directory per service, directories 0500, files 0400 | `setup generate` in the `setup` container, at every `make up`, never replacing what exists | each service mounts only its own directory read-only at `/run/secrets/waf` |
| Public root certificate | `.local/pki/ca.crt` on the host, mode 0644 | `make up` (export from the volume) | browsers and command line clients of the operator |
| Provider credentials of firewall connectors | the `workervault` volume | the operator, see [waf-connectors.md](waf-connectors.md) | the worker only |
| Agent identities and last verified policy | the `agentstate` and `agentstate2` volumes | the agents | the agents only |
| Optional AI provider key | `.env` on the host as `CELERIS_API_KEY`, then the file `celeris_api_key` in the control plane directory of the `secrets` volume | the operator, then `setup generate` | `setup` reads the variable, the control plane reads the file |
| AI provider key entered in the panel | the database column `waf.ai_connections.sealed_key`: AES-256-GCM, sealed with a key that is derived from `mfa.key` in the control plane directory of the `secrets` volume and bound to the organisation and the kind of connection | an owner or admin, on the AI review page under "Provider connection" | the control plane only; the key is write-only, no API returns it and it is not written to a log. A database backup without the `secrets` volume cannot open it |
| Backup key or passphrase | wherever the operator keeps it, outside the repository | the operator | `scripts/backup.sh`, `scripts/restore.sh`, `scripts/upgrade.sh`, `scripts/rollback.sh` |

No secret is passed to a service in an environment variable. `.env` is ignored by git and holds ports, the product name and, only if the operator adds it, the provider key. `.local/` is ignored by git and holds the public root certificate, backups, rollback points and support bundles.

## Product name

The name shown by the control plane, the worker and the panel is read from `PRODUCT_NAME`.

```
PRODUCT_NAME=wafvox
```

Set the line in `.env` and run `make up`; the three services are recreated with the new value. An empty or unsafe value falls back to "WAF Console". File names, image names and the Go module do not carry the name.

## Optional AI provider key

With first-install defaults no call leaves the installation: the provider is local, the key is empty and the monthly ceiling `CONTROL_AI_MONTHLY_CAP_USD` is 0. Background, consents and costs are in [ai-review.md](ai-review.md) and [celeris-integration.md](celeris-integration.md).

The key can instead be entered in the panel: an owner or admin stores it on the AI review page (`/app/ai`) under "Provider connection", without editing a file and without running the setup step again. An OpenAI-compatible endpoint (address, model, key) is set in the same place. Details are in [ai-review.md](ai-review.md), section "Provider connection in the panel". The file route below stays valid and is the fallback when nothing is set in the panel. An installation started with `make install` has only the panel route: the setup step of `deploy/compose/control.yml` does not read `CELERIS_API_KEY`.

1. Put the key into `.env` as `CELERIS_API_KEY` and set `CONTROL_AI_MONTHLY_CAP_USD` above zero.
2. Run the setup step and restart the control plane. `setup generate` writes the key to a file that only the control plane can read and removes that file when the variable is empty.

```
docker compose --project-directory . --env-file deploy/versions.env --env-file .env -f docker-compose.yml --profile setup run --rm -T setup generate
docker compose --project-directory . --env-file deploy/versions.env --env-file .env -f docker-compose.yml up -d --wait control
```

The two commands name `docker-compose.yml` alone on purpose. `make demo`, `make up` and `scripts/compose.sh` add the test overlay `deploy/compose/test.yml`, which blanks the key for the setup step and points the control plane at a local simulator, so in the development stack an operator key never reaches any container. The two commands above were written from the Compose files and were not executed in this stage.

3. In the panel an owner switches external calls on for the organisation, as described in [ai-review.md](ai-review.md). The key alone enables nothing.

## Ports

The ports of `make install` are listed under "Names, ports and files" above. The table below is that of the demo. Every published port is bound to `127.0.0.1`. The values come from `.env`; the defaults are those of `.env.example`.

| Setting | Default | Service | Content |
|---|---|---|---|
| `CONTROL_PORT` | 8443 | control | control plane API and `/healthz` |
| `WEB_PORT` | 8442 | web | panel |
| `GATEWAY_PORT` | 9443 | agent | protected sample shop, agent directly at the edge |
| `NGINX_PORT` | 9444 | nginx | same shop behind the NGINX entry |
| `APACHE_PORT` | 9445 | apache | same shop behind the Apache HTTP Server entry |
| `ADAPTER_PORT` | 9446 | adapter | same shop behind the server adapter |
| `FEED_PORT` | 9447 | worker | pull-list feed for firewalls that fetch a list |

The database, the state store, the origin, the agent listener of the control plane (8444), the decision service (8445) and the management listeners (9444, 9447) are reachable only on internal Docker networks. To reach a published port from another machine, put your own reverse proxy or tunnel in front; the Compose file does not publish on other addresses.

## A second installation on the same host

A second installation needs its own working copy, its own Compose project name, its own host ports and, while the first one exists, its own fixed subnets. All of it is set in the `.env` of the second working copy; the scripts need no change. Docker Compose gives `COMPOSE_PROJECT_NAME` precedence over the `name` written in the Compose file.

Before the first `make demo` in the second working copy, check which project the commands will act on. The line must show the new name; if it shows `wafdemo`, export `COMPOSE_PROJECT_NAME` in the shell as well and do not continue until it is right, because every command, including removal, acts on the project that is printed.

```
sh scripts/compose.sh config | head -n 1
```

```
COMPOSE_PROJECT_NAME=wafsecond
CONTROL_PORT=18443
WEB_PORT=18442
GATEWAY_PORT=19443
NGINX_PORT=19444
APACHE_PORT=19445
ADAPTER_PORT=19446
FEED_PORT=19447
PANEL_SUBNET=172.30.248.0/28
MESH_SUBNET=172.30.251.0/24
MESH_DYNAMIC_RANGE=172.30.251.128/25
CDN_SUBNET=172.30.250.0/24
AGENT_MESH_ADDRESS=172.30.251.11
AGENT2_MESH_ADDRESS=172.30.251.12
AGENT_POOL_ADDRESS=172.30.251.11
AGENT2_POOL_ADDRESS=172.30.251.12
```

Limits of this arrangement:

- The image names `local/waf-*:dev` are shared by every installation on one Docker host. Building in one working copy moves the names for all; a running container keeps its image until it is recreated. `scripts/drill.sh` avoids this by renaming the images in its own copies of the Compose files.
- The trusted proxy ranges in `deploy/nginx/conf.d/waf.conf` and `deploy/apache/httpd.conf` name the default subnet `172.31.250.0/24`. With another `CDN_SUBNET` the trusted-proxy behaviour of the entries differs until those files are adjusted.
- The test overlay adds `HOOKS_SUBNET`, `MODEL_SUBNET`, `SIM_SUBNET` and `LAB_MESH_ADDRESS`; they need other values as well when both installations run the development stack.
- Coexistence of two running installations was not executed in this stage. `scripts/drill.sh` stops the development installation first and uses the default subnets.

## Trusting the local certificate

The installation does not modify the system trust store. The root certificate is in `.local/pki/ca.crt`.

- Command line: `curl --cacert .local/pki/ca.crt https://localhost:8443/healthz`
- macOS: the certificate can be imported in Keychain Access and "Always Trust" selected for this certificate.
- Linux: depending on the distribution it can be copied under `/usr/local/share/ca-certificates/` and `update-ca-certificates` run.

This certificate is for the local installation only. Its private key never leaves the Docker volume.

## Agent settings for uploads

File processing is on by default and needs no setting in the local demo. The agent reads the following environment variables at start; an invalid value stops the agent.

| Environment variable | Default | Meaning |
|---|---|---|
| `AGENT_UPLOADS` | `on` | `off` disables file processing. A route with files then answers `503` |
| `AGENT_IMAGE_TIMEOUT` | `15s` | Time limit for processing one file. A duration between `100ms` and `2m` |
| `AGENT_IMAGE_MEMORY_MB` | 768 | Memory limit of the image worker process, 32 to 16384 |
| `AGENT_IMAGE_CPU_SECONDS` | 10 | CPU time limit of the image worker process, 1 to 600 |
| `AGENT_IMAGE_PARALLEL` | 2 | Image worker processes that run at the same time, 1 to 64 |
| `AGENT_QUARANTINE_DIR` | `<AGENT_STATE_DIR>/quarantine` | Directory for uploads that are held for background processing. Must be an absolute path |
| `AGENT_QUARANTINE_JOBS` | 64 | Uploads held at the same time, 1 to 4096 |
| `AGENT_QUARANTINE_MB` | 256 | Total size of held uploads in MiB, 1 to 65536 |

The image worker is the agent binary itself, started as `agent imagework`; nothing else has to be installed. The quarantine directory is created with mode 0700 and emptied at every start, so agents must not share it. Details: [file-and-response-inspection.md](file-and-response-inspection.md).

## Removal

Installation for your own application: `make install-stop` stops the services and deletes no persistent data. `make install-remove` asks for the project name and then runs `down --volumes --remove-orphans` on the project of the settings file; this irreversibly deletes its secrets, certificates, database, state store, agent identities and worker vault. What remains on the host afterwards and can be deleted by hand: `.local/install/` (settings file, public root certificate, join token), the images `local/waf-*` and the build cache of Docker.

Demo: `make down` stops the services and deletes no persistent data.

To delete the demo installation with all of its data:

```
sh scripts/compose.sh --profile setup --profile test down --volumes --remove-orphans
```

This irreversibly deletes the secrets, the certificates, the database, the state store, the agent identities and the worker vault. Take a backup first if anything has value ([backup-and-restore.md](backup-and-restore.md)). What remains on the host afterwards and can be deleted by hand: `.env`, `.local/` (public root certificate, backups, rollback points, support bundles), the images `local/waf-*` and the build cache of Docker.
