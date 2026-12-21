<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/lockup-dark.svg">
    <img src="docs/brand/lockup-light.svg" alt="wafvox" width="220">
  </picture>
</p>

An endpoint-aware web application firewall that you install on your own computer or server. For every route you define the expected method, fields, types and limits; each request is evaluated against that contract and the OWASP CRS rules before it reaches the origin.

Status: all specification stages 00–17 are implemented and passed their gate checks. Passed stages, measured results and what is not verified are in `docs/test-results.md`.

What it does

- Endpoint policies: per route the expected method, fields, types and limits, enforced before the request reaches the origin, together with OWASP CRS; observe mode, signed staged rollout and rollback.
- Route tools in the panel: switch many routes between observe and enforce in one draft change, and try a request against the draft and the published version without sending it anywhere.
- Promotion of a policy into the draft of another environment after a diff, and observe-mode route suggestions from value-free shapes of traffic that matched no route.
- OpenAPI 3.0/3.1 and Swagger 2.0 import into the policy draft from the panel or a CI job (`docs/ci-sync.md`), and export of the endpoint rules as OpenAPI 3.1.
- Runs inline at the edge, behind NGINX or Apache HTTP Server, or as a decision service for other servers; several agents behind one entry, join tokens for scale-out.
- Security sessions, refusal counters and local restrictions; tasks for sixteen external firewall providers and custom REST connectors, with local simulators.
- File and response inspection, optional background AI review with explicit consent and spending caps.
- Prompt-injection protection for fields passed to an AI model, measured on a labelled set (`docs/prompt-injection.md`), and response holds for leaked canary tokens and credentials.
- Unsampled usage ledger, traffic analytics with breakdowns, comparison and CSV, alerts with signed webhooks, Slack, Microsoft Teams and mail.
- Multi-tenant organisations with built-in and custom roles and environment-scoped members; a staff area for support.
- An OpenAPI 3.1 description of the management API (`api/management-v1.yaml`, served at `/api/v1/openapi.json`) and an interactive reference at `/docs/api`.
- English and Turkish, light and dark theme; the product name is set with `PRODUCT_NAME`.

## How it works

<p>
  <img src="docs/how-it-works.svg" alt="An endpoint is described once and becomes a set of rules; the agent lets a normal request through to the application and refuses an attack" width="900">
</p>

You describe an endpoint in a short text or import its OpenAPI definition, the text becomes a rule draft, and you publish the rules. The agent then decides every request locally from those rules and OWASP CRS. A model can help with the draft and reviews sampled, masked values in the background; it is not in the path of a request unless you turn that on for chosen fields (`docs/model-decision.md`).

## Measured results

Measured with a synthetic labelled set of 34,400 requests sent through the running WAF with the real `celeris-1.1-decision` model, and with load steps on one agent on the development machine.

<p align="center">
  <img src="reports/dashboard/charts/readme-attacks-caught.svg" alt="Labelled attacks caught by the rules, by the model and by both" width="47%">
  <img src="reports/dashboard/charts/readme-load-steps.svg" alt="Requests per second answered by one agent at each load step" width="47%">
</p>
<p align="center">
  <img src="reports/dashboard/charts/readme-model-caught.svg" alt="Contradicting values the model caught on its own" width="47%">
  <img src="reports/dashboard/charts/readme-model-flagged.svg" alt="Valid values the model flagged on its own" width="47%">
</p>

- **Attacks:** the rules and the model together refused **1,152 of 1,152** labelled attacks, and **0 of 32,000** normal requests were refused wrongly.
- **Load:** one agent passed every step up to **3,500 requests per second** on the development machine; the 4,000 step failed.
- **Model alone:** it caught **92.6 to 98.0%** of the held-back contradicting values but also flagged **10.4 to 13.2%** of the valid ones, so it decides together with the rules, not instead of them.

## Quick start

Requirements: Linux or macOS, Docker Engine 28.0 or later, Docker Compose 2.26 or later, GNU Make. Supported platforms and what was verified on each are in `docs/platforms.md`.

The step-by-step guide for a first installation, from installing Docker to an application behind your own NGINX, is [`docs/getting-started.md`](docs/getting-started.md).

### Install it on your own machine

```
git clone https://github.com/fatkz/wafvox.git
cd wafvox
make preflight
make install
```

The command builds the images, generates secrets and certificates, applies the migrations and starts the control plane, the worker and the panel, and nothing else: no site, no agent, no sample application. At the end it prints the panel address (`https://localhost:7442/login`) and a single-use setup link for the first administrator (`https://localhost:7442/setup?token=…`). Open it: the setup screen asks only for the language, the organisation name and the administrator account, then signs you in and opens "Connect a site". There you enter your application (name, public host name, origin address), choose where the firewall sits (agent at the edge, behind NGINX, behind Apache HTTP Server, or the server adapter) and create the join token; the page shows the two commands that start the agents:

```
sh scripts/install.sh token
ORIGIN_URL=https://app.internal:8443 make install-agent
```

| Command | Result |
|---|---|
| `make install` | Prepares and starts the installation, safe to repeat; settings are in `.local/install/install.env` (mode 0600) |
| `make install-admin` | Prints a new setup link while no administrator exists; a link is valid for 30 minutes |
| `make install-confirm HOST=<host name>` | Confirms a site whose host name has no public DNS record, from the host of the installation |
| `make install-agent` | Starts two agents and the NGINX entry for the site whose join token was stored |
| `make install-status` | Lists the services |
| `make install-mail` | Prints the newest stored messages (password resets, invitations) with their links; the installation sends no e-mail |
| `make install-stop` | Stops the services and keeps the data |
| `make install-remove` | Asks for the project name and deletes the installation with its data |

An application on the same machine is reached as `host.docker.internal`, not `localhost`. An application without TLS on a private address is started with `ORIGIN_TRUST=plain ORIGIN_URL=http://10.0.4.7:8080 make install-agent`, one with a publicly trusted certificate with `ORIGIN_TRUST=system`, one with your own authority with `ORIGIN_TRUST=ca ORIGIN_CA_FILE=…`. To keep your own NGINX or Apache HTTP Server in front, `sh scripts/install.sh entry-files nginx` (or `apache`) writes the files it needs and the page generates its configuration; the steps are in `docs/installation.md`, "Put your application behind it".

The Compose project is `wafvox`, the ports are 7442 (panel), 7443 (control plane), 7444 (NGINX entry), 7445 (agent at the edge), 7447 (feed) and 7448 and 7449 (agent listeners for your own NGINX or Apache), all on `127.0.0.1`. What the installation does not set up, such as a certificate for a public host name, is listed in `docs/installation.md`.

### Or try the demo with a sample shop

The demo is a sample for trying the product: the same services plus a sample shop, its site `shop.example.com`, two agents that enrol by themselves, three entries, test hooks and simulators. It uses its own Compose project (`wafdemo`) and ports and can run next to the installation above.

```
cp .env.example .env
make demo
make smoke
```

At the end, `make demo` prints a single-use setup link for the first administrator on the panel address (`https://localhost:8442/setup?token=…`). Open it: the setup screen asks only for the language, the organisation name and the administrator account, then signs you in. The link is valid for 30 minutes; `make admin` generates a new one.

| Address | Content |
|---|---|
| `https://localhost:9443` | Protected sample shop, agent directly at the edge |
| `https://localhost:9444` | Same shop, behind the NGINX entry |
| `https://localhost:9445` | Same shop, behind the Apache HTTP Server entry |
| `https://localhost:9446` | Same shop, behind the server adapter that uses the decision service |
| `https://localhost:8443` | Control plane |
| `https://localhost:8442` | Landing page; the panel sign-in is at `/login` |

| Command | Result |
|---|---|
| `make demo` | Prepares secrets, applies migrations, starts the demo services; safe to repeat |
| `make build` | Builds the images |
| `make up` | Starts the services and waits for them to be healthy |
| `make smoke` | Proves allow and block with the request counter of the origin |
| `make test` | Unit, contract, integration and counter tests |
| `make test-e2e` | Browser journey through the panel on the running stack |
| `make bench` | Short local performance measurement with a result file |
| `make integration-nginx` | Shared matrix on the local NGINX entry |
| `make integration-apache` | Shared matrix on the local Apache HTTP Server entry |

The local root certificate of the demo is written to `.local/pki/ca.crt`. Run `make down` to stop the demo.

## Documentation

| File | Topic |
|---|---|
| `docs/getting-started.md` | First installation step by step, with a worked example behind your own NGINX |
| `docs/installation.md` | Installation, first start, secrets, removal |
| `docs/configuration.md` | Every environment setting of every component |
| `docs/operations.md` | Daily checks, health, metrics, logs, outages |
| `docs/upgrade-and-rollback.md` | Upgrading an installation and going back |
| `docs/backup-and-restore.md` | Encrypted backups and restore |
| `docs/scaling-and-resilience.md` | Several agents, Helm chart, what happens when a part fails |
| `docs/support.md` | Reporting a problem, the redacted support bundle |
| `docs/architecture.md` | Components, networks, decision order |
| `docs/data-model.md` | Entities of the data model, their owners and retention |
| `docs/policy.md` | Endpoint policies: draft, preview, rollout pipeline, agent verification |
| `docs/policy-language.md` | Policy bundle and route field reference |
| `docs/sessions-and-enforcement.md` | Security session, block counters, local restrictions |
| `docs/file-and-response-inspection.md` | Image uploads, held uploads and inline response inspection |
| `docs/waf-connectors.md` | External firewall connectors and their verification state |
| `docs/ai-review.md` | Optional background review: what leaves, consents, spending caps |
| `docs/usage-and-alerts.md` | Traffic counters, the usage ledger, reconciliation, alerts and webhooks |
| `docs/analytics.md` | Analytics screen and endpoints: breakdowns, comparison, refusal tables, CSV, measured query times |
| `docs/performance.md` | Measurement method, short profiles, quality set, what was not run |
| `deploy/nginx/README.md` | NGINX entry |
| `deploy/apache/README.md` | Apache HTTP Server entry |
| `docs/decision-api.md` | Decision service: decision, response inspection, outcome reporting |
| `docs/management-api.md` | Panel, management and agent endpoints |
| `docs/adapter.md` | Server adapter and failure policy |
| `docs/accounts.md` | Accounts, sessions, built-in and custom roles, environment-scoped members, tenant isolation |
| `docs/agent-enrollment.md` | Agent enrolment, join tokens and certificates |
| `docs/decisions.md` | Architecture decisions and their rationale |
| `docs/test-results.md` | Evidence per stage: what ran, what was measured, what was not verified |
| `docs/brand/README.md` | Icon and colours |
| `CONTRIBUTING.md`, `SECURITY.md` | Contributing and reporting a vulnerability |

## Development

```
make verify
python3 quality/gate.py status
```

`make verify` runs the format, build, dependency and licence checks, followed by the acceptance tests of the passed stages.

## Licence

wafvox is open source under the Apache License 2.0; see `LICENSE` and `NOTICE`. There are no paid plans, subscriptions or usage limits.

