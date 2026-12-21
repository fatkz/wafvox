# Security policy

## Reporting a vulnerability

Report security problems privately. Do not open a public issue, pull request or discussion for a vulnerability, and do not attach a support bundle to a public report.

Use the private vulnerability reporting of the repository: the "Report a vulnerability" button on its Security tab. It creates an advisory that only the maintainers and you can read. If the button is not available, ask in an issue, without details, for a private contact.

Include what you can:

- the commit or release you tested and how the installation was started;
- the component (agent, control plane, panel, worker, adapter, setup, scripts) and the route or endpoint;
- steps or a request that reproduces the problem, the result you saw and the result you expected;
- what an attacker gains and what the attacker needs first.

Test only installations you own. Do not test against installations or provider accounts of other people, and do not use real personal data.

What to expect: this is a volunteer project and gives no service level. The maintainers aim to acknowledge a report within 7 days and to agree on a disclosure date with the reporter. Without other agreement, details are published when a fix is available or 90 days after the report, whichever comes first. Reporters are credited in the advisory unless they ask not to be.

## Supported versions

| Version | Security fixes |
|---|---|
| the `main` branch | yes |
| the most recent tagged release, once releases are tagged | yes |
| anything older | no; upgrade with `scripts/upgrade.sh` |

No release has been tagged at the time of writing. The project is under active development; `docs/test-results.md` shows which stages passed.

## Scope

In scope:

- a request that should be blocked by an enforced policy and reaches the origin, or a restriction that can be bypassed;
- reading or changing data of another organisation, or acting beyond the role of an account or management key;
- bypass of sign-in, multi-factor sign-in, session handling, CSRF protection or re-authentication in the control plane and the panel;
- forging, replaying or downgrading a signed policy bundle, an agent identity or an agent enrollment;
- the control plane, the worker or an alert receiver being used to reach internal addresses;
- secrets, tokens or request content in logs, reports, support bundles, backups or environment variables;
- the installation, upgrade, rollback, backup, restore and support scripts deleting or exposing data they should keep;
- memory safety, resource exhaustion or a crash of an agent caused by a single request or upload.

Out of scope:

- the sample shop, the simulators and the test hooks of the development stack (`CONTROL_TEST_HOOKS`, `AGENT_TEST_HOOKS`, `WORKER_TEST_HOOKS`, `SHOP_TEST_HOOKS`), unless they are reachable in an installation that did not enable them;
- the demo conveniences that `CONTROL_DEMO=1` switches on, when used as documented;
- findings that need access to the Docker host, the secrets volume or the backup key;
- volumetric denial of service;
- missing hardening of third-party products behind a connector, and the provider firewalls themselves;
- vulnerabilities in dependencies without a way to reach them through this product; report those upstream. The weekly `audit` workflow lists known ones.

## Design notes for reviewers

The trust boundaries, the networks and the decision order are in `docs/architecture.md`; accounts, sessions and tenant isolation in `docs/accounts.md`; secrets handling in `docs/installation.md`.
