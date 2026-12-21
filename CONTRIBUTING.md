# Contributing

wafvox is open source under the Apache License 2.0. Contributions are accepted under the same licence; by opening a pull request you confirm that you may license your work that way. There is no contributor agreement.

## Before you start

- Read `docs/decisions.md` (decisions and their reasons) and `docs/test-results.md` (what each stage verified and what is not verified).
- Requirements on the machine: Docker Engine 28.0, the Compose plugin 2.26, GNU Make, Python 3.10 for the test runner. Go and Node run in containers: `sh scripts/tools.sh gotools go test ./...`, `sh scripts/tools.sh webtools npm run typecheck`.
- `make preflight` names whatever is missing. `make demo` starts the whole installation.

## Rules that the checks enforce

- No comment lines in source code, scripts or configuration. Allowed: the script header (`#!`), Go compiler directives (`//go:`), the Dockerfile `# syntax=` line. Explain in documents and commit messages, and choose names that need no explanation.
- English everywhere: code, messages, tests, test data, interface text, documents.
- No secrets in files. A secret never travels in an environment variable of a service; it is a file written by `cmd/setup`.
- The specification attachments change only by owner decision: `quality/`, `api/decision-v1.yaml`, `tests/fixtures/`, `connectors/providers.json`, `examples/`. `tests/stage00/host/test_sources.py` pins each approved version by its hash and names the decision that records it.
- Versions of images and dependencies are pinned. New dependencies must pass the licence policy in `tools/qa/license-policy.json`.
- No live firewall writes, paid interfaces or tests against targets you do not own.
- Unmeasured capacity is never reported. A measurement is `PASS`, `FAIL` or `NOT_RUN`.

## How a change is made

1. Write the test first. For a new behaviour write the acceptance test, run it and see it fail on the assertion, not on a build or connection error. For a defect, first write the example that reproduces it.
2. Implement the smallest correct change and run the tests of the package you touched.
3. Run the suite of the stage the change belongs to: `make qa-NN`. Infrastructure problems must be reported with the marker text the runner knows, not as a failed expectation.
4. Before the pull request: `make fmt`, then `make verify`, which runs the passed stages through `quality/gate.py` with the time allowance `GATE_TIMEOUT` of the Makefile. Stage 17 installs, upgrades and rolls back a temporary installation; read "The drill" in `docs/upgrade-and-rollback.md` before running it, it needs free disk space and stops the development installation while it runs.
5. Update the documents that describe what you changed. A new environment variable needs a row in `docs/configuration.md`; the stage 17 suite fails without it.

Never weaken a test to make it pass, never skip a required test, never write a report by hand.

## Pull requests

- One topic per pull request, with the reason in the description and the commands you ran with their result. Say what you did not run.
- The pipeline in `.github/workflows/ci.yml` runs the prerequisites, the gate self-test, formatting and static checks, the licence check, the web checks and the stage suites, and uploads the reports. It runs with read-only permissions and uses no secrets; pull requests from forks get the same checks.
- A change to SQL comes with a migration file `migrations/NNNN_name.sql`. Applied migrations are never edited; the runner compares checksums.
- A change to the upgrade, rollback, backup or restore scripts comes with its host test under `tests/`.

## Reporting problems

Ordinary defects: an issue with the information listed in `docs/support.md`. Security problems: privately, see `SECURITY.md`.
