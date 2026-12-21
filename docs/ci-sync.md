# Syncing an OpenAPI or Swagger document from CI

`scripts/openapi-sync.sh` uploads an API description from a build job into the policy draft of one site. It uses the same `POST /api/v1/orgs/{org}/sites/{site}/policy/import/openapi` endpoint as the panel's "Import OpenAPI / Swagger" dialog, so the conversion, the warnings and the conflict rules are identical (see "OpenAPI import" in `docs/policy.md`).

- By default the script only previews: it prints the source format, the number of routes that would be added, the draft revision, the parts that were left out (`remote_ref`, `cookie_param`, `media_type_not_supported` and the other codes) and the conflicts. Nothing is written.
- `--apply` writes the non-conflicting routes to the draft, using the revision returned by the preview. If someone changed the draft in between, the panel answers `409 DRAFT_CHANGED` and the job fails. Routes that already exist are never replaced. Nothing is published: building, testing and rolling out a version stay separate steps in the panel or the API.
- `--strict` fails the job with exit code 3 when the preview lists any left-out part or conflict, before anything is written.
- `--mode observe|enforce` sets the mode of the imported routes (default `observe`).

Supported inputs are OpenAPI 3.0.x and 3.1.x and Swagger 2.0, JSON or YAML, at most 1 MiB. External `$ref`s are reported as `remote_ref` and never downloaded, neither by the script nor by the control service.

## Usage

```
WAFVOX_API_KEY=wafk_… sh scripts/openapi-sync.sh \
  --url https://panel.example.com:8443 \
  --org 11111111-1111-4111-8111-111111111111 \
  --site 33333333-3333-4333-8333-333333333333 \
  --file api/openapi.yaml \
  --strict --apply
```

| Option | Meaning |
|---|---|
| `--url` | Panel address. Only `https://` is accepted; redirects are not followed and curl is restricted to HTTPS |
| `--org`, `--site` | Organisation and site ids, as shown in the panel address and in the site settings |
| `--file` | The document to upload |
| `--apply` | Write the draft; without it the script only previews |
| `--strict` | Fail when the document has parts that cannot be imported |
| `--mode` | `observe` (default) or `enforce` for the new routes |
| `--cacert` | CA bundle for a panel with a private certificate |

Exit codes: `0` success, `1` the panel refused the request or could not be reached (the error code, for example `DRAFT_CHANGED` or `PERMISSION_DENIED`, is printed), `2` wrong usage or input, `3` `--strict` found unsupported parts.

Requirements: a POSIX shell, `awk`, `sed` and `curl` 7.76 or later.

## The management key

Create the key with `POST /api/v1/orgs/{org}/api-keys` as a member with `apikey.write` (see `docs/accounts.md`), naming the permissions and, preferably, the environment. The key is shown once.

| Use | Permissions on the key |
|---|---|
| Preview only | `policy.read` |
| Preview and `--apply` | `policy.read` and `policy.write` |

Bind the key to the environment of the target site so it cannot touch other environments; a key bound to another environment receives `404 SITE_UNKNOWN`. Keys cannot publish, approve or roll back versions. Store the key as a CI secret and pass it only through the `WAFVOX_API_KEY` environment variable. The script never prints it, also not under `sh -x` (tracing is switched off at the start), does not put it on the curl command line (it is handed to curl through its configuration on standard input), and refuses a value that is not a `wafk_` key.

## GitHub Actions

```yaml
name: policy-sync
on:
  push:
    branches:
      - main
    paths:
      - api/openapi.yaml
  pull_request:
    paths:
      - api/openapi.yaml
permissions:
  contents: read
jobs:
  sync:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: checkout with actions/checkout v7.0.1
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - name: preview on pull requests
        if: github.event_name == 'pull_request'
        env:
          WAFVOX_API_KEY: ${{ secrets.WAFVOX_POLICY_READ_KEY }}
        run: sh scripts/openapi-sync.sh --url "${{ vars.WAFVOX_URL }}" --org "${{ vars.WAFVOX_ORG }}" --site "${{ vars.WAFVOX_SITE }}" --file api/openapi.yaml --strict
      - name: write the draft on main
        if: github.event_name == 'push'
        env:
          WAFVOX_API_KEY: ${{ secrets.WAFVOX_POLICY_WRITE_KEY }}
        run: sh scripts/openapi-sync.sh --url "${{ vars.WAFVOX_URL }}" --org "${{ vars.WAFVOX_ORG }}" --site "${{ vars.WAFVOX_SITE }}" --file api/openapi.yaml --strict --apply
```

Copy `scripts/openapi-sync.sh` into the application repository or fetch it at a pinned commit. Pull requests use a read-only key, so a pull request from a fork cannot change the draft; only pushes to `main` use the key with `policy.write`. After the job, review the draft in the panel (Endpoints) and publish through the normal build, test and rollout steps.

## Exporting

`GET /api/v1/orgs/{org}/sites/{site}/policy/export/openapi` (`policy.read`) returns the draft as an OpenAPI 3.1 document; `?version=<id>` returns a built version instead and `?format=yaml` returns YAML. Every route, method, typed parameter, limit, allowed value list and required flag is in the document; the forbidden content classes are in `x-wafvox-deny` on the schema, and the route id, mode and undefined-query rule in `x-wafvox-id`, `x-wafvox-mode` and `x-wafvox-additional-query` on the operation. Importing an exported document into another site produces the same routes (the import sets the mode from its own `mode` option). Expression rules, rule exclusions, rate limits, session and stream settings, file uploads and response limits other than the field list are not part of the export. The document names only the site hostname; no origin address, id or credential is included.
