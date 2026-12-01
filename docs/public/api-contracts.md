# API and data contracts

The dashboard uses the same engine, database, and remediation lifecycle as the CLI. This reference describes the local API and the shared result model.

## Access and write protections

The server binds to `127.0.0.1`, accepts `localhost` and `127.0.0.1` host headers, and rejects cross-origin writes. Each `POST` or `DELETE` needs the `X-StackParity-Token` header. The dashboard launcher generates the token for the server and delivers it in a `<meta name="stackparity-token">` tag. Local processes that can reach the port can read results.

## Endpoints

| Endpoint | Behavior |
| --- | --- |
| `GET /api/health` | `{status, version}` |
| `GET /api/diagnostics` | Tools, extras, plugins, ecosystem matrix, configuration problems. No secrets. |
| `GET /api/scans?limit=N&offset=N` | Paginated history |
| `GET /api/scans/{id}` (`latest` allowed) | Stored result plus `view`, `remediation_lifecycle` (candidates with diff, evidence, alternatives and evaluated state), `approvals` (legacy) and `remediation_runs`. `422` if a stored record cannot be read. |
| `GET /api/scans/{id}/export/{kind}` | `sbom`, `sarif`, `vex`, `vulnerabilities`, `consolidated`, `markdown`, `html` |
| `POST /api/job` | `{target, offline?, deep?}`: scan a local directory |
| `GET /api/job` | Status, agent, message and progress (0 to 1) |
| `DELETE /api/job` | Cancel at the next stage boundary (send `{}`) |
| `POST /api/scans/{id}/remediation/{item}` | `{decision: approved\|rejected\|skipped\|pending_review, reason?, choice?}`. `409` for manual recommendations, stale patches and candidates that already have a PR. |
| `POST /api/scans/{id}/remediation-actions/validate` | `{run_tests?}`: validate the approved changes in a temporary worktree; returns status, tests, rescan, diff. |
| `POST /api/scans/{id}/remediation-actions/apply` | Requires `confirm: "apply"` and the reviewed `expected_diff_sha256` from validation. Returns `409` if the validated diff changes or the checkout fails its safety checks. |
| `POST /api/scans/{id}/remediation-actions/publish` | `{confirm: "publish", run_tests?}`: validate, push and open a GitHub PR. `409` without a GitHub remote and an authenticated `gh`. |
| `GET /api/scans/{id}/remediation/{item}/preview` | Pull request draft |
| `/ws/sync` | Same-origin snapshots with `latest_scan_id` and the 25 most recent scans on connection and when the database changes. |

Remediation actions support `run_tests`, `lockfiles`, and `allow_network`. Application can also include generated lockfiles with `include_lockfiles`. Applying or publishing with a stale lockfile requires the separate `allow_stale_lockfile` flag.

## `coverage`

Stored on each result and returned by `scan --json`.

```json
{
  "vulnerability": {"state": "assessed | partial | not_assessed", "source_state": "ok", "reason": "", "unscanned_components": 0},
  "inventory": {"state": "assessed | partial | not_assessed", "source": "syft", "unresolved": 0},
  "complete": true,
  "gaps": []
}
```

`policy_result` carries `coverage_complete` and `coverage_gaps`.

## `view`

The backend computes the view when a scan is read, including older stored scans. It supplies `coverage`, `counts`, `severity`, `exposure`, `ecosystems`, `top_findings`, `non_cve`, `graph`, `pipeline`, and `remediation`. Top findings are ordered by contextual risk. Non-CVE findings include classification, confidence, severity, evidence location, and recommendation. Clients display these backend values directly.

## Other result keys

`standardized_findings` (one schema for every engine), `scanner_status`, `plugins`, `plugin_findings`, `source_status`, `sbom_tool.attempts`, `errors`, `limitations`, `inspection.technologies`, `graph` (complete node and edge lists).

## Exports

Exports include CycloneDX SBOM, CycloneDX 1.6 VEX, SARIF 2.1.0, Markdown, HTML and JSON. SARIF represents dependency install-hook declarations from lockfile flags as `run.properties.lockfileInstallMetadata`. Findings based on suspicious script contents still appear as SARIF results.
