# API and Data Contracts

The dashboard is a client of the same engine and database as the CLI. It binds to `127.0.0.1`, accepts only `localhost`/`127.0.0.1` host headers, and rejects cross-origin writes. Any local process that can reach the port can read results and start scans.

| Endpoint | Behaviour |
|---|---|
| `GET /api/health` | `{status, version}` |
| `GET /api/diagnostics` | Tools, extras, plugins, ecosystem matrix, configuration problems. No secrets. |
| `GET /api/scans?limit=N&offset=N` | Paginated history |
| `GET /api/scans/{id}` (`latest` allowed) | Stored result plus `view`, `approvals` and `remediation_runs`. `422` if a stored record cannot be read. |
| `GET /api/scans/{id}/export/{kind}` | `sbom`, `sarif`, `vex`, `vulnerabilities`, `consolidated`, `markdown`, `html` |
| `POST /api/job` | `{target, offline?, deep?}`: scan a local directory |
| `GET /api/job` | Status, agent, message and progress (0 to 1) |
| `DELETE /api/job` | Cancel at the next stage boundary (send `{}`) |
| `POST /api/scans/{id}/remediation/{item}` | `{decision: approved\|rejected\|needs_review, reason?}` |
| `GET /api/scans/{id}/remediation/{item}/preview` | Pull request draft |
| `/ws/sync` | Same-origin notifications when history changes |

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

Computed by the backend when a scan is read, so older stored scans get the same shape: `coverage`, `counts`, `severity`, `exposure`, `ecosystems`, `top_findings` (ordered by contextual risk score), `non_cve` (all non-CVE findings with `classification`, `confidence`, `severity`, evidence location and recommendation), `graph`, `pipeline` and `remediation` totals. Clients should display these and not recompute security figures.

## Other result keys

`standardized_findings` (one schema for every engine), `scanner_status`, `plugins`, `plugin_findings`, `source_status`, `sbom_tool.attempts`, `errors`, `limitations`, `inspection.technologies`, `graph` (complete node and edge lists).

## Exports

CycloneDX SBOM, CycloneDX 1.6 VEX, SARIF 2.1.0 (vulnerabilities and every non-CVE finding), Markdown, HTML and JSON.
