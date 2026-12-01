# StackParity engineering guide

This guide maps the checkout to the scan, remediation, dashboard, and release workflows. For usage and supported features, start at the [documentation index](../README.md).

## Follow an operation

| Operation | Source path |
| --- | --- |
| Launch the CLI | [Package entry point](../../src/stackparity/cli.py) → [Typer commands](../../src/cli/main.py) |
| Scan a project | [Scan orchestrator](../../src/core/scan_orchestrator.py) → [LangGraph pipeline](../../src/orchestration/pipeline.py) → [Result assembly](../../src/orchestration/supervisor.py) |
| Approve or apply a fix | [CLI remediation UI](../../src/cli/remediate.py) or [dashboard server](../../src/stackparity/web_server.py) → [Remediation lifecycle](../../src/remediation/lifecycle.py) |
| Open the dashboard | [Starlette server](../../src/stackparity/web_server.py) → [React app](../../frontend/src/App.tsx) → [Scan sync hook](../../frontend/src/hooks/useScanSync.ts) |
| Build and publish a package | [Package configuration](../../pyproject.toml) → [Release workflow](../../.github/workflows/release.yml) |

## Repository map

| Location | Responsibility |
| --- | --- |
| [`src/stackparity`](../../src/stackparity) · [`src/cli`](../../src/cli) | Installed command, terminal workflows, dashboard server, and legacy dashboard entry point |
| [`src/core`](../../src/core) · [`src/config`](../../src/config) | Scan options, repository discovery, settings, network policy, plugins, and shared models |
| [`src/orchestration`](../../src/orchestration) · [`src/agents`](../../src/agents) | Pipeline topology, specialist tasks, progress, and result assembly |
| [`src/ecosystems`](../../src/ecosystems) · [`src/sbom`](../../src/sbom) · [`src/graph`](../../src/graph) | Format discovery, package inventory, CycloneDX, and dependency topology |
| [`src/vulnerability`](../../src/vulnerability) · [`src/reachability`](../../src/reachability) · [`src/intel`](../../src/intel) | Advisory matching, usage evidence, and vulnerability intelligence |
| [`src/non_cve`](../../src/non_cve) · [`src/suspicious_changes`](../../src/suspicious_changes) · [`src/pipeline_analysis`](../../src/pipeline_analysis) · [`src/containers`](../../src/containers) | Static checks, change analysis, CI and container checks, and optional image scanning |
| [`src/evidence`](../../src/evidence) · [`src/risk_analysis`](../../src/risk_analysis) · [`src/explainability`](../../src/explainability) · [`src/llm`](../../src/llm) · [`src/tools`](../../src/tools) | Evidence collection, prioritization, explanations, optional model reasoning, and investigator tools |
| [`src/remediation`](../../src/remediation) · [`src/validation`](../../src/validation) · [`src/sandbox`](../../src/sandbox) | Fix candidates, compatibility and validation, supported file edits, and test execution |
| [`src/storage`](../../src/storage) · [`src/reporting`](../../src/reporting) · [`src/policy`](../../src/policy) | SQLite, derived scan views, reports, and policy gates |
| [`frontend/src`](../../frontend/src) · [`src/ui`](../../src/ui) | Bundled React dashboard and optional legacy Streamlit UI, respectively |
| [`src/monitor`](../../src/monitor) | Reassesses saved inventories in the legacy dashboard's monitoring view |
| [`tests`](../../tests) · [`frontend/tests`](../../frontend/tests) · [`scripts`](../../scripts) | Engine and API tests, browser tests, and installed-wheel verification |
| [`.github/workflows`](../../.github/workflows) · [`policies`](../../policies) | Cross-platform CI, package publishing, Guardian scanning, and policy definitions |

## Implementation guides

- [Scan pipeline and agents](pipeline-and-agents.md)
- [Dependency graph and dashboard](dependency-graph.md)
- [Detection and remediation lifecycle](non-cve-and-remediation.md)
- [CLI, packaging, and storage](cli-packaging-and-storage.md)

For a first change, follow [Contributing](../../CONTRIBUTING.md) and pick the test boundary that matches the behavior you changed.
