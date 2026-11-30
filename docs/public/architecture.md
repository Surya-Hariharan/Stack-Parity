# StackParity Architecture

StackParity executes a deterministic, static-first LangGraph DAG that consolidates SBOM generation, dependency topology, CVE matching, Non-CVE detection, risk scoring, and worktree-isolated remediation into a single persisted scan record.

## Pipeline Overview

```mermaid
flowchart TD
    START([START]) --> DISCOVER["Recon: discover & classify"]
    DISCOVER --> PLAN["Supervisor: plan"]
    PLAN --> SBOM["SBOM: lockfiles -> generate -> validate -> quality -> metadata fusion"]
    SBOM --> PIPE["Pipeline: Dockerfile, Compose & CI/CD"]
    PIPE --> GRAPH["Graph: uncapped NetworkX DiGraph"]

    GRAPH -->|"Branch A"| VULN["OSV/NVD/KEV -> Verify -> Investigator (Reachability + EPSS)"]
    GRAPH -->|"Branch B"| THREAT["Typosquat -> Lockfile History -> Package Risk -> Suspicious & Non-CVE"]

    VULN --> RISK["Risk Scoring & Correlation"]
    THREAT --> RISK

    RISK --> EXPLAIN["Evidence-Grounded Explanations"]
    EXPLAIN --> REM["Remediation Planning & What-If Validation"]
    REM --> ASSEMBLE["Standardized Findings & SQLite Persistence"]
    ASSEMBLE --> END([END])
```

## Runtime and persistence

The Typer CLI and the optional Starlette/React dashboard call the same scan engine. The engine writes the final record to SQLite and keeps generated SBOMs in the configured artifact store. Both interfaces export the stored CycloneDX file. Local scans use the source directory in place. Pull request publication requires a separate authorized command.

New installations keep state under `~/.stackparity`. Set `STACKPARITY_HOME` to select another directory. An existing development checkout with a scan database retains its original store unless an explicit home is supplied. See [Configuration](configuration.md).

## Shared read model

`reporting/view.py` derives coverage and every displayed figure from the stored result. The CLI summary, policy gate, reports and API use it, so interfaces cannot disagree. `core/capabilities.py` is the single tool registry behind `doctor`, `setup` and diagnostics.

## Extension points

Ecosystems, dependency parsers, non-CVE scanners, CI adapters and tools register themselves; installed packages are discovered through the `stackparity.plugins` entry-point group. See [Scanners and Plugins](plugins.md). The stage graph itself is fixed: stages are skipped or branch based on what was discovered, and branches for advisory and threat analysis run in parallel.

## Coverage and failure handling

A missing optional scanner, unresolved dependency, unavailable advisory source, failed stage or failed scanner appears in the result's coverage and limitations. A failing stage does not stop independent stages. Ctrl+C and dashboard cancellation take effect at the next stage boundary. See the [support matrix](support-matrix.md) and [API contracts](api-contracts.md).

The graph retains the complete topology; the browser draws it incrementally. Evidence paths are subject to configured depth and count limits. The dashboard serves one scan job per server process.
