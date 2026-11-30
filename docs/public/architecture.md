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

## Key Architectural Guarantees

1. **Single Authoritative Engine**: Both the `stackparity` CLI and the optional `127.0.0.1` Streamlit dashboard read and write the same SQLite store (`~/.stackparity/data/scanner.db` when installed, or local `data/scanner.db` in a checkout).
2. **Standardized Finding Schema**: Every engine normalizes findings into `StandardFinding`, explicitly separating `CONFIRMED_VULNERABILITY` from `OBSERVED_CHANGE`, `HEURISTIC_FLAG`, and `CONFIGURATION_RISK`.
3. **Uncapped Graph Model**: Dependency graphs preserve 100% of nodes, edges, and paths in `O(V + E)` and render progressively in WebGL via Sigma.js and Graphology.
