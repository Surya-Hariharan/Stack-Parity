# Scan pipeline and agents

A local folder and a supported GitHub URL share the same analysis pipeline once a source directory is available. The command or dashboard supplies options, the orchestrator resolves the target, and the pipeline writes a scan record.

## Entry points and scan state

1. The [CLI](../../src/cli/main.py) or [dashboard server](../../src/stackparity/web_server.py) supplies a target and scan options to the [orchestrator](../../src/core/scan_orchestrator.py).
2. The orchestrator inspects a local directory in place or prepares a temporary checkout for a remote target. It checks scan cache reuse where applicable and builds the [scan state](../../src/core/scan_state.py).
3. The [pipeline](../../src/orchestration/pipeline.py) passes lightweight graph state between stages. Larger data such as components, evidence, and the dependency graph stays in the in-memory scan state associated with the scan ID.

## Stage order

| Stage group | What happens |
| --- | --- |
| Discovery | Discover the project, classify technologies, and plan applicable checks. |
| Inventory | Parse lockfiles, generate and validate the SBOM, run pipeline and container checks, assess inventory quality, and optionally run a second inventory pass before metadata enrichment and graph construction. |
| Detection | Run advisory matching, verification, and investigation alongside typosquatting, lockfile history, package risk, and suspicious-change analysis. |
| Analysis | Join both branches, score risk, explain evidence, and plan fixes. Scan-time fix checks evaluate candidates. Approval and application happen in the remediation workflow. |
| Output | Update finding memory, assemble the result, produce the summary and exports, and finalize the scan record. |

The [runtime](../../src/agents/runtime.py) records progress and stage outcomes. Stage wrappers report failures and skip stages with unmet prerequisites when applicable. Independent stages can still finish. Cancellation is checked at stage boundaries.

## From evidence to a result

[Specialist agents](../../src/agents/specialists.py) perform discovery, inventory, graph construction, advisory checks, and threat analysis. The [investigator](../../src/agents/investigator.py) follows a bounded, read-only evidence-gathering loop. Optional model reasoning is controlled by scan options and [the security model](../public/security-and-ai.md).

The [supervisor](../../src/orchestration/supervisor.py) assembles the result and [normalizes findings](../../src/core/finding_schema.py) into a common schema. The [reporting view](../../src/reporting/view.py) derives coverage, counts, and display fields for the CLI, API, and reports. See [API and data contracts](../public/api-contracts.md).
