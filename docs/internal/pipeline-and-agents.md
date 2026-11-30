# Internal: LangGraph Pipeline, Agents & Standardized Schema

## 1. Execution Graph (`src/orchestration/pipeline.py`)

`build_graph()` compiles a `StateGraph(GraphState)` where `GraphState` is intentionally thin (`scan_id: str`, `trail: list[str]`), and heavy in-memory objects (`nx.DiGraph`, `components`, `vulns`, `evidence`) live in `ScanState` (`src/core/scan_state.py`) registered in `_REG[scan_id]`.

### Exact Node Topology
1. **Linear Discovery & Inventory**:
   `START -> discover -> classify -> plan -> lockfiles -> sbom_generate -> sbom_validate -> pipeline -> sbom_quality`
2. **Conditional SBOM Second Pass**:
   `sbom_quality` -> `route_quality()` -> `sbom_second_pass` (if `SBOMAgent.wants_second_pass(st)`) OR directly to `sbom_metadata` -> `graph`
3. **Parallel Detection Branches** (fan-out from `graph`):
   - **Branch A (CVE & Reachability)**: `graph -> vulnerability -> verification -> investigator`
   - **Branch B (Threat & Non-CVE)**: `graph -> typosquat -> lockfile_history -> package_risk -> suspicious_changes`
4. **Join, Scoring, Remediation & Export**:
   `[investigator, suspicious_changes] -> risk -> explain -> remediate -> validate_fix -> memory -> assemble -> summary -> export -> finalize -> END`

Every node is wrapped by `_wrap(name)`: exceptions never crash the pipeline; instead they call `rt.fail(sid, ...)` and append a limitation to `st.result["limitations"]`. Dependent nodes check `requires` and skip cleanly via `rt.skip(...)`.

## 2. Key Agent Modules

- `src/agents/runtime.py`: Defines `STEPS`, `AGENTS`, `AGENT_ROLES`, and `Runtime` (weighted progress calculation, step timings, and append-only decision trace).
- `src/agents/specialists.py`: Houses `ReconAgent`, `SBOMAgent`, `GraphAgent`, `VulnerabilityAgent`, `VerificationAgent`, `ThreatAgent`, `RiskAgent`, and `AnalystAgent`.
  - `ThreatAgent.suspicious_changes()` executes both `ChangeAnalyzer` (`src/suspicious_changes/analyzer.py`) and the modular `non_cve.run_all_scanners()` registry, populating `st.suspicious_changes`, `st.supply_chain_anomalies`, `st.sast_findings`, and `st.iac_findings`.
- `src/agents/investigator.py`: Bounded read-only tool loop (`advisory_facts`, `dependency_path`, `find_imports`, `package_meta`, `epss`, `read_snippet`) with a deterministic rule planner and optional grounded LLM planner.
- `src/agents/suspicious_change_agent.py`: LangGraph forensic investigator (`triage_node -> tool_executor_node -> reasoning_node -> grounding_gate_node -> synthesis_node`).
- `src/agents/pipeline_agent.py`: Runs static Dockerfile, Compose, and multi-CI rules (`src/pipeline_analysis/`) plus opt-in Trivy container image scanning (`src/containers/`).

## 3. Standardized Finding Schema (`src/core/finding_schema.py`)

`orchestration.supervisor.assemble()` calls `normalize_all_findings(res)` to produce `res["standardized_findings"]` as a list of `StandardFinding` dicts:
- `classification`: `"CONFIRMED_VULNERABILITY"` | `"OBSERVED_CHANGE"` | `"HEURISTIC_FLAG"` | `"CONFIGURATION_RISK"`
- Normalizers: `from_cve_finding`, `from_suspicious_finding`, `from_pipeline_finding`, `from_generic_non_cve`.
- Deduplicates by `f"{sf.source_engine}:{sf.finding_id}"`.
