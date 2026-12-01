# StackParity — Internal Codebase Reference (Agent & Maintainer Guide)

> **Git-ignored internal documentation.** Do not move outside `docs/internal/` or un-ignore in `.gitignore`.

## Quick Orientation

| Area | Primary Entry / Module | Purpose |
|---|---|---|
| **CLI Entry Point** | `src/stackparity/cli.py` -> `src/cli/main.py` | Typer + Rich CLI (`stackparity`) with 11 commands (`scan`, `fix`, `pr`, `dashboard`, `graph`, `report`, `doctor`, `setup`, `history`, `init`, `auth login`). |
| **Dashboard Entry** | `src/stackparity/dashboard_app.py` | Packaged Streamlit app (`127.0.0.1` only), preloads persisted SQLite scans via `STACKPARITY_INITIAL_SCAN_ID` / `STACKPARITY_AUTOLOAD_LATEST`. |
| **Scan Orchestrator** | `src/core/scan_orchestrator.py` | Validates GitHub HTTPS URLs or local paths, manages workspaces/caching, creates `ScanState`, and invokes `orchestration.pipeline.run_pipeline`. |
| **LangGraph Pipeline** | `src/orchestration/pipeline.py` | Compiles the 28-node `StateGraph(GraphState)` with parallel Detect branches and SQLite checkpointer. |
| **Shared State & Schema** | `src/core/scan_state.py`, `src/core/finding_schema.py` | `ScanState` dataclass and `StandardFinding` normalizers. |
| **Packaging** | `pyproject.toml` | Hatchling (`ignore-vcs = true`), `stackparity = "stackparity.cli:main"`, base dashboard dependencies and optional `[legacy-dashboard]`, `[reports]`, `[dev]` and `[all]` extras. |

## Developer Verification Commands

```bash
# Run full test suite (54 tests)
.venv\Scripts\python.exe -m pytest -q

# Verify CLI health & dependency compatibility
.venv\Scripts\stackparity.exe doctor

# Build PyPI wheel (packages src/ despite .gitignore via ignore-vcs = true)
.venv\Scripts\python.exe -m pip wheel --no-build-isolation --no-deps -w dist .
```

## Detailed Internal Guides

- [Pipeline & Agents](pipeline-and-agents.md)
- [Dependency Graph & WebGL](graph-and-webgl.md)
- [Non-CVE Detection & Worktree Remediation](non-cve-and-remediation.md)
- [CLI, Packaging & Storage](cli-packaging-and-storage.md)
