# Internal: CLI, Packaging, Config & Storage

## 1. PyPI Packaging (`pyproject.toml` & `src/stackparity/`)

- **Build backend**: `hatchling>=1.25` with `[tool.hatch.build.targets.wheel] ignore-vcs = true` so `src/` is always packaged into the wheel even though `.gitignore` excludes `src/` from Git.
- **Entry point**: `stackparity = "stackparity.cli:main"`. The version command runs from the entry module. Other commands load the Typer app in `src/cli/main.py`.
- **Packaged Dashboard**: `src/stackparity/dashboard_app.py` is inside the wheel, so `stackparity dashboard` works from `pipx` / `uv tool` installs anywhere on disk.
- **Optional Extras**:
  - `[dashboard]`: `streamlit`, `pandas`, `reportlab`
  - `[ai]`: `langchain-core`
  - `[sast]`: `tree-sitter`
  - `[reports]`: `reportlab`
  - `[dev]`: `pytest`, `hatchling`

## 2. Configuration & App Home (`src/config/settings.py`, `src/config/loader.py`)

- **Writable Storage Resolution**:
  - If running inside a writable repo checkout (`(ROOT / "pyproject.toml").exists() and os.access(ROOT, os.W_OK)`), defaults to `ROOT/data`, `ROOT/.workspaces`, `ROOT/artifacts`.
  - Otherwise (installed wheel / `pipx` / `uv tool`), defaults to `STACKPARITY_HOME` (`~/.stackparity/`).
- **Config File Precedence**:
  `STACKPARITY_<NAME>` > `SCANNER_<NAME>` > `.env` > `STACKPARITY_CONFIG` / `SCANNER_CONFIG` > `./stackparity.toml` > `ROOT/stackparity.toml` > `./scanner.toml` > defaults.
- **Local Backup Store (`src/remediation/apply_local.py`)**:
  `STACKPARITY_HOME` > `SC_GUARDIAN_HOME` > `~/.stackparity/local-changes/<repo_hash>`.

## 3. SQLite Persistence (`src/storage/database.py`, `src/storage/cache.py`, `src/storage/memory.py`)

- `scanner.db`: stores scan results, normalized graph nodes/edges (`load_graph`, `previous_scan`), TTL HTTP/registry cache (`Cache`), and finding memory/approvals/audit log (`Memory`).
- `checkpoints.db`: LangGraph `SqliteSaver` audit trail keyed by `scan_id`.
