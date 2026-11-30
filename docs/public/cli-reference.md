# StackParity CLI Reference

| Command | Description |
|---|---|
| `stackparity scan [TARGET]` | Scan a local folder or public GitHub HTTPS URL (`--deep`, `--offline`, `--no-ai`, `--policy`, `--format`, `--out`, `--json`, `--dashboard`). |
| `stackparity fix [SCAN_ID]` | Preview (`--dry-run`) or validate & apply (`--apply`) remediations in an isolated Git worktree (`--id`, `--no-tests`, `--yes`). |
| `stackparity pr [SCAN_ID]` | Validate a remediation in an isolated worktree and open a human-approved GitHub PR (`--id`, `--base`, `--no-tests`, `--yes`). |
| `stackparity dashboard [SCAN_ID]` | Launch the optional Streamlit dashboard bound strictly to `127.0.0.1` without rescanning. |
| `stackparity graph [SCAN_ID]` | Inspect graph topology or export the complete uncapped dependency graph JSON (`--out`). |
| `stackparity report [SCAN_ID]` | Export `md`, `html`, `json`, `sarif`, or `vex` reports from a persisted scan. |
| `stackparity history` | List persisted scans in local SQLite (`--limit`, `--json`). |
| `stackparity doctor` | Check Python, Git, GitHub CLI (`gh`), optional scanners, database, and dependency compatibility. |
| `stackparity setup` | Inspect or install optional scanners (`syft`, `trivy`, `semgrep`, `gh`) with explicit authorization. |
| `stackparity auth login` | Authenticate GitHub CLI (`gh`) or check token status (`--status`). |
| `stackparity init` | Initialize starter `stackparity.toml` and `.github/workflows/stackparity.yml`. |
