# Configuration

Precedence, highest first: `STACKPARITY_<NAME>` environment variable, `.env` in the application home, `stackparity.toml`, built-in default.

- Application home: `~/.stackparity`, or `STACKPARITY_HOME`. A development checkout that already has a scan database keeps using it unless a home is set.
- Configuration file: `stackparity.toml` in the application home, or the path in `STACKPARITY_CONFIG`. Files inside a scanned repository are never read as configuration.
- Secrets (`NVD_API_KEY`, `LLM_API_KEY`) are accepted from the environment only.
- Invalid values are ignored, the default is used, and `stackparity doctor` reports the problem.

## Common settings

| Setting | Default | Meaning |
|---|---|---|
| `data_dir` | `<home>/data` | SQLite database |
| `workspace_dir` | `<home>/.workspaces` | Temporary clones and worktrees |
| `dashboard_port` | `8501` | Dashboard port (the bind address is always `127.0.0.1`) |
| `http_timeout_s`, `http_retries` | `25`, `3` | Network behaviour |
| `syft_timeout_s` | `600` | External SBOM scanner time limit |
| `metadata_budget_s` | `120` | Registry metadata time budget |
| `scan_cache_ttl_s` | `86400` | How long a stored scan of the same commit may be reused |
| `max_files_walked`, `max_file_bytes` | `200000`, `20971520` | Inspection limits; truncation is reported |
| `max_paths_per_target`, `max_path_depth` | `25`, `40` | Evidence path limits (the graph itself is complete) |
| `syft_bin`, `trivy_bin` | discovered | Executable overrides (`SYFT_BIN`, `TRIVY_BIN` also work) |

`STACKPARITY_DISABLE_PLUGINS=1` disables plugin loading.

## Environment-only switches

| Variable | Effect |
|---|---|
| `STACKPARITY_HOME` | Application home (database, artifacts, exported patches, temporary worktrees) |
| `CI`, `STACKPARITY_NON_INTERACTIVE` | Same as `--non-interactive`: no prompts; anything needing consent is declined unless `--yes` |
| `STACKPARITY_GH_BIN` | Absolute path of the GitHub CLI to use instead of `gh` on `PATH` |
| `STACKPARITY_DASHBOARD_TOKEN` | Set by `stackparity dashboard` for the server it starts; do not set it yourself |

## Git and GitHub authentication

`stackparity pr` pushes with your own Git configuration (credential helper or SSH agent) and opens the pull request with the GitHub CLI. Run `gh auth login` once; `stackparity auth login --status` shows the state. Scanning never uses these credentials.
