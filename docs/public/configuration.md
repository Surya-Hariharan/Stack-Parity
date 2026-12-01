# Configuration

StackParity reads settings from the process environment, the application home, and built-in defaults. Use `stackparity doctor` to inspect configuration problems.

## Where settings come from

1. Set `STACKPARITY_HOME` to override the default `~/.stackparity`. An existing development checkout with a scan database keeps using its original store unless an app home is supplied.
2. StackParity loads `.env` from the application home without replacing existing environment variables of the same name. For supported settings, it checks `STACKPARITY_<NAME>` and then the legacy `SCANNER_<NAME>`.
3. Settings absent from the environment can come from the TOML file selected by `STACKPARITY_CONFIG` or its legacy alias `SCANNER_CONFIG`. By default, StackParity looks for `stackparity.toml` and then `scanner.toml` in the application home. Scanned project folders do not supply configuration automatically.
4. Remaining settings use built-in defaults. Invalid values fall back to defaults and appear in `stackparity doctor`.

Set `NVD_API_KEY` or `LLM_API_KEY` via the environment. The TOML loader ignores secret keys.

## Common settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `data_dir` | `<home>/data` | SQLite database |
| `workspace_dir` | `<home>/.workspaces` | Temporary clones and worktrees |
| `dashboard_port` | `8501` | Dashboard port (the bind address is always `127.0.0.1`) |
| `http_timeout_s`, `http_retries` | `25`, `3` | Network behavior |
| `syft_timeout_s` | `600` | External SBOM scanner time limit |
| `metadata_budget_s` | `120` | Registry metadata time budget |
| `scan_cache_ttl_s` | `86400` | How long a stored scan of the same commit may be reused |
| `max_files_walked`, `max_file_bytes` | `200000`, `20971520` | Inspection limits; truncation is reported |
| `max_paths_per_target`, `max_path_depth` | `25`, `40` | Evidence path limits (the graph itself is complete) |
| `syft_bin`, `trivy_bin` | discovered | Executable overrides (`SYFT_BIN`, `TRIVY_BIN` also work) |

`STACKPARITY_DISABLE_PLUGINS=1` disables plugin loading.

## Environment-only switches

| Variable | Effect |
| --- | --- |
| `STACKPARITY_HOME` | Application home (database, artifacts, exported patches, temporary worktrees) |
| `CI`, `STACKPARITY_NON_INTERACTIVE` | Same as `--non-interactive`: no prompts; anything needing consent is declined unless `--yes` |
| `STACKPARITY_GH_BIN` | Absolute path of the GitHub CLI to use instead of `gh` on `PATH` |
| `STACKPARITY_DASHBOARD_TOKEN` | Set by `stackparity dashboard` for the server it starts; do not set it yourself |

## Git and GitHub authentication

`stackparity pr` pushes with your own Git configuration (credential helper or SSH agent) and opens the pull request with the GitHub CLI. Run `gh auth login` once; `stackparity auth login --status` shows the state. Scanning never uses these credentials.
