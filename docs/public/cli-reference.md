# StackParity CLI Reference

| Command | Description |
|---|---|
| `stackparity scan [TARGET]` | Scan a local folder (default `.`) or a public GitHub HTTPS URL. |
| `stackparity fix [SCAN_ID]` | Preview patches (`--dry-run`, default) or validate one in a temporary Git worktree (`--apply`; `--id`, `--run-tests`, `--yes`). Nothing is committed or pushed. |
| `stackparity pr [SCAN_ID]` | Validate one proposal, then push a branch and open a GitHub pull request after confirmation (`--id`, `--base`, `--run-tests`, `--yes`). Requires `gh`. |
| `stackparity dashboard [SCAN_ID]` | Serve stored results on `127.0.0.1` (`--port`, `--no-browser`, `--legacy`). Needs the `dashboard` extra. Does not rescan. |
| `stackparity report [SCAN_ID]` | Export `md`, `html`, `json`, `sarif` or `vex` (`--format`, `--out`). |
| `stackparity sbom [SCAN_ID]` | Print or save (`--out`) the stored CycloneDX SBOM. |
| `stackparity graph [SCAN_ID]` | Show graph topology or export the complete graph (`--out`). |
| `stackparity history` | List stored scans (`--limit`, `--json`). |
| `stackparity doctor` | Environment, tools, extras, plugins and configuration (`--json`). |
| `stackparity setup` | List optional tools; install one (`--install`) or Syft and Trivy (`--recommended`) after confirmation. |
| `stackparity auth login` | Authenticate the GitHub CLI, or show token status (`--status`). |
| `stackparity init` | Write a starter `stackparity.toml` and CI workflow into a directory. |

## `scan` options

| Option | Effect |
|---|---|
| `--deep` | Add NVD, CISA KEV and registry look-ups; never reuse a stored scan. |
| `--offline` | Disable network access. Requires a local directory and the built-in SBOM engine. |
| `--mode auto\|builtin\|syft\|trivy` | SBOM producer. `auto` tries Syft, then Trivy, then the built-in engine. |
| `--ref` | Branch or tag of a GitHub target. |
| `--policy default\|strict\|FILE` | Exit 1 when the policy gate fails. |
| `--require-complete` | Exit 2 when any part of the analysis was skipped or failed. |
| `--ai` | Enable optional LLM reasoning (needs `LLM_API_KEY`). Off by default. |
| `--format`, `--out` | Write a report after scanning. |
| `--json` | Machine-readable summary on stdout, including coverage. |
| `--quiet`, `-q` | No progress output. |
| `--dashboard` | Open the dashboard on the new scan. |

A policy can pass on incomplete coverage (for example offline). The command warns when this happens; use `--require-complete` to turn it into a failure.

## Not supported

- Private repositories and non-GitHub remote URLs (clone them and scan the folder).
- `fix` and `pr` for scans of remote URLs (there is no local checkout).
- Merging pull requests.
