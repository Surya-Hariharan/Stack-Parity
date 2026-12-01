# StackParity CLI reference

`stackparity --help` lists commands, and `stackparity <command> --help` shows command options. `stackparity --version` prints the installed version.

## Commands

| Command | Description |
| --- | --- |
| `stackparity run [DIR]` | Scan a local project, review fixes, validate the approved changes in a temporary Git worktree, and confirm local application. At the end, choose whether to open the dashboard. With `--non-interactive` it scans and lists only. |
| `stackparity scan [TARGET]` | Scan a local folder (default `.`) or a public GitHub HTTPS URL. Read-only. |
| `stackparity findings [SCAN_ID]` | CVE and non-CVE findings, highest severity first (`--severity critical,high`, `--type cve\|non-cve`, `--limit`, `--json`). |
| `stackparity inspect ID` | One finding (VULN-…, SAST-…, CVE/GHSA ID) or candidate (REM-…, FIX-…): evidence, dependency paths and the exact change. |
| `stackparity trace PACKAGE[@VERSION]` | Every dependency path from a service root to a package, and its findings. |
| `stackparity fix [SCAN_ID]` | Remediation review. See below. |
| `stackparity pr [SCAN_ID]` | Validate the approved changes, show the commit and PR preview, then push and open a GitHub PR after confirmation. Never merges. Exports a patch when that is not possible. |
| `stackparity dashboard [SCAN_ID]` | Local dashboard on `127.0.0.1` (`--port`, `--no-browser`, `--legacy`). The legacy Streamlit option requires the `legacy-dashboard` extra. |
| `stackparity sbom [SCAN_ID]` | Print or save (`--out`) the stored CycloneDX SBOM. |
| `stackparity graph [SCAN_ID]` | Graph topology, or the complete graph as JSON (`--out`). |
| `stackparity report [SCAN_ID]` | Export `md`, `html`, `json`, `sarif` or `vex` (`--format`, `--out`). |
| `stackparity history` | Stored scans (`--limit`, `--json`). |
| `stackparity clean` | Remove StackParity's own temporary data: `--workspaces`, `--patches`, `--keep-scans N`, `--all`, `--dry-run`. Never touches repositories. |
| `stackparity doctor` | Environment, tools, extras, plugins and configuration (`--json`). |
| `stackparity setup` | List optional tools; install one (`--install`) or Syft and Trivy (`--recommended`) after confirmation. |
| `stackparity auth login` | Authenticate the GitHub CLI, or show token status (`--status`). |
| `stackparity init` | Write a starter `stackparity.toml` and CI workflow into a directory. |

`SCAN_ID` defaults to `latest`: the newest scan of the repository in the current directory, otherwise the newest scan overall.

## `scan` options

| Option | Effect |
| --- | --- |
| `--deep` | Add NVD, CISA KEV and registry look-ups; never reuse a stored scan. |
| `--offline` | No network access. Vulnerabilities are reported as not assessed, never as zero. |
| `--mode auto\|builtin\|syft\|trivy` | SBOM producer. `auto` tries Syft, then Trivy, then the built-in engine. |
| `--ref` | Branch or tag of a GitHub target. |
| `--policy default\|strict\|FILE` | Exit 1 when the policy gate fails. |
| `--require-complete` | Exit 2 when any part of the analysis was skipped or failed. |
| `--ai` | Optional LLM reasoning (needs `LLM_API_KEY`). Off by default. |
| `--format md\|html\|json\|sarif\|vex`, `--out` | Write a report. Without `--out` the report goes to stdout and progress is suppressed. |
| `--json` | Machine-readable summary on stdout, including coverage. |
| `--non-interactive` | Plain progress lines on stderr, no prompts or animation (also implied by `CI=1` or a non-terminal stdin). |
| `--quiet`, `-q` | No progress or summary. |
| `--dashboard` | Open the dashboard on the new scan. |

In a terminal, progress is a live bar driven by the pipeline's own stage events. The summary shows the repository, environment, detected languages, frameworks and ecosystems, technologies that were detected but are not supported, engines and advisory sources, findings by severity, CVE and non-CVE counts, remediation candidates, coverage gaps, stage outcomes, duration and suggested next commands.

## `fix` modes

| Invocation | Effect |
| --- | --- |
| `fix` / `fix --dry-run` | Every candidate with its state and exact unified diff. Nothing changes. `--json` for machines. |
| `fix --interactive` | One candidate at a time: finding IDs, severity, confidence, evidence, file and line, current and proposed code or version, the diff, rationale, compatibility risk, validation status and alternatives. Keys: `a` approve, `r` reject, `s` skip, `d` full diff (paged), `e` evidence, `o` choose another fix, `l` list all, `g` approve a named group after showing each diff, `x` export a patch, `q` quit. |
| `fix --approve ID [--reason]` / `--reject ID` | Record one decision without a terminal (CI). Repeatable. |
| `fix --choose ID=RULE` | Select an alternative fix; any earlier approval must be given again. |
| `fix --apply` | Validate only the approved changes in a temporary Git worktree (`--run-tests`, `--lockfiles`). Your checkout is untouched. |
| `fix --apply --to-working-tree` | After validation, write the changes into your checkout. Asks first; refuses if an affected file changed since review. |
| `fix --export FILE` | Write the approved changes as a patch for `git apply`. |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success; policy gate passed |
| `1` | Policy gate failed, validation failed, or nothing approved to publish |
| `2` | Usage, configuration or execution error; incomplete coverage with `--require-complete` |
| `130` | Interrupted |

## Not supported

- Private repositories and non-GitHub remote URLs as scan targets (clone them and scan the folder).
- `fix --apply` and `pr` for scans of remote URLs (there is no local checkout).
- Opening pull requests on providers other than GitHub (a patch and PR description are exported instead).
- Merging pull requests.
