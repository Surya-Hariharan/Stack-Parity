# StackParity

StackParity is a local-first software supply-chain security tool. It inventories dependencies, correlates known vulnerabilities, detects selected non-CVE risks, and helps you review and validate remediations before applying them or opening a pull request.

Scans are read-only. Remediations require explicit approval, and pull requests are never merged automatically.

## Capabilities

- Generates and validates CycloneDX software bills of materials (SBOMs).
- Builds dependency graphs and identifies known vulnerabilities using OSV; deep scans can also consult NVD, CISA KEV, and package registries.
- Detects selected non-CVE risks, including suspicious dependency changes, source-code patterns, and infrastructure or CI configuration issues.
- Reports analysis coverage and limitations, so skipped or incomplete checks are not presented as clean results.
- Proposes dependency and source/configuration changes with evidence, compatibility notes, and reviewable diffs.
- Validates approved changes in a temporary Git worktree. Writing changes to your checkout and publishing a pull request each require explicit authorization.
- Provides a CLI and an optional dashboard that use the same scan and remediation records.

Coverage varies by ecosystem and input files. Check the [support matrix](docs/public/support-matrix.md) before relying on a particular analysis.

## Requirements

- Python 3.11 or later.
- Git for cloning repositories and applying fixes through a temporary worktree. A plain folder can be scanned without Git.
- Node.js and npm are only needed to build the dashboard from source.
- Optional: Docker to run project tests during remediation validation.
- Optional: GitHub CLI (`gh`) to publish pull requests.
- Optional scanners and integrations, such as Syft, Trivy, or Semgrep, can extend analysis; they are not required for the built-in scan workflow.

## Installation

When a StackParity release is available from your configured Python package index, install it with an isolated tool installer:

```bash
pipx install stackparity
# or
uv tool install stackparity
```

The installer resolves the Python dependencies declared in the wheel, including the dashboard server. The wheel also contains the compiled frontend.

In a new PowerShell window, verify that the command is on PATH and reports the installed version:

```powershell
where.exe stackparity
stackparity --version
```

`where.exe` lists the executable path. PowerShell uses `where` as an alias for `Where-Object`. On macOS and Linux, use `command -v stackparity`. If PowerShell cannot find a pipx install, run `pipx ensurepath` and open a new terminal.

For development from a source checkout:

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

python -m pip install --upgrade pip
npm --prefix frontend ci
npm --prefix frontend run build
python -m pip install ".[dev]"
```

The npm commands build the browser dashboard assets before packaging the source checkout. Published packages bundle those assets and the dashboard server. For development and test conventions, see [Contributing](CONTRIBUTING.md).

## Quick start

Run the guided workflow from any terminal:

```bash
stackparity run "/path/to/project"
```

StackParity scans the directory, presents fix candidates, and validates approved changes in a temporary Git worktree. Confirm the final diff to write the fixes to your checkout. After the summary, answer **Yes** to view the saved results at a localhost URL, or **No** to exit. Local application requires a Git repository with at least one commit. Omit the path to scan the current directory.

Run individual steps from the repository you want to inspect:

```bash
stackparity doctor
stackparity scan
stackparity findings --severity critical,high
stackparity inspect VULN-001
stackparity fix --interactive
stackparity fix --apply
```

`fix --interactive` records your decisions. `fix --apply` validates approved changes in an isolated worktree; it does not modify your checkout. To apply validated changes to your checkout, use:

```bash
stackparity fix --apply --to-working-tree
```

Opening a pull request is a separate, explicitly authorized operation:

```bash
stackparity pr
```

StackParity uses your Git configuration and GitHub CLI authentication for publishing. It displays the proposed PR and asks before pushing and opening it. It never merges.

For command-specific options, see the [CLI reference](docs/public/cli-reference.md).

## Scanning modes and data

- `stackparity scan --deep` enables additional advisory and registry lookups and always performs a fresh scan.
- `stackparity scan --offline` disables network access. Vulnerability sources that were not queried are reported as **not assessed**, not as having no vulnerabilities.
- `stackparity scan --no-ai` disables optional LLM reasoning; AI is off by default. `--ai` requires a configured provider key.
- Scan results, reports, SBOMs, and temporary workspaces are stored under `~/.stackparity` by default. Set `STACKPARITY_HOME` to use another application directory.

Online checks may send package names and versions to the selected advisory or registry services. Enabling AI may send relevant finding context to the configured model provider. Review the [security model and AI notes](docs/public/security-and-ai.md) before enabling network services or AI for sensitive repositories.

## CI

Use non-interactive mode for automation. A missing prompt response is never treated as approval:

```bash
stackparity scan --non-interactive --policy default --require-complete \
  --format sarif --out stackparity.sarif
```

| Exit code | Meaning |
|---|---|
| `0` | Scan completed and the policy gate passed. |
| `1` | Policy gate failed, validation failed, or there was nothing approved to publish. |
| `2` | Usage, configuration, or execution error; or incomplete coverage with `--require-complete`. |
| `130` | Interrupted. |

## Dashboard

Open the dashboard for a saved scan:

```bash
stackparity dashboard
```

The dashboard binds to `127.0.0.1` and uses the same scan and approval records as the CLI. Keep the application data directory private; it may contain findings, reports, and source excerpts. Do not expose the dashboard to an untrusted network.

## Documentation

- [CLI reference](docs/public/cli-reference.md)
- [Configuration](docs/public/configuration.md)
- [Architecture](docs/public/architecture.md)
- [Supported ecosystems](docs/public/support-matrix.md)
- [Remediation and pull requests](docs/public/remediation-and-prs.md)
- [Security model and responsible AI](docs/public/security-and-ai.md)
- [Non-CVE detection](docs/public/non-cve-detection.md)
- [Scanners and plugins](docs/public/plugins.md)
- [API and data contracts](docs/public/api-contracts.md)

For vulnerability reporting instructions, see [SECURITY.md](SECURITY.md).
