# StackParity

**CLI-first, local-first software supply-chain security platform** with CVE and non-CVE detection, dependency graphs, isolated Git worktree remediation, human-approved pull requests, and an optional localhost dashboard.

> This public repository holds the dashboard source, schemas, exporters, ecosystem registry and CLI entry point. Building a runnable distribution requires the full engine workspace.

---

## Installation

StackParity is a Python package (Python 3.11 or newer) with one command, `stackparity`. Core scanning and remediation need no Syft, Trivy, Docker, Node.js, Streamlit or AI key; those are optional.

```bash
pipx install stackparity            # recommended: isolated from your projects' environments
uv tool install stackparity         # alternative
pip install stackparity             # into the current environment
```

Optional extras:

```bash
pipx install "stackparity[dashboard]"          # localhost dashboard (Starlette + Uvicorn)
pipx inject stackparity starlette uvicorn      # add it to an existing pipx install
pip install "stackparity[legacy-dashboard]"    # legacy Streamlit dashboard
```

These commands apply once a release is published to PyPI. Until then, build and install the wheel locally:

```bash
npm --prefix frontend ci && npm --prefix frontend run build   # compiled dashboard assets
python -m pip install hatchling && python -m hatchling build  # dist/stackparity-<version>-py3-none-any.whl and .tar.gz
pipx install dist/stackparity-0.1.0-py3-none-any.whl
```

The wheel installs only the `stackparity` package (its engine lives under `stackparity/_engine`), so it cannot shadow modules of the environment it is installed into. Upgrade with `pipx upgrade stackparity` or `uv tool upgrade stackparity`; remove with `pipx uninstall stackparity` or `uv tool uninstall stackparity`. Scan history stays in `~/.stackparity` until you delete it.

> This public repository holds the dashboard source, schemas, exporters, ecosystem registry and CLI entry point. Building a runnable distribution requires the full engine workspace.

---

## Quickstart

```bash
cd your-repository
stackparity doctor                 # environment, optional tools, extras
stackparity scan                   # read-only scan of the current repository
stackparity findings --severity critical,high
stackparity inspect VULN-001       # evidence and dependency paths
stackparity fix --interactive      # review each exact change: approve, reject, skip
stackparity fix --apply            # validate the approved changes in a temporary worktree
stackparity pr                     # preview, confirm, push, open a GitHub PR (never merged)
stackparity dashboard              # same data and decisions in the browser (127.0.0.1)
```

Or run the guided flow, which uses the same services and asks before every change:

```bash
stackparity run
```

CI/CD:

```bash
stackparity scan --non-interactive --policy default --require-complete --format sarif --out stackparity.sarif
stackparity scan --non-interactive --format json --out result.json
stackparity fix --approve REM-001 --reason "change ticket 123" && stackparity pr --non-interactive --yes
```

Non-interactive runs never wait for input and never treat a missing answer as consent.

---

## What a scan does

`stackparity scan` inspects the target, plans the stages that apply to it, and runs them: dependency extraction, CycloneDX SBOM generation and validation, optional registry metadata, the dependency graph, advisory matching, non-CVE analysis, risk scoring, remediation planning, policy evaluation and persistence. Nothing from the scanned repository is executed.

| Mode | Behaviour |
|---|---|
| `scan` | OSV advisory matching, all local analysis, remediation planning. A stored scan of the same commit may be reused (remote targets). |
| `scan --deep` | Also queries NVD, CISA KEV and package registries (including transitive resolution for some manifest-only projects). Always rescans. |
| `scan --offline` | No network. Known vulnerabilities are reported as **not assessed**, never as zero. |

Every result records its **coverage**: what was assessed, partially assessed or skipped. The terminal summary, reports, policy result and dashboard all show it.

- **Detection**: OSV/NVD/KEV/EPSS correlation; typosquatting, package-risk, lockfile-history and suspicious-change analysis; Python AST taint analysis and pattern rules for several languages; optional Semgrep; Dockerfile, Compose, Kubernetes, Terraform and CI workflow rules.
- **Finding classes**: confirmed vulnerability, observed change, heuristic flag and configuration risk are kept distinct.
- **Remediation**: dependency upgrades and pins plus line-level source and configuration fixes, each with evidence, an exact diff, compatibility risk and alternatives. Each change needs its own approval, which is invalidated if the patch or the affected files change. Approved changes are validated in a temporary Git worktree, then written to your checkout or published as a pull request only after a further confirmation. See [Remediation & Pull Requests](docs/public/remediation-and-prs.md).
- **Support levels**: each detected technology is labelled `supported`, `partial`, `detected-but-unsupported` or `unknown`. See the [support matrix](docs/public/support-matrix.md). StackParity does not cover every framework or ecosystem.

---

## CI/CD Exit Codes

| Code | Meaning |
|---|---|
| `0` | Scan completed / policy gate passed |
| `1` | Policy gate failed (`--policy`), validation failed, or nothing approved to publish |
| `2` | Execution or configuration error, or incomplete coverage with `--require-complete` |
| `130` | Interrupted |

---

## Dashboard

`stackparity dashboard` (or `stackparity scan --dashboard`) checks that the extra is installed, starts the server on `127.0.0.1` (the next free port if 8501 is taken), waits until it answers, prints the real URL, opens the browser when possible, and stops with Ctrl+C. Decisions made there and in the CLI are the same records. Changes from the page need the session token the server gives only to its own page.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `stackparity: command not found` after pipx/uv | Run `pipx ensurepath` or `uv tool update-shell`, then open a new terminal. |
| `The dashboard dependencies are not installed` | `pipx inject stackparity starlette uvicorn` or `pip install "stackparity[dashboard]"`. |
| `Repository HEAD differs from the scanned commit` | Rescan the current revision, then review again. |
| `has uncommitted changes` during apply or PR | Commit or stash your work in the affected files; StackParity will not mix it into a remediation branch. |
| `Approval invalidated` | The patch or a file changed after approval; review the new diff and approve again. |
| `A pull request could not be opened automatically` | Add a GitHub `origin`, run `gh auth login`, or publish the exported patch with the printed commands. |
| Vulnerabilities `not assessed` | The scan was offline or the advisory service failed; rescan with network access. |

## Documentation

- [Architecture Overview](docs/public/architecture.md)
- [CLI Reference](docs/public/cli-reference.md)
- [Configuration](docs/public/configuration.md)
- [Supported Ecosystems](docs/public/support-matrix.md)
- [API and Data Contracts](docs/public/api-contracts.md)
- [Scanners and Plugins](docs/public/plugins.md)
- [Non-CVE Detection](docs/public/non-cve-detection.md)
- [Remediation & Pull Requests](docs/public/remediation-and-prs.md)
- [Security & Responsible AI](docs/public/security-and-ai.md)
