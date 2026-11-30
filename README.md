# StackParity

**CLI-first, local-first software supply-chain security platform** with CVE and non-CVE detection, dependency graphs, isolated Git worktree remediation, human-approved pull requests, and an optional localhost dashboard.

> This public repository holds the dashboard source, schemas, exporters, ecosystem registry and CLI entry point. Building a runnable distribution requires the full engine workspace.

---

## Installation

### Isolated CLI (Recommended)

These commands apply once a release is published to your package index.

```bash
# Using pipx
pipx install stackparity

# Using uv
uv tool install stackparity
```

### With Optional Localhost Dashboard

```bash
pipx install "stackparity[dashboard]"
```

### From the full development workspace

A built wheel includes the backend and the compiled dashboard assets.

Build the frontend before creating a release wheel.

```bash
npm --prefix frontend ci
npm --prefix frontend run build
python -m pip wheel . --no-deps --wheel-dir dist
```

Install the development CLI from the full workspace.

```bash
python -m venv .venv
.venv\Scripts\activate            # Windows (Linux/macOS: source .venv/bin/activate)
pip install -e ".[dev,dashboard]"
```

---

## Quickstart

```bash
# 1. Check environment, external tools, and dependency compatibility
stackparity doctor

# 2. Scan a local repository or public GitHub HTTPS URL
stackparity scan
stackparity scan --offline
stackparity sbom --out inventory.cdx.json
stackparity scan https://github.com/owner/repo --deep
stackparity scan --policy default --require-complete   # CI: fail if anything was skipped

# 3. Preview or validate fixes in an isolated Git worktree (never modifies active files)
stackparity fix --dry-run
stackparity fix --apply

# 4. Open a human-approved GitHub pull request
stackparity pr

# 5. Launch the optional localhost dashboard (127.0.0.1) on persisted scan results
stackparity dashboard
```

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
- **Remediation**: proposals with patches, validated in a temporary Git worktree. A push and pull request happen only after explicit authorization, and nothing is merged.
- **Support levels**: each detected technology is labelled `supported`, `partial`, `detected-but-unsupported` or `unknown`. See the [support matrix](docs/public/support-matrix.md). StackParity does not cover every framework or ecosystem.

---

## CI/CD Exit Codes

| Code | Meaning |
|---|---|
| `0` | Scan completed / policy gate passed |
| `1` | Policy gate failed (`--policy`), or fix validation failed |
| `2` | Execution or configuration error, or incomplete coverage with `--require-complete` |
| `130` | Interrupted |

---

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
