# StackParity

**CLI-first, local-first software supply-chain security platform** with unified CVE + Non-CVE detection, uncapped WebGL dependency graphing, isolated Git worktree remediation, human-approved pull requests, and an optional localhost dashboard.

---

## Installation

### Isolated CLI (Recommended)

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

### From Source (Development)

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
stackparity scan .
stackparity scan https://github.com/owner/repo --deep

# 3. Preview or validate fixes in an isolated Git worktree (never modifies active files)
stackparity fix --dry-run
stackparity fix --apply

# 4. Open a human-approved GitHub pull request
stackparity pr

# 5. Launch the optional localhost dashboard (127.0.0.1) on persisted scan results
stackparity dashboard
```

---

## Core Capabilities

- **Unified Security Engine**: Single LangGraph orchestration pipeline combining fused CycloneDX SBOMs (Syft, Trivy, built-in), OSV/NVD/KEV/EPSS correlation, package-level reachability, and modular Non-CVE detection.
- **Modular Non-CVE Detection**:
  - Supply-chain anomalies (mutable git/tarball sources, missing VCS links, digest mismatches, obfuscated install scripts).
  - SAST & taint analysis (Python AST source-to-sink tainting, multi-language framework rules, optional Semgrep/Tree-sitter).
  - Infrastructure-as-Code & CI/CD (Kubernetes, Terraform, Dockerfile, Compose, GitHub Actions, GitLab, Jenkins, CircleCI, Azure Pipelines).
- **Unlimited-Node Dependency Graph**: Uncapped `O(V + E)` graph topology export with Sigma.js + Graphology WebGL progressive rendering, global search, and lazy subgraph expansion.
- **Worktree-Isolated Remediation**: Applies patches in an isolated `git worktree`, runs compatibility checks and sandboxed tests, rescans, and opens PRs only after explicit human authorization.

---

## CI/CD Exit Codes

| Code | Meaning |
|---|---|
| `0` | Scan completed / policy gate passed |
| `1` | Policy gate failed or blocking findings detected |
| `2` | Execution, configuration, or authentication error |

---

## Documentation

- [Architecture Overview](docs/public/architecture.md)
- [CLI Reference](docs/public/cli-reference.md)
- [Non-CVE Detection](docs/public/non-cve-detection.md)
- [Remediation & Pull Requests](docs/public/remediation-and-prs.md)
- [Security & Responsible AI](docs/public/security-and-ai.md)
