# StackParity

## Find the risk. See the fix. Decide what ships.

<p>
  <a href="https://pypi.org/project/stackparity/"><img src="https://img.shields.io/pypi/v/stackparity?style=for-the-badge&amp;color=7c3aed&amp;label=PyPI" width="120" height="28" alt="PyPI version"></a>
  <a href="https://github.com/Surya-Hariharan/Stack-Parity/releases/latest"><img src="https://img.shields.io/github/v/release/Surya-Hariharan/Stack-Parity?style=for-the-badge&amp;color=0284c7&amp;label=Tag" width="120" height="28" alt="Latest GitHub release tag"></a>
  <a href="https://github.com/Surya-Hariharan/Stack-Parity/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Surya-Hariharan/Stack-Parity/ci.yml?style=for-the-badge&amp;branch=main&amp;label=CI" width="120" height="28" alt="Cross-platform CI status on main"></a>
  <a href="https://github.com/Surya-Hariharan/Stack-Parity/blob/main/LICENSE"><img src="https://img.shields.io/badge/Apache-2.0-0f766e?style=for-the-badge" width="120" height="28" alt="Apache 2.0 license"></a>
</p>

**A security alert is easy to file. The work starts when someone has to trace it through the dependency tree, decide what to change, and check that the fix is safe.**

StackParity brings that review into your terminal. Point it at a project to inventory dependencies, identify known vulnerabilities and selected code or configuration risks, and review proposed fixes as diffs. Approve the changes you want to validate, then decide whether to apply them. Open the localhost dashboard when you want to explore the evidence.

[**Install**](#installation) · [**Try it**](#try-it) · [**See the workflow**](#how-it-works) · [**Browse the docs**](#documentation) · [**Read the release notes**](https://github.com/Surya-Hariharan/Stack-Parity/releases/latest)

## Installation

Choose one installer. StackParity requires Python 3.11 or newer and runs on Windows, macOS, and Linux. The package includes the dashboard.

**pipx** installs StackParity as an isolated command-line tool.

```bash
pipx install stackparity
```

**uv** also installs StackParity as an isolated command-line tool.

```bash
uv tool install stackparity
```

**pip** installs StackParity in your active Python environment.

```bash
python -m pip install stackparity
```

## Try it

```bash
stackparity --version
stackparity run "/path/to/project"
```

Use your project’s directory or omit the path to scan the current folder. The guided workflow asks whether to open the browser after the run.

<details>
<summary><strong><code>stackparity</code> is not recognized or command not found?</strong></summary>

`pip` often installs the command into a folder that is not on your `PATH` (it warns "The script stackparity.exe is installed in … which is not on PATH"). Your install worked; only the shortcut is missing. Pick one:

```bash
python -m stackparity --version    # works immediately, no PATH change (use "py -m stackparity" if "python" is not found on Windows)
python -m stackparity ensure-path  # adds the folder to your user PATH; then open a new terminal
```

`python -m stackparity <command>` accepts every command that `stackparity <command>` does. `ensure-path` changes only your user-level PATH, and `--dry-run` reports without changing anything. Installing with `pipx install stackparity` or `uv tool install stackparity` avoids the problem; if those are missing from PATH, run `pipx ensurepath` or `uv tool update-shell` and open a new terminal.

To check manually, run `where.exe stackparity` on Windows or `command -v stackparity` on macOS and Linux.

</details>

![StackParity remediation dashboard showing reviewable fixes from an offline scan of the Harbor API demo](https://raw.githubusercontent.com/Surya-Hariharan/Stack-Parity/main/docs/public/images/dashboard-remediation.png)

*StackParity 1.0.0 reviewing a real offline scan of a sample project. The dashboard reads the same records as the CLI.*

## How it works

```mermaid
flowchart LR
    Scan["Scan the project"] --> Review["Review findings and diffs"]
    Review --> Choice{"Approve fixes?"}
    Choice -->|Yes| Validate["Validate in a Git worktree"]
    Validate --> Apply["Confirm before applying"]
    Choice -->|Skip| Summary["Summarize the run"]
    Apply --> Summary
    Summary --> Dashboard{"Open dashboard?"}
    Dashboard -->|Yes| Local["View on localhost"]
    Dashboard -->|No| Finish["Exit"]
    classDef inspect fill:#075985,color:#fff,stroke:#38bdf8
    classDef decision fill:#5b21b6,color:#fff,stroke:#a78bfa
    classDef output fill:#0f5b4e,color:#fff,stroke:#34d399
    class Scan,Review,Validate,Apply inspect
    class Choice,Dashboard decision
    class Summary,Local,Finish output
```

| What you want to know | What you get |
| --- | --- |
| **Where did this dependency come from?** | Trace paths through the dependency graph and export a CycloneDX SBOM. |
| **What should I change?** | Review evidence, compatibility notes, and exact diffs for supported fixes. |
| **What can I approve with confidence?** | Validate approved changes in a temporary Git worktree. Applying them to the checkout and publishing a pull request each require explicit confirmation. |
| **What did the scan miss?** | Coverage shows which checks completed, failed, or were skipped. |

## What StackParity can see

- **Dependencies.** Reads supported manifests and lockfiles for npm, Python, Java, Go, Rust, PHP, and .NET. Online scans query OSV, and deep mode adds NVD, CISA KEV, and registry lookups.
- **Code and configuration.** Detects selected source patterns, suspicious dependency changes, and risks in containers, infrastructure, and CI configuration.
- **Offline projects.** Add `--offline` to use local inventory and rules without network lookups. Advisory sources that were skipped show as **not assessed**. The default workflow needs no LLM API key.

Input formats and available checks vary by ecosystem. A plain folder can be scanned without Git. Applying fixes locally requires a Git repository with at least one commit. See the [support matrix](https://github.com/Surya-Hariharan/Stack-Parity/blob/main/docs/public/support-matrix.md) and [security and AI notes](https://github.com/Surya-Hariharan/Stack-Parity/blob/main/docs/public/security-and-ai.md).

<details>
<summary><strong>Individual commands and CI</strong></summary>

```bash
stackparity scan . --offline
stackparity findings --severity critical,high
stackparity fix --interactive
stackparity fix --apply
stackparity dashboard
```

`fix --apply` validates approved changes in a worktree. Add `--to-working-tree` to request application to your checkout, or use `stackparity pr` to review and publish a pull request with authenticated GitHub CLI access.

**Automatic pull requests (opt-in).** `--auto-pr` approves only the low-risk upgrades and opens one validated pull request per package. Everything else stays in review for a person. Nothing is merged.

```bash
stackparity scan https://github.com/you/app --auto-pr   # local folders work too
stackparity pr --auto                                    # on an existing scan
stackparity fix --auto --apply --to-working-tree         # same rules, written to your checkout instead
```

A change qualifies only when all of these hold:
- it is a dependency **upgrade** (pins are excluded);
- every version change is a patch or minor bump;
- the worst finding it fixes is High or lower (Critical findings and P0 priority stay with a person; raise the limit with `STACKPARITY_AUTO_PR_MAX_SEVERITY=critical`);
- the what-if check proved it fixes the advisories without introducing new ones;
- the patch applies cleanly.

Each pull request is validated in its own temporary worktree with a regenerated, verified lockfile. A change whose lockfile can't be regenerated is not published.

GitHub-URL scans work too: StackParity fetches the scanned commit into a checkout it manages. If you can't push to the repository, branches go to your fork. Rerunning reuses pull requests that are already open.

Two caveats:
- Pull requests that touch the same lockfile will conflict once one is merged. Rerun `stackparity pr --auto` after merging to regenerate the rest.
- Tune the rules with `STACKPARITY_AUTO_PR_MAX_SEMVER` (default `patch,minor`), `STACKPARITY_AUTO_PR_MAX_SEVERITY` (default `high`), `STACKPARITY_AUTO_PR_MAX_PRS` (default 10) and `STACKPARITY_AUTO_PR_ALLOW_PINS=1`.

**Faster deep scans: set an NVD API key.** Without a key, NVD allows 5 requests per 30 seconds, so StackParity only asks NVD about CVEs that no other source has scored. A free key ([request one](https://nvd.nist.gov/developers/request-an-api-key)) raises the limit about tenfold: put `NVD_API_KEY=...` in your `.env`.

In CI, use a non-interactive policy gate and export SARIF.

```bash
stackparity scan --non-interactive --policy default --require-complete --format sarif --out stackparity.sarif
```

The policy gate returns `0` when it passes, `1` when it fails, and `2` for errors or incomplete coverage with `--require-complete`. An interrupted run returns `130`.

</details>

<details>
<summary><strong>Build from source</strong></summary>

In an active Python virtual environment, build the bundled frontend with Node.js and npm before installing the development dependencies.

```bash
npm --prefix frontend ci --ignore-scripts
npm --prefix frontend run build
python -m pip install ".[dev]"
```

See the [contributing guide](https://github.com/Surya-Hariharan/Stack-Parity/blob/main/CONTRIBUTING.md) for local development and testing.

</details>

## Documentation

Start at the [documentation index](https://github.com/Surya-Hariharan/Stack-Parity/tree/main/docs#readme).

| Goal | Guide |
| --- | --- |
| Use StackParity | [CLI reference](https://github.com/Surya-Hariharan/Stack-Parity/blob/main/docs/public/cli-reference.md) · [Configuration](https://github.com/Surya-Hariharan/Stack-Parity/blob/main/docs/public/configuration.md) · [Remediation and pull requests](https://github.com/Surya-Hariharan/Stack-Parity/blob/main/docs/public/remediation-and-prs.md) |
| Understand the codebase | [Architecture overview](https://github.com/Surya-Hariharan/Stack-Parity/blob/main/docs/public/architecture.md) · [Engineering guide](https://github.com/Surya-Hariharan/Stack-Parity/tree/main/docs/engineering#readme) · [API and data contracts](https://github.com/Surya-Hariharan/Stack-Parity/blob/main/docs/public/api-contracts.md) |
| Contribute or report an issue | [Contributing](https://github.com/Surya-Hariharan/Stack-Parity/blob/main/CONTRIBUTING.md) · [Changelog](https://github.com/Surya-Hariharan/Stack-Parity/blob/main/CHANGELOG.md) · [Report a bug](https://github.com/Surya-Hariharan/Stack-Parity/issues) · [Report a vulnerability](https://github.com/Surya-Hariharan/Stack-Parity/blob/main/SECURITY.md) |
