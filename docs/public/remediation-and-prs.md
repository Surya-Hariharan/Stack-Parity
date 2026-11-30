# Remediation, Approval and Pull Requests

A scan never changes your repository. Changes happen only after you approve each one, and they are applied to your checkout or published only after a further confirmation. Nothing is ever merged.

## Candidates

`stackparity fix` lists two kinds of candidate, both recomputed against your files as they are now, so the diff you review is the change that would be made:

- **Dependency changes** (`REM-…`): the smallest upgrade or pin that clears the advisories, found by re-resolving the dependency tree against OSV, written by the ecosystem's manifest patcher (npm, PyPI requirements/pyproject, Maven, Go, Cargo, Composer, NuGet).
- **Source and configuration fixes** (`FIX-…`): line-level rewrites for specific non-CVE findings, for example `yaml.load` to `yaml.safe_load`, `debug=True`, `verify=False`, `shell=True`, `eval` to `ast.literal_eval`, and Kubernetes `privileged`, `allowPrivilegeEscalation` and host namespaces. Each states its compatibility risk.

A finding without a safe automatic change becomes a **manual recommendation** with its evidence. It cannot be approved for automatic application.

## States

`proposed` → `approved` / `rejected` / `skipped` → `applied_in_isolation` → `validation_passed` or `validation_failed` → `ready_for_pr` → `pr_created`. `pending_review` marks a candidate that must be reviewed again.

Each decision is stored against the scan ID, the candidate ID, the repository revision (HEAD plus the content of every affected file) and the SHA-256 of the patch. If any of these changes after approval, the approval is invalidated and the candidate returns to `pending_review`. Approving one candidate never approves another. A candidate with a pull request cannot be decided or published again. A lock prevents two sessions (CLI or dashboard) from executing the same changes at once.

## Isolated validation (`fix --apply`, `pr`, dashboard **Validate approved**)

1. The repository HEAD must match the scanned commit, and the affected files must have no uncommitted changes.
2. A temporary `git worktree` gets exactly the approved changes, combined per file.
3. Static compatibility checks run (semver change, yanked or deprecated target versions).
4. With `--lockfiles`, npm lockfiles are regenerated with `npm install --package-lock-only --ignore-scripts`, so no package code runs. Other ecosystems report the command to run.
5. With `--run-tests`, the project's tests run in a Docker container. Repository commands never run otherwise.
6. The changed tree is rescanned using the same advisory sources as the original scan. Advisories are compared only when both scans consulted OSV.
7. Status: `validated` only when tests passed and the rescan confirmed the fixes. `partially_validated_no_tests` when tests did not run. `failed` when a compatibility check failed, tests failed, or a new high/critical advisory or new non-CVE finding appeared.
8. The final diff is shown. The worktree and its branch are removed. Your checkout is not modified.

`fix --apply --to-working-tree` then writes the validated contents into your checkout after a confirmation, only if every affected file is still exactly as reviewed.

## Pull requests (`stackparity pr`)

1. Detects the branch, the `origin` remote, the provider and the GitHub CLI login (`gh auth status`).
2. Validates the approved changes in a worktree as above, then commits there with your Git identity.
3. Shows the branch, commit, remote, base and full PR description, and asks for authorization to push and open the PR (`--yes` authorizes without a prompt; a non-interactive session without `--yes` declines).
4. Pushes with your own credentials and runs `gh pr create`, then prints the real PR URL.

The PR description lists the findings addressed, CVE identifiers, non-CVE evidence, modified files and lockfiles, rationale, compatibility notes, the actual test and rescan results, remaining risks, and the scan and remediation IDs.

Without a GitHub `origin`, an authenticated `gh`, or network access, the validated patch and PR description are written to `<home>/artifacts/patches/` with the exact commands to publish them by hand. Publication stops if validation failed.

## CI usage

```bash
stackparity scan --non-interactive --format sarif --out stackparity.sarif
stackparity fix --approve REM-001 --reason "Approved in change ticket 123"   # explicit, per candidate
stackparity pr --non-interactive --yes                                       # explicit authorization to publish
```

Non-interactive mode never prompts and never treats the lack of a prompt as consent.

## Legacy Streamlit dashboard

The legacy dashboard (`--legacy`) can create a local branch for an explicitly approved proposal through a temporary worktree. Its **Accept & Apply Changes** action for local scans edits files in place, with an undo record, when you click it. It does not use the review states above.
