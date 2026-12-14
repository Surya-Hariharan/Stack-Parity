# Remediation and pull requests

A scan proposes changes. Approve the candidates you want StackParity to validate, then explicitly confirm any application to your checkout or pull request publication. Merging remains a separate action in GitHub.

## Candidates

`stackparity fix` lists two kinds of candidate, both recomputed against your files as they are now, so the diff you review is the change that would be made:

- **Dependency changes** (`REM-…`): the smallest upgrade or pin that clears the advisories without adding a new high or critical advisory (a risky version is proposed only when no clean one exists, and its what-if reports `introduces_risk`), found by re-resolving the dependency tree against OSV, written by the ecosystem's manifest patcher (npm, PyPI requirements/pyproject, Maven, Go, Cargo, Composer, NuGet).
- **Source and configuration fixes** (`FIX-…`): line-level rewrites for specific non-CVE findings, for example `yaml.load` to `yaml.safe_load`, `debug=True`, `verify=False`, `shell=True`, `eval` to `ast.literal_eval`, and Kubernetes `privileged`, `allowPrivilegeEscalation` and host namespaces. Each states its compatibility risk.

A finding without a safe automatic change becomes a **manual recommendation** with its evidence. It cannot be approved for automatic application.

## States

`proposed` → `approved` / `rejected` / `skipped` → `applied_in_isolation` → `validation_passed` or `validation_failed` → `ready_for_pr` → `pr_created`. `pending_review` marks a candidate that must be reviewed again.

Each decision is stored against the scan ID, the candidate ID, the repository revision (HEAD plus the content of every affected file) and the SHA-256 of the patch. If any of these changes after approval, the approval is invalidated and the candidate returns to `pending_review`. Approving one candidate never approves another. A candidate with a pull request cannot be decided or published again. A lock prevents two sessions (CLI or dashboard) from executing the same changes at once.

## Isolated validation

Use `stackparity fix --apply`, `stackparity pr`, or **Validate approved** in the dashboard to validate approved changes.

1. The repository HEAD must match the scanned commit, and the affected files must have no uncommitted changes.
2. A temporary `git worktree` gets exactly the approved changes, combined per file.
3. Static compatibility checks run (semver change, yanked or deprecated target versions).
4. With `--lockfiles`, supported adapters can regenerate and verify lockfiles in the worktree. The verified adapters cover npm, pnpm, and uv. Adapters that can execute package code require separate opt-in where available. See `stackparity doctor --json` for the installed tools and adapter capabilities.
5. With `--run-tests`, Docker can install dependencies when the scan policy allows network access. The test phase runs without networking.
6. The changed tree is rescanned using the same advisory sources as the original scan. Advisories are compared only when both scans consulted OSV.
7. The run reports `validated` when tests pass, the complete rescan confirms the targeted fixes, and lockfiles are consistent. It reports `partially_validated_no_tests` when tests did not run, or `unvalidated` when tests passed but other validation criteria remain unmet. Compatibility failures, failing tests, newly introduced high or critical advisories, new non-CVE findings, and unsuccessful lockfile regeneration can make the run `failed`.
8. The final diff is shown. The worktree and its branch are removed. Your checkout is not modified.

`fix --apply --to-working-tree` then writes the validated contents into your checkout after a confirmation, only if every affected file is still exactly as reviewed.

## Pull requests

Use `stackparity pr` to preview and publish the approved changes as a pull request.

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

The legacy Streamlit dashboard (`--legacy`) displays proposals and validation previews. Use the CLI or the React dashboard to approve changes, apply fixes to a checkout, or open a pull request.
