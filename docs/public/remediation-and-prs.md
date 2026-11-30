# Remediation & Pull Request Workflow

StackParity never modifies your active working directory or merges pull requests automatically.

## Execution Flow

1. **Plan**: Computes minimal safe upgrades, pins, or mitigations backed by OSV what-if re-resolution.
2. **Preview (`stackparity fix --dry-run`)**: Displays proposed patches and target versions without touching disk.
3. **Worktree Isolation (`stackparity fix --apply` / `stackparity pr`)**:
   - Creates a temporary `git worktree` and remediation branch (`sc-guardian/fix-...` or `stackparity/...`).
   - Applies the patch inside the worktree.
   - Runs dependency compatibility checks.
   - Runs authorized project tests inside an isolated Docker sandbox (`--network none` during test phase) when available.
   - Rescans the modified worktree to verify findings are resolved without introducing new High/Critical issues.
4. **Honest Validation Status**: A fix is marked `validated` only when tests ran and passed; if tests were skipped or unavailable, it is explicitly marked `partially_validated_no_tests`.
5. **Human Approval & PR**: Pushes the branch and runs `gh pr create` only after explicit user authorization (`--yes` or interactive confirmation), then removes the temporary worktree.
