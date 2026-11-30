# Remediation and Pull Request Workflow

StackParity does not modify your checked-out files during `scan`, `fix` or `pr`, and never merges pull requests.

1. **Plan**: smallest upgrade, pin or mitigation, checked by re-resolving the dependency tree against OSV.
2. **Preview** (`stackparity fix --dry-run`): show patches. Nothing is written.
3. **Validate** (`stackparity fix --apply`):
   - Requires the repository HEAD to match the scanned commit.
   - Applies the first patchable proposal (or `--id`) in a temporary `git worktree`.
   - Runs compatibility checks, and with `--run-tests` the project's tests in Docker (network disabled for the test phase).
   - Rescans with the same advisory sources as the original scan. The rescan is not added to history.
   - Removes the worktree and its temporary branch.
4. **Status**: `validated` only when tests passed, compatibility succeeded and the rescan confirmed the targeted findings are gone. Skipped tests give `partially_validated_no_tests`. A failed check, or a high or critical advisory that was absent before, gives `failed`.
5. **Publish** (`stackparity pr`): after confirmation (or `--yes`), commits in the worktree, pushes the branch using your Git credentials and runs `gh pr create`. Publication stops if validation failed.

The legacy Streamlit dashboard can create a local branch for an explicitly approved proposal (also through a temporary worktree, without pushing). Its **Accept & Apply Changes** action for local scans edits files in place, with an undo record, when you click it.
