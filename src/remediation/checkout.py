"""Managed checkouts for scans of GitHub URLs, so their remediations can be validated and published.

A URL scan clones into a temporary workspace that is deleted when the scan ends, which left nothing to apply a change to: the
lifecycle reported such proposals as "cannot be applied from here" and ``stackparity pr`` refused them. ``ensure_checkout``
fetches exactly the scanned commit (depth 1, no hooks, no submodules, no credentials) into a folder StackParity owns, so the
isolated-worktree validation and the pull request work as they do for a local folder. The user's own files are never involved.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Optional

from core.git_manager import GitError, _rmtree_force, run_git

ROOT_NAME = "remediation"  # under Settings.workspace_dir; reaped with its own retention (see reap)


def checkout_root(settings=None) -> Path:
    from config.settings import get_settings
    s = settings or get_settings()
    return s.workspace_dir / ROOT_NAME


def checkout_path(scan: dict, settings=None) -> Optional[Path]:
    scan_id = (scan.get("repo") or {}).get("scan_id")
    return checkout_root(settings) / str(scan_id) / "repo" if scan_id else None


def is_remote(scan: dict) -> bool:
    return (scan.get("repo") or {}).get("source") == "github"


def existing(scan: dict, settings=None) -> Optional[Path]:
    """The managed checkout of ``scan`` if it already exists at the scanned commit; never creates anything."""
    p = checkout_path(scan, settings)
    if not p or not (p / ".git").exists():
        return None
    try:
        head = run_git(["rev-parse", "HEAD"], cwd=p, timeout=15, check=False).stdout.strip()
    except GitError:
        return None
    return p.resolve() if head and head == (scan.get("repo") or {}).get("commit_sha") else None


def ensure_checkout(scan: dict, settings=None) -> Path:
    """Create (or reuse) the managed checkout of a GitHub-URL scan at exactly the scanned commit. Needs the network policy
    to allow ``git_remote``. Raises GitError (or PermissionError from the network policy) when it cannot be made."""
    from core import netpolicy
    from core.url_validator import validate_github_url
    repo = scan.get("repo") or {}
    if not is_remote(scan):
        raise GitError("Only scans of GitHub URLs need a managed checkout.")
    sha = repo.get("commit_sha") or ""
    if len(sha) != 40 or any(ch not in "0123456789abcdef" for ch in sha.lower()):
        raise GitError("The scan did not record the commit it analysed; rescan the repository.")
    found = existing(scan, settings)
    if found:
        return found
    netpolicy.current().require("git_remote", "fetch the scanned commit for remediation")
    url = validate_github_url(repo.get("url") or "").clone_url
    dest = checkout_path(scan, settings)
    if dest.parent.exists():
        _rmtree_force(dest.parent)  # a half-made checkout of an earlier attempt
    dest.mkdir(parents=True)
    try:
        run_git(["init", "--quiet"], cwd=dest, timeout=30)
        run_git(["remote", "add", "origin", url], cwd=dest, timeout=15)
        # depth 1 at the exact commit: the PR branch is created on top of it and pushed; GitHub has the parents
        run_git(["fetch", "--depth", "1", "--no-tags", "--no-recurse-submodules", "origin", sha], cwd=dest, timeout=300)
        run_git(["-c", "advice.detachedHead=false", "checkout", "--quiet", "FETCH_HEAD"], cwd=dest, timeout=120)
        head = run_git(["rev-parse", "HEAD"], cwd=dest, timeout=15).stdout.strip()
        if head != sha:
            raise GitError(f"Fetched commit {head[:12]} differs from the scanned commit {sha[:12]}")
        # the pull request's base: the branch that was scanned, when known
        if repo.get("branch"):
            run_git(["config", "stackparity.base", str(repo["branch"])], cwd=dest, timeout=15, check=False)
    except Exception:
        _rmtree_force(dest.parent)
        raise
    return dest.resolve()


def base_branch(root: Path) -> Optional[str]:
    """Branch a managed checkout was scanned from (the PR base), or None for a local folder."""
    try:
        out = run_git(["config", "--get", "stackparity.base"], cwd=root, timeout=15, check=False).stdout.strip()
    except GitError:
        return None
    return out or None


def reap(settings) -> int:
    """Remove managed checkouts older than ``remediation_checkout_max_age_s``."""
    root = checkout_root(settings)
    removed = 0
    try:
        for d in root.iterdir():
            try:
                if d.is_dir() and time.time() - d.stat().st_mtime > settings.remediation_checkout_max_age_s:
                    _rmtree_force(d)
                    removed += 1
            except OSError:
                continue
    except OSError:
        pass
    return removed


def prepare(scan: dict, policy=None, settings=None) -> Optional[str]:
    """Make the changes of a GitHub-URL scan applicable (managed checkout of the scanned commit). Returns an error message or None.
    A no-op for local-folder scans. ``policy`` defaults to the scan's execution policy."""
    if not is_remote(scan):
        return None
    from core import netpolicy
    try:
        with netpolicy.use(policy or netpolicy.for_scan(scan)):
            ensure_checkout(scan, settings)
    except (PermissionError, RuntimeError, ValueError, OSError) as exc:
        return f"The scanned commit could not be fetched for remediation: {exc}"
    return None
