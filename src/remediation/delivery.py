"""Governed Git branch creation, patch commit, and PR preparation.

Allows the user to commit remediation changes to an isolated branch with a standard
conventional commit message, formatted PR markdown according to repository templates,
and optional GitHub CLI dispatch.
"""
from __future__ import annotations

import re
import shutil
import tempfile
import uuid
from pathlib import Path
from typing import Any, Optional

from core.git_manager import GitError, run_git
from remediation.export import patch_text
from remediation.pr_template_engine import generate_pr_title, render_pull_request


def _sanitize_branch_name(pkg: str, version: str) -> str:
    clean_pkg = re.sub(r"[^a-zA-Z0-9._-]", "-", pkg).strip("-")
    clean_ver = re.sub(r"[^a-zA-Z0-9._-]", "-", version).strip("-")
    return f"remediation/fix-{clean_pkg}-{clean_ver}"


def can_dispatch_gh_cli() -> bool:
    """Check if GitHub CLI (gh) is available on the system."""
    return shutil.which("gh") is not None


def commit_and_create_pr_branch(
    repo_dir: Path | str,
    rem: dict,
    repo: dict,
    approval: Optional[dict] = None,
) -> dict[str, Any]:
    """Commit an approved patch to a new branch through a temporary Git worktree.

    The user's checked-out branch, index and working files are never touched, and nothing is pushed.
    """
    patch = patch_text(rem)
    if not patch:
        action = rem.get("action", "remediation")
        return {
            "status": "error",
            "error": f"Proposal '{rem.get('id')}' ({action}) does not have an automated code patch. See proposal rationale for manual mitigation.",
        }
    if not approval or approval.get("state") != "approved":
        return {"status": "error", "error": "The proposal must be explicitly approved before a branch is created."}

    candidates = (repo_dir if str(repo_dir) != "." else None, repo.get("local_path"), repo.get("repo_dir"), repo.get("path"))
    root = next((Path(c).resolve() for c in candidates if c and (Path(c) / ".git").exists()), None)
    if not root:
        return {"status": "error", "error": "No local Git repository was found for this scan."}

    target = rem.get("target") or {}
    src_pkg = rem.get("source_package") or rem.get("package") or "dep"
    to_ver = target.get("to") or "fix"
    from_ver = target.get("from") or "cur"
    branch_name = f"{_sanitize_branch_name(str(src_pkg), str(to_ver))}-{uuid.uuid4().hex[:6]}"

    impact = rem.get("reachability_impact")
    pr_title, pr_body, used_template = render_pull_request(rem, repo, approval, repo_dir=root, impact=impact)
    findings = ", ".join(rem.get("finding_ids", [])[:6]) or "security advisory"
    commit_msg = (
        f"{generate_pr_title(rem)}\n\n"
        f"Resolves security findings: {findings}\n"
        f"Target version: {from_ver} -> {to_ver}\n"
        f"Code reachability: {(impact or {}).get('impact_summary') or 'not assessed'}\n\n"
        f"Proposed by the StackParity remediation agent."
    )

    from config.settings import get_settings
    settings = get_settings()
    temp = Path(tempfile.mkdtemp(dir=settings.workspace_dir))
    worktree = temp / "tree"
    created = False
    try:
        (temp / "change.patch").write_text(patch, encoding="utf-8", newline="")
        run_git(["worktree", "add", "-b", branch_name, str(worktree)], cwd=root, timeout=60)
        created = True
        run_git(["apply", "--index", "--whitespace=nowarn", str(temp / "change.patch")], cwd=worktree)
        run_git(["commit", "-m", commit_msg], cwd=worktree)
        pr_file = settings.artifacts_dir / "reports" / f"PR_{re.sub(r'[^A-Za-z0-9_.-]', '-', str(rem.get('id')))}-{branch_name[-6:]}.md"
        pr_file.write_text(pr_body, encoding="utf-8")
        return {
            "status": "success",
            "branch": branch_name,
            "commit_msg": commit_msg,
            "pr_title": pr_title,
            "pr_body": pr_body,
            "pr_file": str(pr_file),
            "used_repo_template": used_template,
            "gh_cli_available": can_dispatch_gh_cli(),
        }
    except (GitError, OSError) as e:
        if created:
            run_git(["worktree", "remove", "--force", str(worktree)], cwd=root, check=False)
            run_git(["branch", "-D", branch_name], cwd=root, check=False)
            created = False
        return {"status": "error", "error": f"Failed committing patch: {e}"}
    finally:
        if created:
            run_git(["worktree", "remove", "--force", str(worktree)], cwd=root, check=False)
        shutil.rmtree(temp, ignore_errors=True)


def get_remediation_severity_tier(rem: dict, vulns: Optional[list[dict]] = None) -> tuple[str, str]:
    """Review tier of a proposal, used to order review work. Every tier requires explicit approval before delivery.

    Returns (automation_tier, severity_label): ('automated', 'Low/Medium') for routine upgrades or
    ('manual_review', 'High/Critical').
    """
    prio = rem.get("priority", "P3")
    if prio in ("P0", "P1"):
        return "manual_review", "High/Critical"

    # Also check severities of individual findings fixed by this remediation
    if vulns:
        finding_ids = set(rem.get("finding_ids", []))
        for v in vulns:
            if v.get("finding_id") in finding_ids:
                sev = str(v.get("severity", "")).upper()
                if sev in ("CRITICAL", "HIGH"):
                    return "manual_review", "High/Critical"

    return "automated", "Low/Medium"
