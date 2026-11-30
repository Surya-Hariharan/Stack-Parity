"""Isolated Git worktree remediation, validation, rescanning, and GitHub PR workflow.

Guarantees:
1. Never modifies the user's active working directory (uses ``git worktree add``).
2. Runs compatibility checks, restricted tests (when available/authorized), and a full rescan.
3. Never claims a fix is validated if tests were skipped, unavailable, or failed.
4. Never pushes branches or opens PRs without explicit authorization.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import uuid
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from core.git_manager import GitError, SAFE_CONFIG, run_git
from core.safe_env import scrubbed_env
from remediation.export import patch_text
from remediation.pr_template_engine import generate_pr_title, render_pull_request


@dataclass
class WorktreeRemediationResult:
    proposal_id: str
    branch_name: str
    worktree_path: str
    patch_applied: bool = False
    compat_checked: bool = False
    compat_warnings: list[str] = field(default_factory=list)
    tests_status: str = "not_run"  # passed | failed | unavailable | skipped
    tests_detail: str = ""
    rescan_fixed_count: Optional[int] = None
    rescan_new_high_critical: Optional[int] = None
    validation_status: str = "unvalidated"  # validated | partially_validated_no_tests | failed | unvalidated
    pr_title: str = ""
    pr_body: str = ""
    pr_url: Optional[str] = None
    error: Optional[str] = None


def _sanitize_branch(pkg: str, ver: str) -> str:
    p = re.sub(r"[^a-zA-Z0-9._-]", "-", pkg or "dep").strip("-")
    v = re.sub(r"[^a-zA-Z0-9._-]", "-", ver or "fix").strip("-")
    return f"stackparity/fix-{p}-{v}-{uuid.uuid4().hex[:6]}"


def _resolve_git_root(repo_dir: Path | str | None, repo: dict[str, Any]) -> Optional[Path]:
    for cand in (repo_dir, repo.get("local_path"), repo.get("repo_dir"), repo.get("path")):
        if cand and Path(cand).exists() and (Path(cand) / ".git").exists():
            return Path(cand).resolve()
    return None


def _push_branch(worktree: Path, branch: str) -> None:
    """Push the authorized branch with the user's own Git credentials (hooks stay disabled).

    Unlike scanning commands, this runs only after explicit authorization against the user's own remote, so the
    credential helper and SSH agent must be available. Interactive prompts remain disabled.
    """
    hooks = "core.hooksPath=NUL" if os.name == "nt" else "core.hooksPath=/dev/null"
    try:
        proc = subprocess.run(["git", "-c", hooks, "push", "-u", "origin", branch], cwd=worktree, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=120, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}, shell=False)
    except subprocess.TimeoutExpired as exc:
        raise GitError("git push timed out after 120s") from exc
    if proc.returncode != 0:
        raise GitError(f"git push failed: {proc.stderr.strip()[:500]}")


def validate_and_prepare_worktree(
    repo_root: Path,
    rem: dict[str, Any],
    repo: dict[str, Any],
    *,
    run_tests: bool = False,
    rescan: bool = True,
    publish_pr: bool = False,
    base_branch: Optional[str] = None,
    baseline_findings: Optional[list[dict]] = None,
    baseline: Optional[dict] = None,
) -> WorktreeRemediationResult:
    """Apply ``rem`` in an isolated Git worktree, validate, rescan, and optionally open a GitHub PR."""
    target = rem.get("target") or {}
    pkg = rem.get("source_package") or rem.get("package") or "dep"
    to_ver = target.get("to") or "fix"
    branch = _sanitize_branch(pkg, to_ver)

    from config.settings import get_settings
    s = get_settings()
    wt_path = (Path(s.workspace_dir) / f"wt_{uuid.uuid4().hex[:10]}").resolve()
    res = WorktreeRemediationResult(
        proposal_id=str(rem.get("id") or "REM"),
        branch_name=branch,
        worktree_path=str(wt_path),
    )

    patch = patch_text(rem)
    if not patch:
        res.error = f"Proposal '{res.proposal_id}' has no automated patch to apply."
        return res

    wt_created = False
    committed = False
    baseline_sources = (baseline or {}).get("source_status") or {}
    if repo.get("commit_sha") and run_git(["rev-parse", "HEAD"], cwd=repo_root).stdout.strip() != repo["commit_sha"]:
        res.error = "Repository HEAD differs from the scanned commit. Scan the current revision first."
        return res
    try:
        wt_path.parent.mkdir(parents=True, exist_ok=True)
        run_git(["worktree", "add", "-b", branch, str(wt_path)], cwd=repo_root, timeout=60)
        wt_created = True

        # Apply patch inside isolated worktree (never in user's active working tree)
        proc = subprocess.run(
            ["git", *SAFE_CONFIG, "apply", "--index", "--whitespace=nowarn", "-"],
            input=patch.replace("\r\n", "\n").encode("utf-8"),
            env=scrubbed_env(),
            cwd=wt_path,
            capture_output=True,
            timeout=30,
            shell=False,
        )
        if proc.returncode != 0:
            res.error = f"git apply failed in worktree: {(proc.stderr or proc.stdout).decode('utf-8', 'replace').strip()[:300]}"
            res.validation_status = "failed"
            return res
        res.patch_applied = True

        # Compatibility check (deterministic metadata check)
        compat_failed = False
        try:
            from remediation.compat import static_compat
            c_res = static_compat(rem, wt_path)
            res.compat_checked = c_res["status"] == "ok"
            compat_failed = c_res["status"] == "fail"
            res.compat_warnings = [c["detail"] for c in c_res["checks"] if c["status"] != "ok"]
        except Exception as exc:
            res.compat_warnings.append(f"Compatibility check skipped: {type(exc).__name__}")

        # Run authorized tests in restricted environment when requested
        if not run_tests:
            res.tests_status = "skipped"
            res.tests_detail = "Test execution disabled by caller (--no-tests)."
        else:
            try:
                from sandbox.runner import docker_status, detect_recipe, _run, INSTALL_TIMEOUT, TEST_TIMEOUT
                docker = docker_status()
                recipe = detect_recipe(wt_path, rem.get("ecosystem"), rem.get("service") or ".")
                if docker["available"] and recipe:
                    with tempfile.TemporaryDirectory(dir=s.workspace_dir) as temp:
                        isolated = Path(temp) / "source"
                        shutil.copytree(wt_path, isolated, symlinks=True, ignore=shutil.ignore_patterns(".git", ".env", ".env.*"))
                        check = _run(docker["exe"], isolated, recipe, "install", INSTALL_TIMEOUT)
                        if check["exit_code"] == 0:
                            check = _run(docker["exe"], isolated, recipe, "test", TEST_TIMEOUT)
                        res.tests_status = "passed" if check["exit_code"] == 0 else "failed"
                        res.tests_detail = f"{check['phase']} exit {check['exit_code']}"
                else:
                    res.tests_status = "unavailable"
                    res.tests_detail = docker.get("reason") or "No supported test recipe."
            except Exception as exc:
                res.tests_status = "unavailable"
                res.tests_detail = f"Test runner unavailable: {type(exc).__name__}"

        # Rescan modified worktree
        rescan_complete = False
        if rescan:
            try:
                from dataclasses import replace
                from core.scan_orchestrator import ScanOptions, scan_local_directory
                from storage.database import Database
                # The rescan is a throw-away comparison: it must not enter scan history. It mirrors the baseline's data
                # sources, otherwise findings would appear or vanish for reasons unrelated to the patch.
                with tempfile.TemporaryDirectory(dir=s.workspace_dir, ignore_cleanup_errors=True) as scratch:
                    trial = replace(s, data_dir=Path(scratch) / "data", artifacts_dir=Path(scratch) / "artifacts")
                    for sub_dir in ("sbom", "scans", "reports", "graphs"):
                        (trial.artifacts_dir / sub_dir).mkdir(parents=True, exist_ok=True)
                    trial.data_dir.mkdir(parents=True, exist_ok=True)
                    after = scan_local_directory(
                        wt_path,
                        options=ScanOptions(
                            url=str(wt_path),
                            use_nvd=(baseline_sources.get("NVD") or {}).get("state") not in (None, "disabled"),
                            use_kev=(baseline_sources.get("CISA KEV") or {}).get("state") not in (None, "disabled"),
                            registry_checks=False,
                            metadata_registry=bool((baseline or {}).get("registry_resolution")),
                            investigate=False,
                            remediate=False,
                            sbom_scanner="auto",
                        ),
                        settings=trial,
                        db=Database(trial.db_path),
                    )
                rescan_complete = after.get("status") == "completed" and (after.get("source_status") or {}).get("OSV", {}).get("state") == "ok"
                after_vulns = after.get("vulnerabilities") or []
                if rescan_complete and baseline_findings is not None:
                    def identity(f):
                        return (f.get("ecosystem"), f.get("service_dir"), f.get("package_name"), f.get("primary_id"))
                    target_ids = set(rem.get("finding_ids") or [])
                    targeted = {identity(f) for f in baseline_findings if f.get("finding_id") in target_ids}
                    # "new" means the advisory was absent before at any severity: a re-rating between two runs is not
                    # something the patch introduced
                    before = {identity(f) for f in baseline_findings}
                    after_high = {identity(f) for f in after_vulns if f.get("severity") in ("HIGH", "CRITICAL")}
                    remaining = targeted & {identity(f) for f in after_vulns}
                    res.rescan_fixed_count = len(targeted - remaining)
                    rescan_complete = bool(targeted) and not remaining
                    res.rescan_new_high_critical = len(after_high - before)
                else:
                    rescan_complete = False
            except Exception as exc:
                res.compat_warnings.append(f"Rescan warning: {type(exc).__name__}")

        # Honest validation status (never claim validated if tests were skipped/unavailable/failed)
        if compat_failed or res.tests_status == "failed" or (res.rescan_new_high_critical or 0) > 0:
            res.validation_status = "failed"
        elif res.tests_status == "passed" and rescan_complete and res.compat_checked:
            res.validation_status = "validated"
        elif res.tests_status == "passed":
            res.validation_status = "unvalidated"
        else:
            res.validation_status = "partially_validated_no_tests"

        rem_for_pr = {**rem, "title": rem.get("title") or f"Remediate {pkg} ({to_ver})"}
        pr_title, pr_body, _ = render_pull_request(rem_for_pr, repo, None, repo_dir=wt_path, impact=rem.get("reachability_impact"))
        validation_footer = (
            f"\n\n### StackParity Worktree Validation\n"
            f"- **Validation Status**: `{res.validation_status}`\n"
            f"- **Tests**: `{res.tests_status}` ({res.tests_detail or 'n/a'})\n"
            f"- **Compatibility Warnings**: {len(res.compat_warnings)}\n"
        )
        res.pr_title = pr_title or generate_pr_title(rem)
        res.pr_body = pr_body + validation_footer

        if publish_pr and res.validation_status == "failed":
            res.error = "Validation failed; publication stopped."
            return res
        if publish_pr:
            if not shutil.which("gh"):
                res.error = "GitHub CLI ('gh') is not installed. Run 'stackparity doctor' or install GitHub CLI."
                return res
            run_git(["commit", "-m", res.pr_title], cwd=wt_path, timeout=30)
            committed = True
            _push_branch(wt_path, branch)
            gh_cmd = ["gh", "pr", "create", "--title", res.pr_title, "--body", res.pr_body, "--head", branch]
            if base_branch:
                gh_cmd.extend(["--base", base_branch])
            gh_proc = subprocess.run(gh_cmd, cwd=wt_path, capture_output=True, text=True, timeout=60, shell=False)
            if gh_proc.returncode != 0:
                res.error = f"gh pr create failed: {(gh_proc.stderr or gh_proc.stdout).strip()[:300]}"
            else:
                res.pr_url = gh_proc.stdout.strip().splitlines()[-1] if gh_proc.stdout.strip() else None

        return res
    except GitError as exc:
        res.error = str(exc)
        res.validation_status = "failed"
        return res
    finally:
        if wt_created:
            try:
                run_git(["worktree", "remove", "--force", str(wt_path)], cwd=repo_root, timeout=30, check=False)
            except Exception:
                pass
            shutil.rmtree(wt_path, ignore_errors=True)
            if not committed:  # nothing was committed: do not leave an empty branch in the user's repository
                run_git(["branch", "-D", branch], cwd=repo_root, timeout=30, check=False)



# ------------------------------------------------------------------------------------------------------------------------
# Multi-change isolated execution used by `stackparity fix --apply`, `stackparity pr`, `stackparity run` and the dashboard.
# ------------------------------------------------------------------------------------------------------------------------
@dataclass
class IsolatedRun:
    item_ids: list[str]
    branch: str = ""
    files_changed: list[str] = field(default_factory=list)
    diff: str = ""
    patch_applied: bool = False
    compat_warnings: list[str] = field(default_factory=list)
    lockfiles: list[dict] = field(default_factory=list)
    tests_status: str = "not_run"
    tests_detail: str = ""
    rescan: dict = field(default_factory=dict)
    validation_status: str = "unvalidated"
    commit_sha: Optional[str] = None
    commit_message: str = ""
    pr_title: str = ""
    pr_body: str = ""
    pr_url: Optional[str] = None
    published: bool = False
    error: Optional[str] = None


def gh_executable() -> Optional[str]:
    """GitHub CLI to use: STACKPARITY_GH_BIN when set (absolute path), else 'gh' on PATH."""
    configured = os.environ.get("STACKPARITY_GH_BIN")
    return configured if configured and Path(configured).is_file() else shutil.which("gh")


def _head_text(repo_root: Path, rel: str) -> Optional[str]:
    proc = subprocess.run(["git", *SAFE_CONFIG, "show", f"HEAD:{rel}"], cwd=repo_root, capture_output=True, env=scrubbed_env(), timeout=30, shell=False)
    if proc.returncode != 0:
        return None
    try:
        return proc.stdout.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _working_text(repo_root: Path, rel: str) -> Optional[str]:
    p = Path(repo_root, rel)
    try:
        return p.read_bytes().decode("utf-8") if p.is_file() and not p.is_symlink() else None
    except (OSError, UnicodeDecodeError):
        return None


def _regenerate_lockfiles(wt_path: Path, cands: list, enabled: bool) -> list[dict]:
    """npm lockfiles are regenerated with --ignore-scripts (no package code runs); other ecosystems are reported, not run."""
    out = []
    for cand in cands:
        if cand.kind != "dependency" or not cand.patch_path:
            continue
        manifest_dir = (wt_path / cand.patch_path).parent
        rel_dir = manifest_dir.relative_to(wt_path).as_posix()
        locks = [n for n in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "Cargo.lock", "go.sum", "composer.lock")
                 if (manifest_dir / n).exists()]
        if not locks:
            continue
        prefix = "" if rel_dir == "." else rel_dir + "/"
        entry = {"item": cand.id, "lockfiles": [prefix + n for n in locks], "status": "not_regenerated", "detail": cand.lock_note or ""}
        npm = shutil.which("npm")
        if cand.ecosystem == "npm" and "package-lock.json" in locks and enabled:
            if not npm:
                entry.update(status="unavailable", detail="npm is not installed; regenerate the lockfile manually: npm install --package-lock-only --ignore-scripts")
            else:
                try:
                    proc = subprocess.run([npm, "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=manifest_dir,
                                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300, env=scrubbed_env(), shell=False)
                    ok = proc.returncode == 0
                    entry.update(status="regenerated" if ok else "failed",
                                 detail="npm install --package-lock-only --ignore-scripts" if ok else (proc.stderr or proc.stdout).strip()[-400:])
                except subprocess.TimeoutExpired:
                    entry.update(status="failed", detail="npm timed out after 300s")
        elif not enabled:
            entry["detail"] = "Not regenerated (pass --lockfiles to regenerate npm lockfiles without running scripts). " + (cand.lock_note or "")
        else:
            entry["detail"] = "Automatic regeneration is only implemented for npm. " + (cand.lock_note or "")
        out.append(entry)
    return out


def _isolated_rescan(wt_path: Path, baseline: dict, s) -> dict:
    from dataclasses import replace
    from core.scan_orchestrator import ScanOptions, scan_local_directory
    from storage.database import Database
    sources = baseline.get("source_status") or {}
    # mirror the baseline: if it did not consult OSV, neither does the comparison scan
    offline = (sources.get("OSV") or {}).get("state") != "ok"
    with tempfile.TemporaryDirectory(dir=s.workspace_dir, ignore_cleanup_errors=True) as scratch:
        trial = replace(s, data_dir=Path(scratch) / "data", artifacts_dir=Path(scratch) / "artifacts")
        for sub_dir in ("sbom", "scans", "reports", "graphs"):
            (trial.artifacts_dir / sub_dir).mkdir(parents=True, exist_ok=True)
        trial.data_dir.mkdir(parents=True, exist_ok=True)
        return scan_local_directory(wt_path, options=ScanOptions(
            url=str(wt_path), offline=offline, use_nvd=(sources.get("NVD") or {}).get("state") not in (None, "disabled"),
            use_kev=(sources.get("CISA KEV") or {}).get("state") not in (None, "disabled"), registry_checks=False,
            metadata_registry=bool(baseline.get("registry_resolution")), investigate=False, remediate=False, sbom_scanner="auto"),
            settings=trial, db=Database(trial.db_path))


def _compare(baseline: dict, after: dict, cands: list) -> dict:
    from reporting.view import non_cve_findings

    def vid(f):
        return (f.get("ecosystem"), f.get("service_dir"), f.get("package_name"), f.get("primary_id"))

    def nid(f):
        return (f.get("rule_id"), f.get("file"), (f.get("snippet") or "").strip())

    targets = {i for c in cands for i in c.finding_ids}
    before_v = baseline.get("vulnerabilities") or []
    after_v = after.get("vulnerabilities") or []
    # advisories can only be compared when both scans consulted them
    osv_ok = all((s.get("source_status") or {}).get("OSV", {}).get("state") == "ok" for s in (baseline, after))
    t_v = {vid(f) for f in before_v if f.get("finding_id") in targets}
    before_n = non_cve_findings(baseline)
    t_n = {nid(f) for f in before_n if f["finding_id"] in targets}
    after_n = {nid(f) for f in non_cve_findings(after)}
    remaining_v = t_v & {vid(f) for f in after_v}
    new_high = {vid(f) for f in after_v if f.get("severity") in ("HIGH", "CRITICAL")} - {vid(f) for f in before_v}
    new_n = after_n - {nid(f) for f in before_n}
    return {"status": after.get("status"), "advisories_checked": osv_ok,
            "targeted_cve": len(t_v), "fixed_cve": len(t_v - remaining_v) if osv_ok else None,
            "remaining_cve": sorted(str(k[3]) for k in remaining_v) if osv_ok else None,
            "new_high_critical": len(new_high) if osv_ok else None,
            "targeted_non_cve": len(t_n), "fixed_non_cve": len(t_n - after_n), "new_non_cve": len(new_n),
            "new_non_cve_titles": sorted(str(k[0]) + " " + str(k[1]) for k in new_n)[:10],
            "complete": after.get("status") == "completed" and (osv_ok or not t_v)}


def run_isolated(repo_root: Path, scan: dict, cands: list, files: dict[str, str], *, run_tests: bool = False, regenerate_locks: bool = False,
                 rescan: bool = True, publish=None, base_branch: Optional[str] = None) -> IsolatedRun:
    """Apply exactly ``files`` (the materialized approved changes) in a temporary worktree, validate, and optionally publish.

    ``publish`` is a callable receiving the finished IsolatedRun (diff, commit message, PR text) and returning True only when
    the user authorized pushing the branch and opening the pull request. The user's checkout is never modified here.
    """
    from config.settings import get_settings
    from remediation.compat import static_compat
    from remediation.lifecycle import safe_target
    s = get_settings()
    run = IsolatedRun(item_ids=[c.id for c in cands])
    repo = scan.get("repo") or {}
    head = run_git(["rev-parse", "HEAD"], cwd=repo_root, check=False).stdout.strip()
    if not head:
        run.error = "The repository has no commit; an isolated worktree needs at least one commit."
        return run
    if repo.get("commit_sha") not in (None, "unversioned") and head != repo["commit_sha"]:
        run.error = "Repository HEAD differs from the scanned commit; rescan the current revision first."
        return run
    for rel in files:
        # git compares through its own line-ending normalization, so a CRLF checkout of an unchanged file is not "modified"
        if run_git(["status", "--porcelain", "--", rel], cwd=repo_root, check=False).stdout.strip():
            run.error = f"{rel} has uncommitted changes. Commit or stash them so the remediation branch contains only approved changes."
            return run
    single = cands[0] if len(cands) == 1 and cands[0].changes else None
    run.branch = _sanitize_branch(single.changes[0]["package"] if single else "security", single.changes[0]["to"] if single else f"{len(cands)}-changes")
    wt_path = (Path(s.workspace_dir) / f"wt_{uuid.uuid4().hex[:10]}").resolve()
    created = pushed = False
    try:
        wt_path.parent.mkdir(parents=True, exist_ok=True)
        run_git(["worktree", "add", "-b", run.branch, str(wt_path)], cwd=repo_root, timeout=60)
        created = True
        for rel, text in files.items():
            safe_target(wt_path, rel).write_bytes(text.encode("utf-8"))
        run_git(["add", "--", *files.keys()], cwd=wt_path)
        run.patch_applied = True
        run.files_changed = sorted(files)

        items = {i.get("id"): i for i in (scan.get("remediation") or {}).get("items") or []}
        compat_failed = False
        for cand in cands:
            if cand.kind == "dependency" and cand.id in items:
                try:
                    c_res = static_compat(items[cand.id], wt_path)
                    compat_failed |= c_res["status"] == "fail"
                    run.compat_warnings += [f"{cand.id}: {c['detail']}" for c in c_res["checks"] if c["status"] != "ok"]
                except Exception as exc:
                    run.compat_warnings.append(f"{cand.id}: compatibility check unavailable ({type(exc).__name__})")
            elif cand.kind == "code" and cand.compatibility:
                run.compat_warnings.append(f"{cand.id}: {cand.compatibility}")

        run.lockfiles = _regenerate_lockfiles(wt_path, cands, regenerate_locks)
        regenerated = [p for e in run.lockfiles if e["status"] == "regenerated" for p in e["lockfiles"] if (wt_path / p).exists()]
        if regenerated:
            run_git(["add", "--", *regenerated], cwd=wt_path)
            run.files_changed = sorted(set(run.files_changed) | set(regenerated))

        if not run_tests:
            run.tests_status, run.tests_detail = "skipped", "Test execution was not authorized (pass --run-tests)."
        else:
            try:
                from sandbox.runner import INSTALL_TIMEOUT, TEST_TIMEOUT, _run, detect_recipe, docker_status
                docker = docker_status()
                dep = next((c for c in cands if c.kind == "dependency"), None)
                recipe = detect_recipe(wt_path, dep.ecosystem if dep else "PyPI", Path(dep.patch_path).parent.as_posix() if dep else ".")
                if docker["available"] and recipe:
                    with tempfile.TemporaryDirectory(dir=s.workspace_dir) as temp:
                        isolated = Path(temp) / "source"
                        shutil.copytree(wt_path, isolated, symlinks=True, ignore=shutil.ignore_patterns(".git", ".env", ".env.*"))
                        check = _run(docker["exe"], isolated, recipe, "install", INSTALL_TIMEOUT)
                        if check["exit_code"] == 0:
                            check = _run(docker["exe"], isolated, recipe, "test", TEST_TIMEOUT)
                        run.tests_status = "passed" if check["exit_code"] == 0 else "failed"
                        run.tests_detail = f"{check['phase']} exit {check['exit_code']} (container)"
                else:
                    run.tests_status, run.tests_detail = "unavailable", docker.get("reason") or "No supported test recipe for this repository."
            except Exception as exc:
                run.tests_status, run.tests_detail = "unavailable", f"Test runner unavailable: {type(exc).__name__}"

        if rescan:
            try:
                run.rescan = _compare(scan, _isolated_rescan(wt_path, scan, s), cands)
            except Exception as exc:
                run.rescan = {"complete": False, "error": f"{type(exc).__name__}: {str(exc)[:200]}"}
        r = run.rescan
        if compat_failed or run.tests_status == "failed" or (r.get("new_high_critical") or 0) > 0 or r.get("new_non_cve"):
            run.validation_status = "failed"
        elif run.tests_status == "passed" and r.get("complete") and not r.get("remaining_cve") and r.get("fixed_non_cve", 0) == r.get("targeted_non_cve", 0):
            run.validation_status = "validated"
        else:
            run.validation_status = "partially_validated_no_tests" if run.tests_status != "passed" else "unvalidated"

        run.diff = run_git(["diff", "--cached", "--no-color"], cwd=wt_path).stdout
        run.commit_message, run.pr_title, run.pr_body = _pr_text(scan, cands, run)

        if publish is not None:
            if run.validation_status == "failed":
                run.error = "Validation failed; nothing was published."
                return run
            run_git(["commit", "-m", run.commit_message], cwd=wt_path, timeout=30)
            run.commit_sha = run_git(["rev-parse", "HEAD"], cwd=wt_path).stdout.strip()
            if not publish(run):
                return run
            _push_branch(wt_path, run.branch)
            pushed = True
            body_file = wt_path.parent / f"{wt_path.name}-pr-body.md"
            body_file.write_text(run.pr_body, encoding="utf-8")
            gh_cmd = [gh_executable() or "gh", "pr", "create", "--title", run.pr_title, "--body-file", str(body_file), "--head", run.branch]
            if base_branch:
                gh_cmd += ["--base", base_branch]
            try:
                proc = subprocess.run(gh_cmd, cwd=wt_path, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90, shell=False)
            finally:
                body_file.unlink(missing_ok=True)
            if proc.returncode != 0:
                run.error = f"The branch {run.branch} was pushed, but gh pr create failed: {(proc.stderr or proc.stdout).strip()[:300]}"
            else:
                urls = re.findall(r"https://\S+/pull/\d+", proc.stdout)
                run.pr_url = urls[-1] if urls else None
                run.published = bool(run.pr_url)
                if not run.pr_url:
                    run.error = "gh pr create returned no pull request URL: " + proc.stdout.strip()[:200]
        return run
    except GitError as exc:
        run.error = str(exc)
        return run
    finally:
        if created:
            run_git(["worktree", "remove", "--force", str(wt_path)], cwd=repo_root, timeout=30, check=False)
            shutil.rmtree(wt_path, ignore_errors=True)
            if not pushed:  # the branch would only be a leftover of this run on the user's machine
                run_git(["branch", "-D", run.branch], cwd=repo_root, timeout=30, check=False)


def _pr_text(scan: dict, cands: list, run: IsolatedRun) -> tuple[str, str, str]:
    repo = scan.get("repo") or {}
    cves = sorted({e.get("id") for c in cands if c.kind == "dependency" for e in c.evidence if e.get("id")})
    title = (cands[0].title if len(cands) == 1 else
             f"Remediate {len(cands)} approved security findings" + (f" ({len(cves)} advisories)" if cves else ""))[:120]
    r = run.rescan or {}
    lines = ["## Summary", "", f"This pull request applies {len(cands)} remediation(s) reviewed and approved in StackParity.",
             "It is not merged automatically; review it like any other change.", "", "## Changes", ""]
    for c in cands:
        lines.append(f"### {c.id}: {c.title}")
        lines.append(f"- Severity: {c.severity} | Confidence: {c.confidence} | Type: {'dependency' if c.kind == 'dependency' else 'source/configuration'}")
        if c.kind == "dependency":
            ids = [e["id"] for e in c.evidence if e.get("id")]
            lines.append(f"- Advisories addressed: {', '.join(ids[:20]) or 'none recorded'}" + (" ..." if len(ids) > 20 else ""))
            for ch in c.changes[:10]:
                lines.append(f"- `{ch['package']}` {ch.get('from') or '?'} -> {ch['to']} ({ch.get('kind', 'bump')}) in `{c.patch_path}`")
        else:
            ev = c.evidence[0]
            lines.append(f"- Non-CVE evidence: `{ev.get('id')}` from {ev.get('engine')} at `{ev.get('file')}:{ev.get('line')}`: `{(ev.get('snippet') or '').strip()[:160]}`")
        lines.append(f"- Rationale: {c.rationale}")
        lines.append(f"- Compatibility: {c.compatibility or 'not assessed'}")
        lines.append("")
    lines += ["## Modified files", ""] + [f"- `{p}`" for p in run.files_changed]
    for e in run.lockfiles:
        lines.append(f"- Lockfile {', '.join(e['lockfiles'])}: {e['status'].replace('_', ' ')}. {e['detail']}".rstrip())
    fixed_cve = "not measured" if r.get("fixed_cve") is None else f"{r.get('fixed_cve')} of {r.get('targeted_cve')}"
    new_hc = "not measured" if r.get("new_high_critical") is None else r.get("new_high_critical")
    lines += ["", "## Validation (actual results)", "",
              f"- Validation status: `{run.validation_status}`",
              f"- Tests: `{run.tests_status}` ({run.tests_detail})",
              f"- Rescan of the changed tree: advisories fixed {fixed_cve}; new high/critical advisories: {new_hc}; "
              f"non-CVE findings fixed {r.get('fixed_non_cve', 'n/a')} of {r.get('targeted_non_cve', 0)}; new non-CVE findings: {r.get('new_non_cve', 'n/a')}"]
    if r.get("error"):
        lines.append(f"- Rescan error: {r['error']}")
    lines.append("- Compatibility notes: " + ("; ".join(run.compat_warnings[:10]) or "none"))
    remaining = r.get("remaining_cve") or []
    lines += ["", "## Remaining risks", "",
              f"- Advisories still present after this change: {', '.join(remaining[:20])}" if remaining else
              ("- No targeted advisory remained in the rescan." if r.get("advisories_checked") else "- Advisories were not re-checked (offline or unavailable)."),
              "- Findings that were not approved, or that have only manual recommendations, are not addressed here.",
              "", "## References", "", f"- StackParity scan `{repo.get('scan_id')}` of commit `{(repo.get('commit_sha') or '')[:12]}`",
              f"- Remediation IDs: {', '.join(c.id for c in cands)}"]
    message = f"fix(security): {title[:1].lower() + title[1:]}\n\nApproved StackParity remediations: {', '.join(c.id for c in cands)}\nScan: {repo.get('scan_id')}"
    if cves:
        message += "\nAdvisories: " + ", ".join(cves[:30])
    return message, title, "\n".join(lines)
