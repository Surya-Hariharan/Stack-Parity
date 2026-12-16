"""Isolated Git worktree remediation, validation, rescanning, and GitHub PR workflow.

Guarantees:
1. Never modifies the user's active working directory (uses ``git worktree add``).
2. Runs compatibility checks, lockfile regeneration through the ecosystem adapters, restricted tests (when available and
   authorized) and a full rescan, all under the scan's execution policy (``core.netpolicy``).
3. Never claims a fix is validated if tests were skipped, unavailable or failed, or a lockfile could not be made consistent.
4. Never pushes branches or opens PRs without explicit authorization, never force-pushes, and reuses the branch or PR of an
   earlier attempt for the same changes instead of duplicating it.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from core.git_manager import GitError, SAFE_CONFIG, run_git
from core.safe_env import scrubbed_env


def _identity(c) -> str:
    """What a change *is*, independent of the scan that proposed it. Dependency proposals are numbered per scan (REM-NNN), so
    their id must not be part of it: a later scan of the same commit would otherwise open a duplicate pull request."""
    if getattr(c, "kind", None) == "dependency":
        changes = sorted((str(ch.get("package")), str(ch.get("to"))) for ch in (getattr(c, "changes", None) or []))
        return f"{getattr(c, 'patch_path', '')}|{changes}:{c.patch_sha}"
    return f"{c.id}:{c.patch_sha}"


def _branch_name(cands: list) -> str:
    """Deterministic for one set of approved changes, so a retry (or a rescan) finds the branch and PR of an earlier attempt."""
    digest = hashlib.sha256("\n".join(sorted(_identity(c) for c in cands)).encode()).hexdigest()[:8]
    single = cands[0] if len(cands) == 1 and getattr(cands[0], "changes", None) else None
    pkg, ver = (single.changes[0]["package"], single.changes[0]["to"]) if single else ("security", f"{len(cands)}-changes")
    clean = lambda s: re.sub(r"[^a-zA-Z0-9._-]", "-", str(s)).strip("-.")[:40] or "x"  # noqa: E731
    return f"stackparity/fix-{clean(pkg)}-{clean(ver)}-{digest}"


def _remote_git(args: list[str], cwd: Path, timeout: int = 120) -> subprocess.CompletedProcess:
    """git against the user's own remote with their credential helper / SSH agent; hooks and prompts disabled."""
    hooks = "core.hooksPath=NUL" if os.name == "nt" else "core.hooksPath=/dev/null"
    try:
        return subprocess.run(["git", "-c", hooks, *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}, shell=False)
    except subprocess.TimeoutExpired as exc:
        raise GitError(f"git {args[0]} timed out after {timeout}s") from exc


def _push_branch(worktree: Path, branch: str, remote: str = "origin") -> None:
    """Push the authorized branch (never forced). ``remote`` is a remote name or a fork URL (no config is written for it)."""
    proc = _remote_git(["push", remote, f"refs/heads/{branch}:refs/heads/{branch}"], worktree)
    if proc.returncode != 0:
        err = proc.stderr.strip()[:500]
        hint = ""
        if any(s in err.lower() for s in ("authentication", "could not read username", "permission denied", "403", "terminal prompts disabled")):
            hint = " Git has no credentials for github.com over HTTPS: run 'gh auth setup-git' once, then retry."
        raise GitError(f"git push failed: {err}{hint}")


@dataclass
class PushTarget:
    """Where the branch goes and where the PR is opened. ``fork`` is set when the user cannot push to the repository."""
    remote: str = "origin"
    upstream: Optional[str] = None      # owner/name of the repository the PR targets
    head_owner: Optional[str] = None    # owner of the pushed branch when it lives on a fork
    fork: bool = False


def push_target(cwd: Path) -> PushTarget:
    """The user's push permission on origin decides: push there, or to their fork (created if needed) with a cross-repo PR."""
    try:
        p = _gh(["repo", "view", "--json", "nameWithOwner,viewerPermission"], cwd, timeout=60)
        info = json.loads(p.stdout or "{}") if p.returncode == 0 else {}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        info = {}
    upstream = info.get("nameWithOwner")
    if not upstream or info.get("viewerPermission") in ("ADMIN", "MAINTAIN", "WRITE"):
        return PushTarget(upstream=upstream)
    login = _gh(["api", "user", "--jq", ".login"], cwd, timeout=60)
    user = (login.stdout or "").strip() if login.returncode == 0 else ""
    if not user:
        raise GitError("You cannot push to " + upstream + " and the GitHub login could not be read to use a fork: run 'gh auth status'.")
    forked = _gh(["repo", "fork", upstream, "--clone=false", "--remote=false"], cwd, timeout=120)
    name = upstream.split("/", 1)[1]
    check = _gh(["repo", "view", f"{user}/{name}", "--json", "nameWithOwner,parent"], cwd, timeout=60)
    try:
        fork_info = json.loads(check.stdout or "{}") if check.returncode == 0 else {}
    except ValueError:
        fork_info = {}
    parent = fork_info.get("parent") or {}
    parent_name = f"{(parent.get('owner') or {}).get('login')}/{parent.get('name')}" if parent else ""
    if parent_name.lower() != upstream.lower():
        raise GitError(f"You cannot push to {upstream}, and no fork {user}/{name} of it is available"
                       + (f" ({(forked.stderr or forked.stdout).strip()[:200]})" if forked.returncode != 0 else "")
                       + ". Fork it on GitHub (or ask for write access) and retry.")
    return PushTarget(remote=f"https://github.com/{user}/{name}.git", upstream=upstream, head_owner=user, fork=True)


def _gh(args: list[str], cwd: Path, timeout: int = 90) -> subprocess.CompletedProcess:
    return subprocess.run([gh_executable() or "gh", *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=timeout, shell=False)


def _branch_family(branch: str) -> str:
    """``stackparity/fix-<pkg>-<version>-`` of a single-package branch: an open PR in this family already proposes the same bump."""
    return branch.rsplit("-", 1)[0] + "-" if branch.startswith("stackparity/fix-") else branch


def remote_state(worktree: Path, branch: str, remote: str = "origin", upstream: Optional[str] = None) -> dict:
    """What already exists on the remote for ``branch``: {branch_sha, tree, pr_url, pr_state, family_pr}. Read-only.

    ``family_pr`` is an open PR for the same package and target version under another digest (e.g. a lockfile regenerated
    differently on another day): opening a second one would only duplicate it."""
    out: dict = {"branch_sha": None, "tree": None, "pr_url": None, "pr_state": None, "family_pr": None}
    ls = _remote_git(["ls-remote", "--heads", remote, f"refs/heads/{branch}"], worktree, timeout=60)
    if ls.returncode != 0:
        raise GitError(f"git ls-remote failed: {ls.stderr.strip()[:300]}")
    if ls.stdout.strip():
        out["branch_sha"] = ls.stdout.split()[0]
        fetched = _remote_git(["fetch", "--no-tags", "--depth=1", remote, f"refs/heads/{branch}"], worktree, timeout=120)
        if fetched.returncode == 0:
            out["tree"] = run_git(["rev-parse", "FETCH_HEAD^{tree}"], cwd=worktree, check=False).stdout.strip() or None
    repo_args = ["--repo", upstream] if upstream else []
    try:
        p = _gh(["pr", "list", *repo_args, "--head", branch, "--state", "all", "--json", "url,state", "--limit", "5"], worktree, timeout=60)
        prs = json.loads(p.stdout or "[]") if p.returncode == 0 else []
    except (OSError, ValueError, subprocess.TimeoutExpired):
        prs = []
    if prs:
        best = next((x for x in prs if x.get("state") == "OPEN"), prs[0])
        out["pr_url"], out["pr_state"] = best.get("url"), best.get("state")
    family = _branch_family(branch)
    if not out["pr_url"] and family != branch:
        try:
            p = _gh(["pr", "list", *repo_args, "--state", "open", "--json", "url,headRefName", "--limit", "100"], worktree, timeout=60)
            open_prs = json.loads(p.stdout or "[]") if p.returncode == 0 else []
        except (OSError, ValueError, subprocess.TimeoutExpired):
            open_prs = []
        out["family_pr"] = next((x.get("url") for x in open_prs if str(x.get("headRefName") or "").startswith(family)), None)
    return out


@dataclass
class IsolatedRun:
    item_ids: list[str]
    branch: str = ""
    files_changed: list[str] = field(default_factory=list)
    diff: str = ""
    patch_applied: bool = False
    compat_warnings: list[str] = field(default_factory=list)
    lockfiles: list[dict] = field(default_factory=list)          # adapters.regenerate entries, plus the candidate id
    generated: dict = field(default_factory=dict)                # rel path -> regenerated lockfile text (not part of the reviewed diff)
    generated_originals: dict = field(default_factory=dict)      # rel path -> the user's current text of those lockfiles
    lock_consistent: bool = True                                 # False: a lockfile next to a changed manifest was not regenerated and verified
    policy: dict = field(default_factory=dict)                   # execution policy the run used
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
    reused_pr: bool = False
    pushed: bool = False
    push_remote: str = ""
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


def _regenerate_lockfiles(wt_path: Path, cands: list, enabled: bool, allow_build_code: bool = False) -> list[dict]:
    """Regenerate and verify the lockfiles next to every changed manifest through the ecosystem adapters."""
    from remediation import adapters
    out: list[dict] = []
    seen: set[str] = set()
    for cand in cands:
        if cand.kind != "dependency" or not cand.patch_path:
            continue
        change = (cand.changes or [{}])[0]
        for e in adapters.regenerate(wt_path, cand.patch_path, cand.ecosystem, change, enabled=enabled, allow_build_code=allow_build_code):
            if e["lockfile"] in seen:
                continue
            seen.add(e["lockfile"])
            out.append({**e, "item": cand.id})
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
        # The comparison only needs advisory ids, so NVD (CVSS enrichment, rate-limited) is skipped; KEV is cheap and cached.
        # Look-ups go through the main cache, so validating one change does not repeat a cold scan's OSV/registry requests.
        return scan_local_directory(wt_path, options=ScanOptions(
            url=str(wt_path), offline=offline, use_nvd=False,
            use_kev=(sources.get("CISA KEV") or {}).get("state") not in (None, "disabled"), registry_checks=False,
            metadata_registry=bool(baseline.get("registry_resolution")), investigate=False, remediate=False, sbom_scanner="auto"),
            settings=trial, db=Database(trial.db_path), cache_db=Database(s.db_path))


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
                 rescan: bool = True, publish=None, base_branch: Optional[str] = None, policy=None, allow_build_code: bool = False) -> IsolatedRun:
    """Apply exactly ``files`` (the materialized approved changes) in a temporary worktree, validate, and optionally publish.

    ``policy`` is the execution policy (default: the one the scan ran under). ``publish`` is a callable receiving the finished
    IsolatedRun (diff, commit message, PR text) and returning True only when the user authorized pushing the branch and
    opening the pull request. The user's checkout is never modified here, and no StackParity branch is left behind locally.
    """
    from core import netpolicy
    pol = policy or netpolicy.for_scan(scan)
    with netpolicy.use(pol):
        return _run_isolated(repo_root, scan, cands, files, run_tests=run_tests, regenerate_locks=regenerate_locks, rescan=rescan,
                             publish=publish, base_branch=base_branch, pol=pol, allow_build_code=allow_build_code)


def _run_isolated(repo_root: Path, scan: dict, cands: list, files: dict[str, str], *, run_tests: bool, regenerate_locks: bool,
                  rescan: bool, publish, base_branch: Optional[str], pol, allow_build_code: bool) -> IsolatedRun:
    from config.settings import get_settings
    from remediation.compat import static_compat
    from remediation.lifecycle import read_file, safe_target
    s = get_settings()
    run = IsolatedRun(item_ids=[c.id for c in cands], policy=pol.to_dict())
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
    run.branch = _branch_name(cands)
    if run_git(["rev-parse", "--verify", "--quiet", f"refs/heads/{run.branch}"], cwd=repo_root, check=False).returncode == 0:
        run.error = (f"A local branch named {run.branch} already exists. StackParity does not reuse or delete branches it did not create in this run; "
                     f"remove or rename it (git branch -m {run.branch} <new-name>) and retry.")
        return run
    wt_path = (Path(s.workspace_dir) / f"wt_{uuid.uuid4().hex[:10]}").resolve()
    created = False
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

        run.lockfiles = _regenerate_lockfiles(wt_path, cands, regenerate_locks, allow_build_code)
        run.lock_consistent = all(e["status"] == "regenerated" and e["consistent"] for e in run.lockfiles)
        regenerated = [e["lockfile"] for e in run.lockfiles if e["status"] == "regenerated" and (wt_path / e["lockfile"]).exists()]
        for rel in regenerated:
            text = read_file(wt_path, rel)
            if text is not None and text != read_file(repo_root, rel):
                run.generated[rel] = text
                run.generated_originals[rel] = read_file(repo_root, rel) or ""
        if run.generated:
            run_git(["add", "--", *run.generated.keys()], cwd=wt_path)
            run.files_changed = sorted(set(run.files_changed) | set(run.generated))

        if not run_tests:
            run.tests_status, run.tests_detail = "skipped", "Test execution was not authorized (pass --run-tests)."
        elif not pol.allows("package_manager"):
            run.tests_status, run.tests_detail = "unavailable", f"Installing the project's dependencies in a container needs network access; the execution policy is offline ({pol.origin})."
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
        if compat_failed or run.tests_status == "failed" or (r.get("new_high_critical") or 0) > 0 or r.get("new_non_cve") \
                or any(e["status"] == "failed" or (e["status"] == "regenerated" and not e["consistent"]) for e in run.lockfiles):
            run.validation_status = "failed"
        elif run.tests_status == "passed" and r.get("complete") and not r.get("remaining_cve") and r.get("fixed_non_cve", 0) == r.get("targeted_non_cve", 0) \
                and run.lock_consistent:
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
            # the user authorized publication; the execution policy must allow it too (an offline scan needs --online)
            pol.require("git_remote", "push the remediation branch")
            pol.require("pr_publish", "open the pull request")
            _publish(run, wt_path, base_branch)
        return run
    except GitError as exc:
        run.error = str(exc)
        return run
    except PermissionError as exc:      # netpolicy.NetworkDenied
        run.error = str(exc)
        return run
    finally:
        if created:
            run_git(["worktree", "remove", "--force", str(wt_path)], cwd=repo_root, timeout=30, check=False)
            shutil.rmtree(wt_path, ignore_errors=True)
            # Retention policy: the branch was created by this run and holds only its commit. Once pushed it lives on the remote
            # (deleted there only by the user or GitHub after merge); locally it is always removed, so nothing accumulates.
            run_git(["branch", "-D", run.branch], cwd=repo_root, timeout=30, check=False)


def _publish(run: IsolatedRun, wt_path: Path, base_branch: Optional[str]) -> None:
    """Push and open the PR, reusing what an earlier attempt for the same changes already created. Never force-pushes.

    Without push permission on origin the branch goes to the user's fork and the PR is opened across repositories."""
    if not base_branch:  # a managed checkout of a GitHub-URL scan targets the branch that was scanned
        from remediation.checkout import base_branch as scanned_branch
        base_branch = scanned_branch(wt_path)
    target = push_target(wt_path)
    run.push_remote = "fork " + target.remote if target.fork else "origin"
    existing = remote_state(wt_path, run.branch, target.remote, target.upstream)
    if existing["pr_url"] and existing["pr_state"] == "OPEN":
        run.pr_url, run.published, run.reused_pr = existing["pr_url"], True, True
        return
    if existing["pr_url"]:
        run.error = (f"A pull request for exactly these changes already exists ({str(existing['pr_state']).lower()}): {existing['pr_url']}. "
                     "Nothing was pushed; reopen it or change the approved set.")
        return
    if existing["family_pr"]:
        run.pr_url, run.published, run.reused_pr = existing["family_pr"], True, True
        return
    if existing["branch_sha"]:
        mine = run_git(["rev-parse", "HEAD^{tree}"], cwd=wt_path).stdout.strip()
        if existing["tree"] != mine:
            run.error = (f"{'Your fork' if target.fork else 'origin'} already has a branch {run.branch} with different content. StackParity never "
                         "force-pushes; delete that remote branch or approve a different set of changes.")
            return
        run.pushed = False  # identical content from an earlier attempt whose PR creation failed: reuse it
    else:
        _push_branch(wt_path, run.branch, target.remote)
        run.pushed = True
    body_file = wt_path.parent / f"{wt_path.name}-pr-body.md"
    body_file.write_text(run.pr_body, encoding="utf-8")
    head = f"{target.head_owner}:{run.branch}" if target.fork else run.branch
    cmd = ["pr", "create", "--title", run.pr_title, "--body-file", str(body_file), "--head", head]
    cmd += ["--repo", target.upstream] if target.upstream else []
    cmd += ["--base", base_branch] if base_branch else []
    try:
        proc = _gh(cmd, wt_path)
    finally:
        body_file.unlink(missing_ok=True)
    if proc.returncode != 0:
        run.error = (f"The branch {run.branch} is on {'your fork' if target.fork else 'origin'}, but gh pr create failed: "
                     f"{(proc.stderr or proc.stdout).strip()[:300]}. Run the same command again: the pushed branch is reused, nothing is duplicated.")
        return
    urls = re.findall(r"https://\S+/pull/\d+", proc.stdout)
    run.pr_url = urls[-1] if urls else None
    run.published = bool(run.pr_url)
    if not run.pr_url:
        run.error = "gh pr create returned no pull request URL: " + proc.stdout.strip()[:200]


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
        lines.append(f"- Lockfile `{e['lockfile']}` ({e['adapter']}): {e['status']}"
                     + (", verified consistent with the manifest" if e.get("consistent") else
                        f", **not consistent with the manifest**: run `{e['command']}`") + f". {e['detail']}".rstrip())
    if run.policy.get("mode") == "offline":
        lines.append(f"- Validation ran under an offline execution policy ({run.policy.get('origin')}); network-dependent checks are reported as unverified.")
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
