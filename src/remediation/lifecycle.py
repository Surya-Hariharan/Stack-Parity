"""Authoritative remediation lifecycle shared by the CLI and the dashboard.

One place decides what a remediation candidate is, what its exact change is, and which review state it is in:

* ``candidates`` turns a persisted scan into reviewable candidates: dependency upgrades/pins from the planner and line-level
  source/configuration fixes for non-CVE findings, each with evidence, the exact diff and the alternatives available. Diffs are
  recomputed against the files as they are now, so a reviewer always sees the change that would really be made.
* ``decide`` and ``transition`` persist states against the scan ID, remediation ID, repository revision and patch content.
* ``status`` re-checks that binding: if the files or the patch changed after a decision, the approval is invalidated and the
  candidate returns to review.
* ``materialize`` builds the combined file contents for a set of approved candidates. It never writes to disk.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from remediation import code_fixes, patchers

STATES = ("proposed", "pending_review", "approved", "rejected", "skipped", "applied_in_isolation",
          "validation_passed", "validation_failed", "ready_for_pr", "pr_created")
DECISIONS = ("approved", "rejected", "skipped", "pending_review")
# states whose meaning depends on the exact patch and files: invalidated when either changes
BOUND = ("approved", "applied_in_isolation", "validation_passed", "validation_failed", "ready_for_pr")
APPLICABLE = ("approved", "applied_in_isolation", "validation_passed", "ready_for_pr")
LOCK_SECONDS = 900
_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

SCHEMA = """
CREATE TABLE IF NOT EXISTS remediation_state (
    scan_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    repo_url TEXT NOT NULL,
    state TEXT NOT NULL,
    choice TEXT,
    patch_sha TEXT,
    revision TEXT,
    actor TEXT,
    reason TEXT,
    updated_at TEXT NOT NULL,
    detail TEXT,
    busy_until REAL,
    PRIMARY KEY (scan_id, item_id)
);
"""


class LifecycleError(RuntimeError):
    pass


@dataclass
class Candidate:
    id: str
    kind: str                                   # dependency | code
    title: str
    severity: str
    confidence: str
    finding_ids: list[str]
    evidence: list[dict]
    targets: list[dict]                         # [{path, line}]
    rationale: str
    compatibility: str
    recommendation: str = ""
    alternatives: list[dict] = field(default_factory=list)   # [{key, title, risk, patch: bool}]
    choice: Optional[str] = None
    diff: str = ""
    manual: bool = False                        # True: no safe automatic change; recommendation only
    stale_reason: str = ""                      # why the stored patch could not be recomputed
    lock_note: str = ""
    ecosystem: str = ""
    changes: list[dict] = field(default_factory=list)
    patch_path: str = ""
    line_text: str = ""

    @property
    def patch_sha(self) -> str:
        return hashlib.sha256(self.diff.encode("utf-8")).hexdigest() if self.diff else ""

    def to_dict(self) -> dict:
        return {**asdict(self), "patch_sha": self.patch_sha}


# ---------------------------------------------------------------------------------------------------------------- file access
def read_file(root: Path, rel: str, max_bytes: int = 2_000_000) -> Optional[str]:
    """Read ``rel`` confined to ``root`` with line endings preserved; None for symlinks, escapes, binary or oversize files."""
    try:
        root_r = root.resolve()
        p = root / rel
        if p.is_symlink():
            return None
        p = p.resolve()
        p.relative_to(root_r)
        if not p.is_file() or p.stat().st_size > max_bytes:
            return None
        return p.read_bytes().decode("utf-8")
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def safe_target(root: Path, rel: str) -> Path:
    """Resolve a repository-relative path for writing; refuses absolute paths, traversal and symlinks."""
    if not rel or Path(rel).is_absolute() or ".." in Path(rel).parts or rel.startswith(("/", "\\")):
        raise LifecycleError(f"Refusing unsafe path: {rel!r}")
    p = root / rel
    if p.is_symlink():
        raise LifecycleError(f"Refusing to write through a symlink: {rel}")
    resolved = p.resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError as exc:
        raise LifecycleError(f"Path escapes the repository: {rel}") from exc
    return resolved


def git_head(root: Optional[Path]) -> str:
    if not root:
        return "unavailable"
    from core.git_manager import run_git
    try:
        p = run_git(["rev-parse", "HEAD"], cwd=root, timeout=15, check=False)
        return p.stdout.strip() if p.returncode == 0 else "unversioned"
    except Exception:
        return "unversioned"


def revision(root: Optional[Path], paths: list[str]) -> str:
    """Digest of HEAD plus the current bytes of every file a change touches."""
    parts = {"head": git_head(root)}
    for rel in sorted(set(paths)):
        text = read_file(root, rel) if root else None
        parts[rel] = hashlib.sha256(text.encode("utf-8")).hexdigest() if text is not None else "missing"
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def repo_root_of(scan: dict) -> Optional[Path]:
    repo = scan.get("repo") or {}
    if repo.get("source") not in (None, "local"):
        return None
    for cand in (repo.get("local_path"), repo.get("repo_dir"), repo.get("path")):
        if cand and Path(cand).is_dir():
            return Path(cand).resolve()
    return None


def _lock_hint(root: Optional[Path], manifest: str) -> str:
    if not root:
        return ""
    d = (root / manifest).parent
    return " ".join(n for n in ("yarn.lock", "pnpm-lock.yaml", "package-lock.json") if (d / n).exists())


# ---------------------------------------------------------------------------------------------------------------- candidates
def _severity(values: list[str]) -> str:
    best = max((_SEV_RANK.get(str(v).upper(), 0) for v in values), default=0)
    return next((k for k, r in _SEV_RANK.items() if r == best), "UNKNOWN")


def _dependency_candidate(scan: dict, item: dict, root: Optional[Path]) -> Candidate:
    vulns = {v.get("finding_id"): v for v in scan.get("vulnerabilities") or []}
    findings = [vulns[f] for f in item.get("finding_ids") or [] if f in vulns]
    evidence = [{"id": v.get("primary_id"), "aliases": [a for a in v.get("aliases") or [] if a != v.get("primary_id")][:4],
                 "package": v.get("package_name"), "installed": v.get("installed_version"),
                 "fixed": (v.get("fixed_versions") or [None])[0], "severity": v.get("severity"),
                 "summary": (v.get("summary") or "")[:240], "kev": bool(v.get("kev")),
                 "reachability": (v.get("reachability") or {}).get("status"), "path": v.get("dependency_path") or v.get("path"),
                 "url": (v.get("references") or [None])[0] if isinstance(v.get("references"), list) else None}
                for v in findings]
    compat = item.get("compatibility") or {}
    cand = Candidate(
        id=str(item.get("id")), kind="dependency", title=item.get("title") or f"Remediate {item.get('source_package')}",
        severity=_severity([v.get("severity") for v in findings]), confidence=str(item.get("confidence") or "unknown"),
        finding_ids=list(item.get("finding_ids") or []), evidence=evidence, targets=[], rationale=item.get("rationale") or "",
        compatibility=(f"{compat.get('semver_change')} version change, breaking-change risk {compat.get('breaking_risk')}. {compat.get('note', '')}".strip()
                       if compat else "No compatibility assessment recorded."),
        recommendation="", lock_note=item.get("lock_note") or "", ecosystem=item.get("ecosystem") or "",
        changes=list(item.get("changes") or []),
        alternatives=[{"key": f"alt-{i}", "title": f"{a.get('action')}: {a.get('note')}", "risk": "", "patch": False}
                      for i, a in enumerate(item.get("alternatives") or [])],
    )
    patch = item.get("patch") or {}
    if not patch or not cand.changes:
        cand.manual = True
        cand.recommendation = item.get("rationale") or "No safe automatic change was found."
        return cand
    cand.patch_path = patch.get("path") or ""
    cand.targets = [{"path": cand.patch_path, "line": None}]
    if root is None:  # remote scan: the stored diff can be shown, never applied
        cand.diff = patch.get("diff") or ""
        cand.stale_reason = "The scanned repository is not available locally, so the change cannot be applied from here."
        return cand
    files = _apply_dependency({}, root, cand)
    if files is None:
        cand.manual = True
        cand.stale_reason = f"{cand.patch_path} no longer contains the dependency as scanned; rescan the repository."
        cand.recommendation = item.get("rationale") or ""
        return cand
    original = read_file(root, cand.patch_path) or ""
    cand.diff = patchers.unified_diff(cand.patch_path, original, files[cand.patch_path])
    return cand


def _apply_dependency(texts: dict, root: Path, cand: Candidate) -> Optional[dict]:
    path = cand.patch_path
    cur = texts.get(path)
    if cur is None:
        cur = read_file(root, path)
    if cur is None:
        return None
    hint = _lock_hint(root, path)
    for ch in cand.changes:
        res = patchers.patch_for(cand.ecosystem, path, cur, ch["package"], ch["to"], ch.get("kind") or "bump", hint)
        if not res:
            return None
        cur = res["new_text"]
    return {**texts, path: cur}


def _code_candidates(scan: dict, root: Optional[Path], choices: dict[str, str]) -> list[Candidate]:
    from reporting.view import non_cve_findings
    out = []
    for f in non_cve_findings(scan):
        path, line = f.get("file"), f.get("line")
        cid = "FIX-" + hashlib.sha1(f"{f['uid']}|{path}|{line}".encode()).hexdigest()[:8].upper()
        evidence = [{"id": f.get("rule_id") or f["finding_id"], "engine": f.get("engine"), "file": path, "line": line,
                     "snippet": f.get("snippet"), "classification": f.get("classification"), "description": f.get("description")}]
        cand = Candidate(id=cid, kind="code", title=f.get("title") or "Non-CVE finding", severity=f.get("severity") or "UNKNOWN",
                         confidence=str(f.get("confidence") or "unknown"), finding_ids=[f["finding_id"]], evidence=evidence,
                         targets=[{"path": path, "line": line}] if path else [], rationale=f.get("description") or f.get("title") or "",
                         compatibility="", recommendation=f.get("recommendation") or "Review the finding manually.", manual=True)
        text = read_file(root, path) if root and path else None
        if text is not None and not (isinstance(line, int) and line > 0):
            line = code_fixes.locate(path, text, f.get("title") or "")
            if line:
                cand.targets = [{"path": path, "line": line}]
                evidence[0]["line"] = line
        fixes = code_fixes.propose(path, text, line) if text is not None and line else []
        if fixes:
            cand.line_text = text.splitlines(keepends=True)[line - 1]
            evidence[0]["snippet"] = evidence[0].get("snippet") or cand.line_text.strip()
            cand.alternatives = [{"key": r.key, "title": r.title, "risk": r.risk, "patch": True} for r, _ in fixes]
            chosen = next(((r, t) for r, t in fixes if r.key == choices.get(cid)), fixes[0])
            rule, new_text = chosen
            cand.manual = False
            cand.choice = rule.key
            cand.title = f"{rule.title} ({path}:{line})"
            cand.rationale = f"{rule.rationale} Finding: {f.get('title')}."
            cand.compatibility = rule.risk
            cand.confidence = rule.confidence
            cand.diff = patchers.unified_diff(path, text, new_text)
        out.append(cand)
    return out


def candidates(scan: dict, choices: Optional[dict[str, str]] = None, include_manual: bool = True) -> list[Candidate]:
    root = repo_root_of(scan)
    items = (scan.get("remediation") or {}).get("items") or []
    cands = [_dependency_candidate(scan, item, root) for item in items]
    cands += _code_candidates(scan, root, choices or {})
    if not include_manual:
        cands = [c for c in cands if not c.manual]
    cands.sort(key=lambda c: (c.manual, -_SEV_RANK.get(c.severity, 0), c.id))
    return cands


# ---------------------------------------------------------------------------------------------------------------- persistence
def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ensure_schema(db) -> None:
    with db.connect() as c:
        c.executescript(SCHEMA)


def records(db, scan_id: str) -> dict[str, dict]:
    ensure_schema(db)
    with db.connect() as c:
        rows = c.execute("SELECT * FROM remediation_state WHERE scan_id=?", (scan_id,)).fetchall()
    return {r["item_id"]: {**dict(r), "detail": json.loads(r["detail"] or "{}")} for r in rows}


def choices_of(db, scan_id: str) -> dict[str, str]:
    return {k: v["choice"] for k, v in records(db, scan_id).items() if v.get("choice")}


def _write(db, scan: dict, cand: Candidate, state: str, actor: str, reason: str, detail: Optional[dict] = None, binding: bool = True) -> None:
    root = repo_root_of(scan)
    rev = revision(root, [t["path"] for t in cand.targets if t.get("path")]) if binding else None
    repo_url = (scan.get("repo") or {}).get("url") or ""
    with db.connect() as c:
        prev = c.execute("SELECT detail FROM remediation_state WHERE scan_id=? AND item_id=?", (scan["repo"]["scan_id"], cand.id)).fetchone()
        merged = {**(json.loads(prev["detail"] or "{}") if prev else {}), **(detail or {})}
        history = merged.get("history") or []
        history.append({"at": _now(), "state": state, "actor": actor, "reason": reason})
        merged["history"] = history[-50:]
        c.execute("INSERT INTO remediation_state(scan_id,item_id,repo_url,state,choice,patch_sha,revision,actor,reason,updated_at,detail,busy_until)"
                  " VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL) ON CONFLICT(scan_id,item_id) DO UPDATE SET state=excluded.state, choice=excluded.choice,"
                  " patch_sha=COALESCE(excluded.patch_sha, remediation_state.patch_sha), revision=COALESCE(excluded.revision, remediation_state.revision),"
                  " actor=excluded.actor, reason=excluded.reason, updated_at=excluded.updated_at, detail=excluded.detail",
                  (scan["repo"]["scan_id"], cand.id, repo_url, state, cand.choice, cand.patch_sha if binding else None, rev, actor, reason, _now(),
                   json.dumps(merged, default=str)))
    from storage.memory import Memory
    Memory(db).audit(repo_url, actor, f"remediation_{state}", f"{cand.id}: {cand.title}"[:300], reason[:1000])


def status(db, scan: dict, cand: Candidate, rec: Optional[dict] = None) -> dict:
    """Current state of ``cand``; invalidates (and persists the invalidation of) approvals whose patch or files changed."""
    if rec is None:
        rec = records(db, scan["repo"]["scan_id"]).get(cand.id)
    if not rec:
        return {"state": "proposed", "stale": False, "reason": "", "actor": None, "updated_at": None, "detail": {}}
    out = {"state": rec["state"], "stale": False, "reason": rec.get("reason") or "", "actor": rec.get("actor"),
           "updated_at": rec.get("updated_at"), "detail": rec.get("detail") or {}}
    if rec["state"] in BOUND:
        why = ""
        if not cand.diff or cand.manual:
            why = "the change can no longer be generated from the current files"
        elif rec.get("patch_sha") != cand.patch_sha:
            why = "the proposed patch changed after the decision"
        elif rec.get("revision") != revision(repo_root_of(scan), [t["path"] for t in cand.targets if t.get("path")]):
            why = "the repository revision or an affected file changed after the decision"
        if why:
            reason = f"Approval invalidated: {why}. Review it again."
            _write(db, scan, cand, "pending_review", "stackparity", reason, binding=False)
            out.update(state="pending_review", stale=True, reason=reason)
    return out


def decide(db, scan: dict, cand: Candidate, decision: str, actor: str, reason: str = "", choice: Optional[str] = None) -> dict:
    if decision not in DECISIONS:
        raise LifecycleError(f"Decision must be one of: {', '.join(DECISIONS)}")
    current = status(db, scan, cand)
    if current["state"] == "pr_created":
        raise LifecycleError(f"{cand.id} already has a pull request; it cannot be decided again.")
    if choice and choice != cand.choice:
        if not any(a["key"] == choice and a.get("patch") for a in cand.alternatives):
            raise LifecycleError(f"{cand.id} has no alternative named {choice!r}")
        cand = _rechoose(scan, cand, choice)
    if decision == "approved":
        if cand.manual or not cand.diff:
            raise LifecycleError(f"{cand.id} has no automatic change to approve; it is a manual recommendation.")
        if cand.stale_reason:
            raise LifecycleError(cand.stale_reason)
    _write(db, scan, cand, decision, actor, reason or f"{decision.replace('_', ' ')} after reviewing the diff")
    return status(db, scan, cand)


def _rechoose(scan: dict, cand: Candidate, choice: str) -> Candidate:
    fresh = next(c for c in _code_candidates(scan, repo_root_of(scan), {cand.id: choice}) if c.id == cand.id)
    return fresh


def transition(db, scan: dict, cand: Candidate, state: str, actor: str, reason: str, detail: Optional[dict] = None) -> None:
    if state not in STATES:
        raise LifecycleError(f"Unknown state {state}")
    _write(db, scan, cand, state, actor, reason, detail)


def acquire(db, scan_id: str, ids: list[str]) -> bool:
    """Mark ``ids`` busy so a concurrent CLI or dashboard run cannot execute or publish them twice."""
    now = time.time()
    with db.connect() as c:
        busy = c.execute(f"SELECT COUNT(*) FROM remediation_state WHERE scan_id=? AND item_id IN ({','.join('?' * len(ids))}) AND busy_until > ?",
                         (scan_id, *ids, now)).fetchone()[0]
        if busy:
            return False
        c.execute(f"UPDATE remediation_state SET busy_until=? WHERE scan_id=? AND item_id IN ({','.join('?' * len(ids))})", (now + LOCK_SECONDS, scan_id, *ids))
    return True


def release(db, scan_id: str, ids: list[str]) -> None:
    with db.connect() as c:
        c.execute(f"UPDATE remediation_state SET busy_until=NULL WHERE scan_id=? AND item_id IN ({','.join('?' * len(ids))})", (scan_id, *ids))


def overview(db, scan: dict) -> list[dict]:
    """Candidates with their evaluated state, for the dashboard and JSON output."""
    recs = records(db, scan["repo"]["scan_id"])
    out = []
    for cand in candidates(scan, {k: v["choice"] for k, v in recs.items() if v.get("choice")}):
        out.append({**cand.to_dict(), "status": status(db, scan, cand, recs.get(cand.id))})
    return out


def approved(db, scan: dict) -> list[Candidate]:
    recs = records(db, scan["repo"]["scan_id"])
    out = []
    for cand in candidates(scan, {k: v["choice"] for k, v in recs.items() if v.get("choice")}, include_manual=False):
        if status(db, scan, cand, recs.get(cand.id))["state"] in APPLICABLE:
            out.append(cand)
    return out


# ---------------------------------------------------------------------------------------------------------------- materialize
def materialize(root: Path, cands: list[Candidate]) -> tuple[dict[str, str], dict[str, str]]:
    """Combined new contents for ``cands`` applied in order. Returns (files, originals). Raises when two changes conflict."""
    texts: dict[str, str] = {}
    originals: dict[str, str] = {}
    for cand in cands:
        for t in cand.targets:
            p = t.get("path")
            if p and p not in originals:
                text = read_file(root, p)
                if text is None:
                    raise LifecycleError(f"{p} cannot be read safely")
                originals[p] = text
        if cand.kind == "dependency":
            res = _apply_dependency(texts, root, cand)
            if res is None:
                raise LifecycleError(f"{cand.id} cannot be applied on top of the other approved changes")
            texts = res
        else:
            path, line = cand.targets[0]["path"], cand.targets[0]["line"]
            cur = texts.get(path, originals[path])
            lines = cur.splitlines(keepends=True)
            # an earlier fix in the same file may have inserted an import: locate the reported line by its content
            near = [i for i, l in enumerate(lines) if l == cand.line_text]
            if not near:
                raise LifecycleError(f"{cand.id}: {path}:{line} changed; review it again")
            idx = min(near, key=lambda i: abs(i - (line - 1)))
            fixes = code_fixes.propose(path, cur, idx + 1, only=cand.choice)
            if not fixes:
                raise LifecycleError(f"{cand.id} cannot be applied on top of the other approved changes")
            texts[path] = fixes[0][1]
    return texts, originals


def combined_diff(files: dict[str, str], originals: dict[str, str]) -> str:
    return "".join(patchers.unified_diff(p, originals[p], files[p]) for p in sorted(files) if files[p] != originals.get(p))


# ---------------------------------------------------------------------------------------------------------------- execution
def validate_approved(db, scan: dict, actor: str, *, run_tests: bool = False, lockfiles: bool = False, publish=None,
                      base: Optional[str] = None) -> tuple[Any, Optional[tuple[dict, dict]], Optional[str]]:
    """Validate (and optionally publish) the approved changes in an isolated worktree; record every state transition.

    Returns (IsolatedRun or None, (files, originals) or None, error message or None). Shared by the CLI and the dashboard.
    """
    from remediation.worktree_pr import run_isolated
    root = repo_root_of(scan)
    chosen = approved(db, scan)
    if not chosen:
        return None, None, "No approved changes. Review and approve candidates first."
    if root is None:
        return None, None, "The scanned repository is not available locally; changes cannot be validated from here."
    ids = [c.id for c in chosen]
    if not acquire(db, scan["repo"]["scan_id"], ids):
        return None, None, "Another StackParity session is already applying or publishing these changes."
    try:
        try:
            files, originals = materialize(root, chosen)
        except LifecycleError as exc:
            return None, None, str(exc)
        run = run_isolated(root, scan, chosen, files, run_tests=run_tests, regenerate_locks=lockfiles, publish=publish, base_branch=base)
        validation = {"status": run.validation_status, "tests": run.tests_status, "tests_detail": run.tests_detail, "rescan": run.rescan,
                      "lockfiles": run.lockfiles, "error": run.error, "branch": run.branch, "pr_url": run.pr_url, "at": _now()}
        for cand in chosen:
            if not run.patch_applied:
                continue
            transition(db, scan, cand, "applied_in_isolation", actor, "Applied in an isolated worktree", {"validation": validation})
            if run.validation_status == "failed":
                transition(db, scan, cand, "validation_failed", actor, run.error or "Validation failed", {"validation": validation})
                continue
            if run.validation_status == "validated":
                transition(db, scan, cand, "validation_passed", actor, "Tests passed and the rescan confirmed the fix", {"validation": validation})
            transition(db, scan, cand, "ready_for_pr", actor, f"Validation {run.validation_status}", {"validation": validation})
            if run.published and run.pr_url:
                transition(db, scan, cand, "pr_created", actor, f"Pull request {run.pr_url}", {"pr_url": run.pr_url, "branch": run.branch})
        db.save_remediation_run(scan["repo"]["scan_id"], ",".join(ids), {"status": run.validation_status, "tests": run.tests_status,
                                                                         "error": run.error, "pr_url": run.pr_url, "items": ids})
        return run, (files, originals), None
    finally:
        release(db, scan["repo"]["scan_id"], ids)
