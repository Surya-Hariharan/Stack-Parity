"""Opt-in automatic remediation: approve the low-risk, verified dependency upgrades and open one pull request per package.

Nothing here runs unless the user asks for it (``stackparity scan --auto-pr``, ``stackparity pr --auto``, the dashboard's
Auto-PR action). It does not bypass the lifecycle: an auto-approval is an ordinary ``lifecycle.decide`` record (actor
``stackparity-auto-pr (<user>)``, the criteria as the reason, audited) bound to the scan, revision and patch, and each change
is then validated in its own isolated worktree before its pull request is opened. Anything that does not meet every criterion
stays in review for a human:

* a dependency **upgrade** (pins force versions outside the parent's declared range: opt in with ``auto_pr_allow_pins``);
* severity at or below ``auto_pr_max_severity`` (default high: Critical findings and P0 priority stay with a person);
* **every** version change is a patch or minor bump (``auto_pr_max_semver``), not only the first one;
* the static what-if proved it: verdict ``reduces_risk`` and nothing newly introduced;
* the patch applies to the manifest as scanned.
"""
from __future__ import annotations

from typing import Any, Optional

from remediation import lifecycle
from remediation.versions import change_kind

AUTO_ACTOR = "stackparity-auto-pr"
_SEV = {"INFORMATIONAL": 0, "UNKNOWN": 1, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_PRIO_SEV = {"P0": 4, "P1": 3}  # a P0 is treated as critical, a P1 as high; P2/P3 add nothing beyond the findings' own severity


def severity_ceiling(settings=None) -> int:
    return _SEV.get(str(_settings(settings).auto_pr_max_severity or "high").strip().upper(), 3)


def item_severity(scan: dict, item: dict) -> tuple[int, str]:
    """Worst severity (rank, label) of the findings an item fixes, raised by its priority (P0 = critical, P1 = high)."""
    ids = set(item.get("finding_ids") or [])
    rank = max([_SEV.get(str(v.get("severity") or "").upper(), 0) for v in scan.get("vulnerabilities") or [] if v.get("finding_id") in ids] or [0])
    rank = max(rank, _PRIO_SEV.get(str(item.get("priority") or ""), 0))
    return rank, {4: "Critical", 3: "High", 2: "Medium", 1: "Low", 0: "Low"}[rank]


def _settings(settings=None):
    from config.settings import get_settings
    return settings or get_settings()


def allowed_kinds(settings=None) -> set[str]:
    return {k.strip().lower() for k in str(_settings(settings).auto_pr_max_semver or "").split(",") if k.strip()}


def eligible(scan: dict, item: dict, cand: Optional[lifecycle.Candidate] = None, settings=None) -> tuple[bool, str]:
    """(True, criteria met) or (False, the first criterion that failed), for one planned remediation item."""
    s = _settings(settings)
    if cand is not None:
        if cand.kind != "dependency":
            return False, "source/configuration fixes are always reviewed by a person"
        if cand.manual or not cand.diff:
            return False, "no automatic change exists (manual recommendation)"
        if cand.stale_reason:
            return False, cand.stale_reason
    action = item.get("action")
    if action == "pin" and not s.auto_pr_allow_pins:
        return False, "pins force versions the parent package did not declare; review them manually"
    if action not in ("upgrade", "pin"):
        return False, f"'{action}' is not an automatic change"
    changes = item.get("changes") or []
    if not changes or not item.get("patch"):
        return False, "no patch was generated"
    rank, label = item_severity(scan, item)
    if rank > severity_ceiling(s):
        return False, f"{label} severity or priority is above the automatic limit ({str(s.auto_pr_max_severity).lower()}); review it manually"
    kinds = allowed_kinds(s)
    for ch in changes:
        kind = change_kind(str(ch.get("from") or ""), str(ch.get("to") or ""))
        if kind not in kinds:
            return False, f"{ch.get('package')} {ch.get('from') or '?'} -> {ch.get('to')} is a {kind} version change (allowed: {', '.join(sorted(kinds))})"
    wi = item.get("what_if") or {}
    if wi.get("verdict") != "reduces_risk":
        return False, f"the what-if check did not prove the fix (verdict: {wi.get('verdict') or 'not simulated'})"
    if wi.get("newly_introduced"):
        return False, f"the change would introduce {len(wi['newly_introduced'])} new advisory(ies)"
    if (item.get("validation") or {}).get("patch_applies") is not True:
        return False, "the patch does not apply cleanly to the manifest"
    return True, (f"{action} with only {'/'.join(sorted({change_kind(str(c.get('from') or ''), str(c.get('to') or '')) for c in changes}))} "
                  f"version changes, {label} severity, what-if verified (fixes {len(wi.get('fixed') or [])}, introduces 0)")


def assess(scan: dict, settings=None, db=None) -> list[dict]:
    """Eligibility of every planned item, for display: [{id, title, eligible, reason}]."""
    choices = lifecycle.choices_of(db, scan["repo"]["scan_id"]) if db is not None else None
    cands = {c.id: c for c in lifecycle.candidates(scan, choices)}
    out = []
    for item in (scan.get("remediation") or {}).get("items") or []:
        ok, why = eligible(scan, item, cands.get(str(item.get("id"))), settings)
        out.append({"id": item.get("id"), "title": item.get("title"), "eligible": ok, "reason": why})
    return out


def _change_text(item: dict) -> str:
    return ", ".join(f"{c.get('package')} {c.get('from') or '?'} -> {c.get('to')}" for c in (item.get("changes") or [])[:4])


def approve_eligible(db, scan: dict, actor: str, settings=None, limit: Optional[int] = None) -> tuple[list[str], list[dict]]:
    """Record an approval for each eligible item that is still undecided. Returns (ids to deliver, report rows).

    Decisions a person already made are respected: rejected/skipped items are never re-approved, delivered ones are reported."""
    s = _settings(settings)
    limit = s.auto_pr_max_prs if limit is None else limit
    lifecycle.ensure_schema(db)
    recs = lifecycle.records(db, scan["repo"]["scan_id"])
    cands = {c.id: c for c in lifecycle.candidates(scan, {k: v["choice"] for k, v in recs.items() if v.get("choice")})}
    chosen: list[str] = []
    report: list[dict] = []
    for item in (scan.get("remediation") or {}).get("items") or []:
        rid = str(item.get("id"))
        row = {"id": rid, "title": item.get("title"), "change": _change_text(item), "status": "", "reason": "", "pr_url": None}
        report.append(row)
        cand = cands.get(rid)
        ok, why = eligible(scan, item, cand, s)
        if not ok or cand is None:
            row.update(status="needs_review", reason=why if cand is not None else "no remediation candidate")
            continue
        state = lifecycle.status(db, scan, cand, recs.get(rid))
        if state["state"] in ("rejected", "skipped"):
            row.update(status="skipped", reason=f"{state['state']} by {state.get('actor') or 'a reviewer'}: {state.get('reason') or ''}".strip())
            continue
        if state["state"] == "pr_created":
            row.update(status="reused", reason="a pull request already exists", pr_url=(state.get("detail") or {}).get("pr_url"))
            continue
        if state["state"] == "applied":
            row.update(status="skipped", reason="already applied to the working tree")
            continue
        if len(chosen) >= limit:
            row.update(status="deferred", reason=f"limit of {limit} automatic change(s) per run reached (auto_pr_max_prs)")
            continue
        if state["state"] not in lifecycle.APPLICABLE:
            lifecycle.decide(db, scan, cand, "approved", f"{AUTO_ACTOR} ({actor})", f"auto-approved: {why}")
        row.update(status="approved", reason=why)
        chosen.append(rid)
    return chosen, report


def run_auto_pr(db, scan: dict, actor: str, *, policy=None, publish: bool = True, lockfiles: bool = True, run_tests: bool = False,
                base: Optional[str] = None, limit: Optional[int] = None, settings=None, on_progress=None) -> dict[str, Any]:
    """Approve the eligible changes and validate each in its own isolated worktree; with ``publish`` open one PR per change.

    ``policy`` is the execution policy (default: the scan's). Publishing needs ``git_remote`` and ``pr_publish``; regenerating
    lockfiles needs ``package_manager``. A change whose lockfile could not be regenerated and verified is never published
    automatically. Returns {"rows": [...], "opened": n, "reused": n, "failed": n, "error": str|None}.
    """
    from core import netpolicy
    from remediation import checkout
    s = _settings(settings)
    pol = policy or netpolicy.for_scan(scan)
    result: dict[str, Any] = {"rows": [], "opened": 0, "reused": 0, "failed": 0, "error": None}
    problem = checkout.prepare(scan, pol, s)
    if problem:
        result["error"] = problem
        return result
    if lifecycle.repo_root_of(scan) is None:
        result["error"] = "The scanned repository is not available locally, so no change can be validated."
        return result
    chosen, rows = approve_eligible(db, scan, actor, s, limit)
    result["rows"] = rows
    by_id = {r["id"]: r for r in rows}

    def consent(run) -> bool:
        # The user asked for automatic publication; a lockfile out of step with its manifest still needs a person.
        return bool(run.lock_consistent)

    for n, cid in enumerate(chosen, 1):
        if on_progress:
            on_progress(f"{n}/{len(chosen)} {cid}: validating in an isolated worktree")
        _, run, err = lifecycle.publish_each(db, scan, actor, [cid], publish=consent if publish else None, lockfiles=lockfiles,
                                             run_tests=run_tests, base=base, policy=pol)[0]
        row = by_id[cid]
        row["validation"] = run.validation_status if run else None
        if err or run is None:
            row.update(status="failed", reason=err or "not validated")
        elif run.validation_status == "failed":
            row.update(status="failed", reason=run.error or "validation failed (the rescan found a regression)")
        elif not publish:
            row.update(status="validated", reason=f"validation {run.validation_status}; not published")
        elif run.published and run.pr_url:
            row.update(status="reused" if run.reused_pr else "opened", pr_url=run.pr_url,
                       reason=f"validation {run.validation_status}" + (f"; pushed to {run.push_remote}" if run.push_remote and run.push_remote != "origin" else ""))
        elif run.error:
            row.update(status="failed", reason=run.error)
        elif not run.lock_consistent:
            stale = ", ".join(e["lockfile"] for e in run.lockfiles if not (e["status"] == "regenerated" and e["consistent"]))
            row.update(status="failed", reason=f"{stale or 'a lockfile'} could not be regenerated and verified "
                                               "(needs the package manager and network access); not published automatically")
        else:
            row.update(status="failed", reason="not published")
        if row["status"] == "opened":
            result["opened"] += 1
        elif row["status"] == "reused":
            result["reused"] += 1
        elif row["status"] == "failed":
            result["failed"] += 1
    result["reused"] += sum(1 for r in rows if r["status"] == "reused" and r["id"] not in chosen)
    return result
