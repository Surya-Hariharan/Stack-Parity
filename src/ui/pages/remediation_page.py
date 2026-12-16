"""Remediation (legacy dashboard): ranked proposals, evidence, clone-only validation previews and the audit trail.

This page is read-only for the user's repository. Review decisions, application to the working tree, branches and pull
requests go through the shared remediation lifecycle (``remediation.lifecycle``): ``stackparity fix -i``, ``stackparity fix
--apply``, ``stackparity pr`` or the localhost dashboard. The former Accept & Apply, Accept & Create PR, Commit & Create PR
Branch, Undo and approval-form actions were removed because they bypassed that lifecycle's binding of each approval to the
scan, repository revision and exact patch.
"""
from __future__ import annotations

import streamlit as st

from config.settings import get_settings
from remediation.apply_local import applied_record
from remediation.local_trial import discard_trial, latest_trial, run_trial, tests_possible
from remediation.export import patch_text, pr_markdown
from reporting.counts import remediation_totals
from remediation.pr_template_engine import find_pr_template, render_pull_request
from storage.database import Database
from storage.memory import Memory
from ui.components.common import df, page_header, require_result

ICON = {"upgrade": "upgrade", "pin": "pin", "remove": "remove", "replace": "replace", "mitigate": "mitigate", "block": "block", "escalate": "escalate"}
STATE = {"approved": "approved", "rejected": "rejected", "needs_review": "needs review"}


def _mem() -> Memory:
    return Memory(Database(get_settings().db_path))


def _local_state(root: str, i: dict, ap: dict | None) -> str:
    """Where a proposal is in the Resolve -> Accept flow (local-folder scans)."""
    if applied_record(root, i):
        return "Applied"
    if ap and ap["state"] == "rejected":
        return "Ignored"
    t = latest_trial(root, i) if i.get("patch") else None
    if t:
        return "Validated" if t["status"] == "passed" else "Validation failed"
    return "No automatic fix" if not i.get("patch") else "Open"


def _local_progress(items: list[dict], root: str, vulns: list[dict], approvals: dict) -> dict:
    """Live counters: proposals by state and the findings that remain after the applied fixes."""
    states = {i["id"]: _local_state(root, i, approvals.get(i["fingerprint"])) for i in items}
    fixed: set[tuple] = set()
    for i in items:
        rec = applied_record(root, i)
        for f in (rec or {}).get("fixed") or []:
            fixed.add((f.get("package"), f.get("version"), f.get("id")))
    remaining = [v for v in vulns if (v.get("package_name"), v.get("installed_version"), v.get("primary_id")) not in fixed]
    return {"states": states, "fixed": len(fixed), "remaining": remaining}


LIFECYCLE_HINT = ("Decisions and changes go through the shared remediation lifecycle: review the exact diff and approve it with "
                  "`stackparity fix -i` (or in the localhost dashboard, `stackparity dashboard`), validate with `stackparity fix --apply`, then "
                  "`stackparity fix --apply --to-working-tree` or `stackparity pr`.")


def _lifecycle_panel(i: dict, result: dict) -> None:
    """Authoritative state of this proposal in the shared lifecycle (read-only here)."""
    try:
        from remediation import lifecycle
        db = Database(get_settings().db_path)
        lifecycle.ensure_schema(db)
        row = next((c for c in lifecycle.overview(db, result) if c["id"] == i["id"]), None)
    except Exception as e:  # noqa: BLE001
        st.caption(f"Lifecycle state unavailable: {e}")
        row = None
    if row:
        s = row["status"]
        st.info(f"**Lifecycle state: {s['state'].replace('_', ' ')}**" + (f" by {s['actor']} ({s['updated_at']})" if s.get("actor") else "")
                + (f"  \n{s['reason']}" if s.get("reason") else ""), icon=":material/verified_user:")
    st.caption(LIFECYCLE_HINT)


def _auto_pr_panel(result: dict, eligible_count: int) -> None:
    """Auto-PR: approve the eligible proposals and open one validated pull request per package (same service as the CLI)."""
    with st.container(border=True):
        st.markdown(f"**Auto-PR low-risk fixes** · {eligible_count} eligible proposal(s)")
        st.caption("Approves only patch/minor upgrades the what-if check proved (no High/Critical findings, no pins), validates each in its own "
                   "temporary Git worktree with a regenerated lockfile, and opens one pull request per package (on your fork when you cannot "
                   "push). Everything else stays in review. Nothing is merged.")
        ok = st.checkbox("I authorize pushing branches and opening pull requests for the eligible proposals", key="auto_pr_consent")
        if st.button("Open pull requests", disabled=not (ok and eligible_count), type="primary", key="auto_pr_run"):
            from remediation import auto_pr
            db = Database(get_settings().db_path)
            scan = db.load_scan(result["repo"]["scan_id"]) or result
            with st.spinner("Validating each change in an isolated worktree and opening pull requests..."):
                from cli.remediate import actor
                out = auto_pr.run_auto_pr(db, scan, f"{actor()} (streamlit)")
            if out.get("error"):
                st.error(out["error"])
            else:
                st.success(f"{out['opened']} pull request(s) opened, {out['reused']} already open, {out['failed']} failed.")
                df([{"ID": x["id"], "Change": x.get("change"), "Result": x["status"].replace("_", " "), "Pull request": x.get("pr_url") or "",
                     "Detail": x.get("reason") or ""} for x in out["rows"]], height="content")


def _local_actions(i: dict, repo: dict, mem, ap, root: str, result: dict) -> None:
    """Local-folder flow, read-only: earlier applications, then a Resolve preview on a clone. Applying is done via the lifecycle."""
    rec = applied_record(root, i)
    if rec:
        lock = rec.get("lock") or {}
        st.success(f"**Applied to your project by an earlier StackParity version** at {rec['applied_at']}: " + ", ".join(f"`{f}`" for f in rec["files"]),
                   icon=":material/check_circle:")
        if rec.get("backup_dir"):
            st.caption(f"The original files were backed up to `{rec['backup_dir']}`. To revert, use `git restore` on the files listed "
                       "(or copy the backups back) after checking nothing else changed in them.")
        if lock.get("note"):
            st.caption(f"Lockfile: {lock['note']}.")
        return
    _lifecycle_panel(i, result)
    if not i.get("patch"):
        st.warning("No automatic file change could be produced for this proposal; follow the rationale for a manual fix.")
        return

    trial = latest_trial(root, i)
    if trial is None:  # preview only: Resolve validates on a clone
        can_test, why_not = tests_possible(root, i)
        st.caption("**Resolve** previews this fix on a clone of your project: it applies it there, rescans, checks declared compatibility and runs the project's tests. Your files are not touched.")
        if can_test:
            st.checkbox("Also run this project's own build/tests in the Docker sandbox", value=True, key=f"tests_ok_{i['id']}",
                        help="Isolated container: dependencies are installed with network, tests run without network.")
        else:
            st.caption("Project tests will not run: " + why_not)
        if st.button("Resolve", key=f"resolve_{i['id']}", type="primary", icon=":material/build:"):
            run_tests = bool(st.session_state.get(f"tests_ok_{i['id']}", True)) and can_test
            box = st.status("Validating the fix on a clone of your project ...", expanded=True)
            t = run_trial(root, i, result, get_settings(), with_tests=run_tests, progress=lambda m: box.write(m))
            box.update(label=f"Validation {t['status']}", state="complete" if t["status"] == "passed" else "error", expanded=False)
            st.rerun()
        return

    ok = trial["status"] == "passed"  # step 2: preview results (read-only)
    if ok:
        st.success("**Resolved on a clone: validation passed.**", icon=":material/science:")
    else:
        st.error("**Validation failed.** " + "; ".join(trial.get("reasons") or ["see the steps below"]), icon=":material/error:")
    cmp_ = trial.get("comparison")
    if cmp_:
        m = st.columns(4)
        m[0].metric("Findings before", cmp_["before"])
        m[1].metric("After the fix", cmp_["after"], delta=cmp_["after"] - cmp_["before"], delta_color="inverse")
        m[2].metric("Fixed", len(cmp_["fixed"]))
        m[3].metric("Newly introduced", len(cmp_["new"]))
    with st.expander("Validation steps", expanded=not ok):
        for stp in trial.get("steps", []):
            st.markdown(f":material/{'check_circle' if stp['ok'] else 'cancel'}: **{stp['step']}** - {stp['detail']}")
        comp = trial.get("compat") or {}
        if comp.get("checks"):
            st.markdown("**Declared compatibility** (registry metadata for the new version)")
            icon = {"ok": "PASS", "warn": "WARN", "fail": "FAIL", "unknown": "UNKNOWN"}
            df([{"Status": icon.get(c["status"], ""), "Check": c["name"], "Detail": c["detail"]} for c in comp["checks"]], height="content")
        for run in (trial.get("tests") or {}).get("runs", []):
            with st.expander(f"{run['phase']} - exit code {run['exit_code']} ({run['seconds']}s)"):
                st.code(run["log_tail"] or "(no output)", language="text")

    warnings = trial.get("warnings") or []
    if ok and warnings:
        st.warning("**Warnings from the preview**\n\n" + "\n".join(f"- {w}" for w in warnings))

    if st.button("Resolve again", key=f"reresolve_{i['id']}", icon=":material/refresh:", help="Discard this preview and run it again."):
        discard_trial(root, i)
        st.rerun()
    st.caption("This was a preview on a clone; your files were not changed. " + LIFECYCLE_HINT)


def render() -> None:
    page_header(
        "Remediation",
        "Ranked proposals with evidence and clone-only validation previews. Approving and applying happen in the shared lifecycle (CLI or localhost dashboard).",
    )
    r = require_result()
    if not r:
        return
    st.info("This legacy page is read-only for your repository. " + LIFECYCLE_HINT, icon=":material/info:")
    rem = r.get("remediation") or {}
    items = rem.get("items") or []
    if not items:
        st.info("No remediation proposals for this scan (no vulnerability findings, remediation disabled, or this stored scan predates the Remediation Agent).")
        return
    repo = r["repo"]
    try:
        mem = _mem()
        approvals = mem.approvals(repo["url"])
    except Exception as e:  # noqa: BLE001
        st.warning(f"Approval storage unavailable: {e}")
        mem, approvals = None, {}

    vs = rem.get("validation_summary") or {}
    totals = remediation_totals(items, len(r.get("vulnerabilities") or []))
    fixed = totals["fixed_unique"]
    from remediation import auto_pr
    # what Auto-PR would really do with each proposal (the same rule the CLI and the React dashboard apply), with the reason
    elig = {i["id"]: auto_pr.eligible(r, i) for i in items}
    auto_count = sum(1 for ok, _ in elig.values() if ok)
    manual_count = len(items) - auto_count

    is_local_scan = repo.get("source") == "local"
    scan_root = repo.get("local_path") or repo.get("repo_dir") or repo.get("path") or "."
    vulns_all = r.get("vulnerabilities") or []
    prog = _local_progress(items, scan_root, vulns_all, approvals) if is_local_scan else None
    c = st.columns(5)
    if prog:
        st_counts = {k: sum(1 for v in prog["states"].values() if v == k) for k in set(prog["states"].values())}
        open_n = len(items) - st_counts.get("Applied", 0) - st_counts.get("Ignored", 0)
        c[0].metric("Proposals", len(items))
        c[1].metric("Open", open_n, help="Not yet applied or ignored")
        c[2].metric("Applied", st_counts.get("Applied", 0), help="Written to your project; rescan to confirm")
        c[3].metric("Ignored", st_counts.get("Ignored", 0))
        c[4].metric("Findings remaining", len(prog["remaining"]), delta=(-prog["fixed"] if prog["fixed"] else None), delta_color="inverse",
                    help="Total findings minus those fixed by the proposals you applied")
        if prog["fixed"]:
            sev = {}
            for v in prog["remaining"]:
                sev[v.get("severity") or "UNKNOWN"] = sev.get(v.get("severity") or "UNKNOWN", 0) + 1
            st.caption("Remaining by severity: " + " · ".join(f"{sev[k]} {k.lower()}" for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN") if sev.get(k)))
    else:
        c[0].metric("Proposals", len(items))
        c[1].metric("Findings Fixed", fixed, help="Unique findings the proposals fix; proposals overlap, so this is not the sum of the table's Fixes column")
        c[2].metric("Auto-PR eligible", auto_count, help="Patch/minor upgrades the what-if check proved, with no High/Critical finding")
        c[3].metric("Manual review", manual_count)
        c[4].metric("Approved", sum(1 for i in items if approvals.get(i["fingerprint"], {}).get("state") == "approved"))

    covered_ids = {f for i in items for f in i.get("finding_ids", [])}
    uncovered = [v for v in vulns_all if v["finding_id"] not in covered_ids]
    no_fix = sum(1 for v in uncovered if not v.get("fixed_versions"))
    st.caption(f"{totals['covered_unique']} of {totals['total_findings']} findings are covered by a proposal."
               + (f" Not covered: {len(uncovered)} ({no_fix} have no published fix; {len(uncovered) - no_fix} belong to {rem.get('groups_not_planned', 0)} lower-priority group(s) that hit the planning limit"
                  f" of {get_settings().remediation_max_groups} proposals / {get_settings().remediation_budget_s}s: raise it in Settings & Health and rescan)." if uncovered else ""))

    by_id = {v["finding_id"]: v for v in vulns_all}
    owner = {}
    for x in items:
        for fid in x.get("finding_ids", []):
            owner.setdefault(fid, x["id"])
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    with st.expander(f"All {len(vulns_all)} vulnerabilities and the proposal that fixes each", expanded=False):
        fixed_keys = set()
        if prog:
            fixed_keys = {(v.get("package_name"), v.get("installed_version"), v.get("primary_id")) for v in vulns_all} - {(v.get("package_name"), v.get("installed_version"), v.get("primary_id")) for v in prog["remaining"]}
        df([{"Severity": v.get("severity") or "UNKNOWN", "Vulnerability": v.get("primary_id"), "Package": f"{v.get('package_name')} {v.get('installed_version')}",
             "Fixed in": ", ".join((v.get("fixed_versions") or [])[:3]) or "no published fix",
             "Proposal": owner.get(v["finding_id"], "none"),
             "Status": "fixed" if (v.get("package_name"), v.get("installed_version"), v.get("primary_id")) in fixed_keys else ("open" if v["finding_id"] in owner else "no automatic fix")}
            for v in sorted(vulns_all, key=lambda v: (sev_rank.get(v.get("severity"), 9), v.get("package_name") or ""))], height="content")

    _auto_pr_panel(r, auto_count)

    # Table filter by automation policy
    col_f1, _ = st.columns([1, 2])
    policy_filter = col_f1.selectbox("Filter by Automation Policy", ["All Proposals", "Auto-PR eligible", "Manual review required"])

    applied_ids = {k for k, v in (prog["states"].items() if prog else []) if v == "Applied"}
    if applied_ids:
        st.caption(f"{len(applied_ids)} fixed proposal(s) are hidden here; see **Fix Report** for the record (and to undo).")
    open_items = [x for x in items if x["id"] not in applied_ids]
    if not open_items:
        st.success("All proposals are fixed. Rescan the folder to confirm; details are in **Fix Report**.")
        return

    rows = []
    for i in open_items:
        wi = i.get("what_if") or {}
        ap = approvals.get(i["fingerprint"])
        ok, why = elig.get(i["id"], (False, ""))
        policy_label = "Auto-PR eligible" if ok else "Manual review"

        if policy_filter == "Auto-PR eligible" and not ok:
            continue
        if policy_filter == "Manual review required" and ok:
            continue

        rows.append({
            "ID": i["id"],
            "Priority": i["priority"],
            "Policy": policy_label,
            "Why": why,
            "Action": i["action"],
            "Proposal": i["title"],
            "Fixes": len(wi.get("fixed", [])) if wi else "n/a",
            "Remaining": len(wi.get("remaining", [])) if wi else "n/a",
            "New": len(wi.get("newly_introduced", [])) if wi else "n/a",
            "Breaking risk": (i.get("compatibility") or {}).get("breaking_risk", ""),
            "Confidence": i.get("confidence", ""),
            "State" if is_local_scan else "Approval": (prog["states"].get(i["id"], "Open") if prog else (STATE.get(ap["state"], "pending") if ap else "pending")),
        })
    df(rows, height=300)

    # Proposal inspector
    pick = st.selectbox(
        "Select Proposal to Inspect",
        [i["id"] for i in open_items],
        format_func=lambda x: next(f"{x} · {i['priority']} · {'[Auto-PR eligible]' if elig.get(i['id'], (False,))[0] else '[Review]'} {i['title']}" for i in open_items if i["id"] == x),
    )
    i = next(x for x in open_items if x["id"] == pick)
    wi, val = i.get("what_if") or {}, i.get("validation") or {}
    ap = approvals.get(i["fingerprint"])
    tier = i.get("automation_tier") or ("manual_review" if i.get("priority") in ("P0", "P1") else "automated")
    is_manual = (tier == "manual_review" or i.get("priority") in ("P0", "P1"))
    is_local = repo.get("source") == "local"
    local_root = repo.get("local_path") or repo.get("repo_dir") or repo.get("path") or "."

    st.markdown(f"### {i['title']}")
    st.markdown(i.get("rationale", ""))
    covered_here = [by_id[f] for f in i.get("finding_ids", []) if f in by_id]
    if covered_here:
        st.markdown(f"**Vulnerabilities this proposal fixes ({len(covered_here)})**")
        df([{"Severity": v.get("severity") or "UNKNOWN", "Vulnerability": v.get("primary_id"), "Package": f"{v.get('package_name')} {v.get('installed_version')}",
             "Fixed in": ", ".join((v.get("fixed_versions") or [])[:3]) or "-"}
            for v in sorted(covered_here, key=lambda v: sev_rank.get(v.get("severity"), 9))], height="content")

    if is_local:
        _local_actions(i, repo, mem, ap, local_root, r)
    else:
        _lifecycle_panel(i, r)



    if i.get("alternatives"):
        for a in i["alternatives"]:
            st.caption(f"Alternative ({a['action']}): {a['note']}")

    impact = i.get("reachability_impact") or {}
    if impact:
        with st.expander(f"Code Reachability Impact ({impact.get('reachability_preservation_score', 100)}% preserved · {impact.get('status', 'unknown')})", expanded=True, icon=":material/track_changes:"):
            c_a, c_b = st.columns(2)
            c_a.metric("Preservation Score", f"{impact.get('reachability_preservation_score', 100)}%")
            c_b.metric("App Files Affected", len(impact.get("app_files_affected", [])))
            st.markdown(f"**Impact Summary:** {impact.get('impact_summary', 'N/A')}")
            if impact.get("app_files_affected"):
                st.caption("Files: " + ", ".join(f"`{f}`" for f in impact["app_files_affected"][:8]))
            if impact.get("imported_symbols"):
                st.caption("Symbols: " + ", ".join(f"`{s}`" for s in impact["imported_symbols"][:8]))
            if impact.get("recommendation"):
                st.info(impact["recommendation"], icon=":material/info:")

    t_eff, t_patch, t_val, t_appr = st.tabs(["Measured effect", "Patch & rollback", "Validation", "Approval & export"])
    with t_eff:
        if not wi:
            st.info("This proposal could not be simulated (no fixed version, or the registry did not resolve a tree).")
        else:
            m = st.columns(4)
            m[0].metric("Fixed", len(wi["fixed"]))
            m[1].metric("Remaining", len(wi["remaining"]))
            m[2].metric("Newly introduced", len(wi["newly_introduced"]))
            m[3].metric("Verdict", wi["verdict"].replace("_", " "))
            st.caption(wi.get("method", ""))
            if wi["fixed"]:
                st.markdown("**Fixed**")
                df(wi["fixed"], height="content")
            if wi["newly_introduced"]:
                st.warning("The proposed versions bring in advisories that are not in the project today:")
                df(wi["newly_introduced"], height="content")
            if wi.get("already_present_elsewhere"):
                st.caption(f"{wi['already_present_elsewhere']} advisory(ies) on the new dependency tree already exist in this project via another path (not counted as introduced).")
            d = wi["sbom_diff"]
            st.markdown("**Before / after SBOM of this dependency sub-tree**")
            a, b_, c3 = st.columns(3)
            a.metric("Version changes", len(d["changed"]))
            b_.metric("Added", len(d["added"]))
            c3.metric("Removed", len(d["removed"]))
            if d["changed"]:
                df([{"Package": x["package"], "Before": x["from"], "After": x["to"]} for x in d["changed"]], height=min(260, 40 + 35 * len(d["changed"])))
            if d["added"] or d["removed"]:
                with st.expander("Added / removed packages"):
                    st.write("Added: " + (", ".join(d["added"][:40]) or "none"))
                    st.write("Removed: " + (", ".join(d["removed"][:40]) or "none"))
            if wi.get("candidates_tried"):
                with st.expander("Versions tried (parent-upgrade search)"):
                    df([{"Version": c_["version"], "Advisories left": c_["remaining"], "New HIGH/CRITICAL": c_["new_high"]} for c_ in wi["candidates_tried"]], height="content")
    with t_patch:
        comp = i.get("compatibility") or {}
        if comp:
            st.markdown(f"**Compatibility:** {comp.get('semver_change')} change, breaking-change risk **{comp.get('breaking_risk')}**. {comp.get('note', '')}")
        if i.get("patch"):
            st.markdown(f"**Proposed change to** `{i['patch']['path']}`")
            st.code(i["patch"]["diff"], language="diff")
            if i.get("lock_note"):
                st.caption(f"Then refresh the lockfile: {i['lock_note']}")
            if patch_text(i):
                st.download_button("Download .patch", patch_text(i), file_name=f"{i['id']}.patch", mime="text/x-diff", key=f"t_patch_dl_{i['id']}", icon=":material/download:")
        else:
            st.info("No automatic patch could be produced for this proposal (manual change or no manifest found); the rationale lists what to do.")
        st.markdown("**Rollback**")
        for n, s in enumerate(i.get("rollback", []), 1):
            st.markdown(f"{n}. {s}")
    with t_val:
        matrix = val.get("matrix") or {}
        if matrix:
            st.markdown("#### Multi-Tier Verification Matrix")
            t_rows = []
            for k, m_item in matrix.items():
                p_val = m_item.get("passed")
                status_icon = "Passed" if p_val is True else "Failed" if p_val is False else "Opt-In / Pending"
                t_rows.append({"Tier": m_item.get("name", k), "Status": status_icon, "Details": m_item.get("details", "")})
            df(t_rows, height=180)

        st.markdown(f"- Patch applies cleanly (`git apply --check`): **{val.get('patch_applies')}**")
        st.markdown(f"- Static what-if rescan: **{'done' if val.get('what_if_run') else 'not possible'}**")
        bt = val.get("build_tests") or {}
        st.markdown(f"- Build and tests: **{bt.get('status', 'not_run')}** - {bt.get('reason', '') or bt.get('attribution', '')}")
        for run in bt.get("runs", []):
            with st.expander(f"{run['phase']} - exit code {run['exit_code']} ({run['seconds']}s)"):
                st.code(run["log_tail"] or "(no output)", language="text")
        if bt.get("baseline"):
            st.caption(f"Baseline (without the patch): {bt['baseline']['status']}")
        from sandbox.runner import docker_status
        ds = docker_status()
        if not ds["available"]:
            st.caption("Container test runs are unavailable: " + ds["reason"])
        else:
            st.caption("To run this repository's tests in a Docker sandbox against approved changes: `stackparity fix --apply --run-tests`.")
        if i.get("evidence_id"):
            st.caption(f"Evidence `{i['evidence_id']}`")
    with t_appr:
        if ap:
            st.caption(f"Recorded by an earlier StackParity version: {STATE[ap['state']]} by {ap['actor']} on {ap['decided_at']}: {ap['reason']}. "
                       "Such records do not authorize any change.")
        _lifecycle_panel(i, r)
        tmpl_found = find_pr_template(repo.get("repo_dir") or repo.get("local_path") or repo.get("path") or ".")
        with st.expander("Preview the pull request description"):
            pr_t, pr_b, used_tmpl = render_pull_request(i, repo, ap or {"state": "pending", "actor": "-", "reason": "not approved"},
                                                        repo_dir=repo.get("repo_dir") or repo.get("local_path") or ".", impact=i.get("reachability_impact"))
            st.caption(f"Template: {tmpl_found[0] if tmpl_found else 'Standard security PR format'}")
            st.code(pr_b, language="markdown")
        e1, e2 = st.columns(2)
        if patch_text(i):
            e1.download_button("Download .patch", patch_text(i), file_name=f"{i['id']}.patch", mime="text/x-diff", use_container_width=True)
        e2.download_button("Download PR description (.md)", pr_markdown(i, repo, ap or {}), file_name=f"{i['id']}-pr.md", mime="text/markdown",
                           use_container_width=True)

    with st.expander("Audit trail"):
        try:
            df([{"When": a["at"], "Who": a["actor"], "Action": a["action"], "Subject": a["subject"], "Detail": a["detail"]} for a in mem.audit_log(repo["url"])] if mem else [], height=260)
        except Exception:  # noqa: BLE001
            st.caption("Audit log unavailable.")
