"""Opt-in automatic remediation: who is eligible, one PR per package, idempotence across scans, GitHub-URL scans, batched planning."""
import json
import os
import stat
import subprocess
import sys

import pytest

from core import netpolicy
from remediation import auto_pr, lifecycle


def _git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def _repo(tmp_path, files, name="proj"):
    repo = tmp_path / name
    for rel, text in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_bytes(text.encode())
    _git(repo, "init", "-q")
    for key, value in (("user.email", "ci@example.com"), ("user.name", "CI"), ("core.autocrlf", "false")):
        _git(repo, "config", key, value)
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "init")
    return repo


VERIFIED = {"verdict": "reduces_risk", "fixed": [{"id": "GHSA-x"}], "remaining": [], "newly_introduced": []}


def _item(rid, pkg, frm, to, action="upgrade", **extra):
    return {"id": rid, "title": f"Upgrade {pkg} {frm} -> {to}", "ecosystem": "PyPI", "finding_ids": [], "confidence": "high", "priority": "P2",
            "action": action, "changes": [{"package": pkg, "from": frm, "to": to, "kind": "bump"}],
            "patch": {"path": "requirements.txt", "diff": "(stored)"}, "rationale": "fixes advisories",
            "what_if": dict(VERIFIED), "validation": {"patch_applies": True}, **extra}


def _save(repo, items, scan_id="auto1", source="local", url=None):
    from config.settings import get_settings
    from storage.database import Database
    db = Database(get_settings().db_path)
    db.save_scan({"repo": {"scan_id": scan_id, "url": url or f"local:{repo.as_posix()}", "name": repo.name, "scan_timestamp": "2026-01-01T00:00:00Z",
                           "commit_sha": _git(repo, "rev-parse", "HEAD"), "local_path": str(repo), "source": source},
                  "status": "completed", "summary": {}, "execution_policy": {"mode": "offline", "origin": "scan --offline"},
                  "remediation": {"items": items}})
    lifecycle.ensure_schema(db)
    return db, db.load_scan(scan_id)


# ---------------------------------------------------------------------------------------------------------------- eligibility
@pytest.mark.parametrize("item, ok, why", [
    (_item("R1", "requests", "2.31.0", "2.32.3"), True, "what-if verified"),
    (_item("R2", "requests", "2.31.0", "2.31.1"), True, "patch"),
    (_item("R3", "marked", "0.3.5", "4.0.10"), False, "major version change"),
    (_item("R4", "nodemon", "1.19.1", "1.19.2", action="pin"), False, "pins"),
    (_item("R5", "a", "1.0.0", "1.1.0", priority="P1"), True, "High severity"),
    (_item("R5b", "a", "1.0.0", "1.1.0", priority="P0"), False, "above the automatic limit"),
    (_item("R6", "a", "1.0.0", "1.1.0", what_if={"verdict": "partial", "newly_introduced": []}), False, "did not prove"),
    (_item("R7", "a", "1.0.0", "1.1.0", what_if={**VERIFIED, "newly_introduced": [{"id": "CVE-1"}]}), False, "would introduce 1"),
    (_item("R8", "a", "1.0.0", "1.1.0", validation={"patch_applies": False}), False, "does not apply"),
    (_item("R9", "a", "1.0.0", "1.1.0", action="escalate", patch=None, changes=[]), False, "not an automatic change"),
])
def test_eligibility_rules(item, ok, why):
    got, reason = auto_pr.eligible({"vulnerabilities": []}, item)
    assert got is ok and why in reason, reason


def test_every_change_of_a_multi_change_item_is_checked():
    """compatibility.semver_change only describes changes[0]; a major hidden in a later change must still block."""
    item = _item("R1", "debug", "4.3.0", "4.3.1", action="pin")
    item["changes"].append({"package": "glob", "from": "7.2.3", "to": "14.0.6", "kind": "pin"})
    ok, reason = auto_pr.eligible({"vulnerabilities": []}, item, settings=_settings(auto_pr_allow_pins=True))
    assert not ok and "glob 7.2.3 -> 14.0.6 is a major" in reason


def _settings(**kw):
    base = {"auto_pr_allow_pins": False, "auto_pr_max_semver": "patch,minor", "auto_pr_max_severity": "high"}
    return type("S", (), {**base, **kw})()


def test_severity_ceiling():
    item = _item("R1", "requests", "2.31.0", "2.32.3", finding_ids=["F1"])
    scan = lambda sev: {"vulnerabilities": [{"finding_id": "F1", "severity": sev}]}  # noqa: E731
    assert auto_pr.eligible(scan("HIGH"), item, settings=_settings())[0], "High patch/minor upgrades are automatic by default"
    ok, why = auto_pr.eligible(scan("CRITICAL"), item, settings=_settings())
    assert not ok and "Critical" in why and "automatic limit" in why
    assert auto_pr.eligible(scan("CRITICAL"), item, settings=_settings(auto_pr_max_severity="critical"))[0]
    ok, why = auto_pr.eligible(scan("HIGH"), item, settings=_settings(auto_pr_max_severity="medium"))
    assert not ok and "High" in why
    assert auto_pr.eligible(scan("MEDIUM"), item, settings=_settings(auto_pr_max_severity="medium"))[0]


def test_a_high_finding_does_not_make_a_major_upgrade_automatic():
    item = _item("R1", "marked", "0.3.5", "4.0.10", finding_ids=["F1"])
    ok, why = auto_pr.eligible({"vulnerabilities": [{"finding_id": "F1", "severity": "HIGH"}]}, item)
    assert not ok and "major" in why


# ---------------------------------------------------------------------------------------------------------------- branch identity
def test_branch_name_does_not_depend_on_the_per_scan_id(tmp_path):
    from remediation.worktree_pr import _branch_name
    repo = _repo(tmp_path, {"requirements.txt": "requests==2.31.0\n"})
    _, scan = _save(repo, [_item("REM-001", "requests", "2.31.0", "2.32.3")])
    cand = next(c for c in lifecycle.candidates(scan) if c.id == "REM-001")
    renumbered = lifecycle.Candidate(**{**{k: v for k, v in cand.to_dict().items() if k != "patch_sha"}, "id": "REM-007"})
    assert _branch_name([cand]) == _branch_name([renumbered])
    assert _branch_name([cand]).startswith("stackparity/fix-requests-2.32.3-")


# ---------------------------------------------------------------------------------------------------------------- GitHub-URL scans
def test_github_url_scan_uses_the_managed_checkout_only_once_it_exists(tmp_path):
    from remediation import checkout
    src = _repo(tmp_path, {"requirements.txt": "requests==2.31.0\n"}, name="upstream")
    _, scan = _save(src, [_item("REM-001", "requests", "2.31.0", "2.32.3")], scan_id="gh1", source="github",
                    url="https://github.com/example/app")
    assert lifecycle.repo_root_of(scan) is None, "the deleted scan clone is never used"
    assert next(c for c in lifecycle.candidates(scan) if c.id == "REM-001").stale_reason
    dest = checkout.checkout_path(scan)
    dest.parent.mkdir(parents=True)
    _git(tmp_path, "clone", "-q", str(src), str(dest))
    assert lifecycle.repo_root_of(scan) == dest.resolve()
    cand = next(c for c in lifecycle.candidates(scan) if c.id == "REM-001")
    assert not cand.stale_reason and "requests==2.32.3" in cand.diff


def test_managed_checkout_survives_the_workspace_reaper(tmp_path):
    from config.settings import get_settings
    from core import git_manager
    from remediation import checkout
    s = get_settings()
    keep = checkout.checkout_root(s) / "scan1"
    stale = s.workspace_dir / "abandoned-clone"
    keep.mkdir(parents=True)
    stale.mkdir(parents=True)
    old = 1_000_000_000
    for d in (keep, keep.parent, stale):
        os.utime(d, (old, old))
    s.remediation_checkout_max_age_s = 10 ** 12  # far longer than the age above
    git_manager.reap_stale_workspaces(s)
    assert keep.exists() and not stale.exists()


# ---------------------------------------------------------------------------------------------------------------- planner batching
def test_upgrade_search_batches_osv_and_keeps_the_serial_choice(monkeypatch):
    from remediation import planner
    calls = []
    monkeypatch.setattr(planner, "list_versions", lambda *a: ["1.0.1", "1.0.2", "1.1.0"])
    monkeypatch.setattr(planner, "drop_deprecated", lambda *a: a[-1])
    monkeypatch.setattr(planner, "_tree_nodes", lambda ctx, eco, name, ver: [(eco, name, ver), (eco, "child", "9" if ver == "1.0.1" else "10")])

    def check(osv, nodes):
        calls.append(sorted(nodes))
        return [{"id": "GHSA-1", "ids": ["GHSA-1"], "package": "child", "version": "9", "severity": "HIGH", "ecosystem": "npm"}]

    monkeypatch.setattr(planner, "check_nodes", check)
    ctx = type("C", (), {"http": None, "cache": None, "osv": None, "vulns": [{"package_name": "child"}], "max_candidates": 10})()
    found = planner.search_upgrade(ctx, "npm", "lib", "1.0.0", [{"vulnerability_ids": ["GHSA-1"], "primary_id": "GHSA-1"}], [])
    assert len(calls) == 1, "one OSV batch for every candidate tree"
    assert found["version"] == "1.0.2" and found["remaining_ids"] == []
    assert [t["version"] for t in found["tried"]] == ["1.0.1", "1.0.2"], "evaluation stops at the first clean candidate, as before"


# ---------------------------------------------------------------------------------------------------------------- end to end
def _gh_shim(tmp_path):
    state = tmp_path / "gh-state.json"
    state.write_text(json.dumps({"prs": []}))
    script = tmp_path / "gh_shim.py"
    script.write_text('''import json, os, sys
f = os.environ["GH_SHIM_STATE"]; st = json.load(open(f)); a = sys.argv[1:]
opt = lambda n: a[a.index(n) + 1] if n in a else None
if a[:2] == ["auth", "status"]: sys.exit(0)
if a[:2] == ["pr", "list"]:
    print(json.dumps([{"url": p["url"], "state": p["state"], "headRefName": p["head"]} for p in st["prs"]
                      if opt("--head") in (None, p["head"]) and (opt("--state") != "open" or p["state"] == "OPEN")])); sys.exit(0)
if a[:2] == ["pr", "create"]:
    url = "https://github.com/example/repo/pull/%d" % (len(st["prs"]) + 1)
    st["prs"].append({"url": url, "state": "OPEN", "head": opt("--head")}); json.dump(st, open(f, "w")); print(url); sys.exit(0)
sys.exit(2)
''')
    if os.name == "nt":
        shim = tmp_path / "gh.bat"
        shim.write_text(f'@"{sys.executable}" "{script}" %*\r\n')
    else:
        shim = tmp_path / "gh"
        shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n')
        shim.chmod(shim.stat().st_mode | stat.S_IEXEC)
    return shim, state


def test_auto_pr_opens_one_pr_per_eligible_package_and_is_idempotent(tmp_path, monkeypatch):
    repo = _repo(tmp_path, {"requirements.txt": "requests==2.31.0\npyyaml==5.3\nmarked==0.3.5\n"})
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", str(origin)], check=True)
    _git(repo, "remote", "add", "origin", str(origin))
    shim, state = _gh_shim(tmp_path)
    monkeypatch.setenv("STACKPARITY_GH_BIN", str(shim))
    monkeypatch.setenv("GH_SHIM_STATE", str(state))
    items = [_item("REM-001", "requests", "2.31.0", "2.32.3"), _item("REM-002", "pyyaml", "5.3", "5.4"),
             _item("REM-003", "marked", "0.3.5", "4.0.10")]
    db, scan = _save(repo, items)
    policy = netpolicy.ExecutionPolicy(mode="offline", origin="test").authorize(["git_remote", "pr_publish"], "tester")

    out = auto_pr.run_auto_pr(db, scan, "tester", policy=policy, lockfiles=False)
    rows = {r["id"]: r for r in out["rows"]}
    assert out["error"] is None and out["opened"] == 2 and out["failed"] == 0, out
    assert rows["REM-003"]["status"] == "needs_review" and "major" in rows["REM-003"]["reason"]
    prs = json.loads(state.read_text())["prs"]
    assert len(prs) == 2 and len({p["head"] for p in prs}) == 2, "one branch and one pull request per package"
    heads = _git(repo, "ls-remote", "--heads", "origin")
    assert "stackparity/fix-requests-2.32.3-" in heads and "stackparity/fix-pyyaml-5.4-" in heads
    recs = lifecycle.records(db, "auto1")
    assert recs["REM-001"]["state"] == recs["REM-002"]["state"] == "pr_created"
    history = recs["REM-001"]["detail"]["history"]
    assert any(h["state"] == "approved" and h["actor"] == "stackparity-auto-pr (tester)" and "auto-approved" in h["reason"] for h in history)
    assert "REM-003" not in recs, "an ineligible change is not touched"
    assert _git(repo, "status", "--porcelain") == "", "the user's checkout is never modified"

    again = auto_pr.run_auto_pr(db, scan, "tester", policy=policy, lockfiles=False)
    assert again["opened"] == 0 and again["reused"] == 2 and len(json.loads(state.read_text())["prs"]) == 2

    # a later scan of the same commit numbers its proposals differently: still no duplicate pull request
    _, rescan = _save(repo, [_item("REM-009", "requests", "2.31.0", "2.32.3")], scan_id="auto2")
    third = auto_pr.run_auto_pr(db, rescan, "tester", policy=policy, lockfiles=False)
    assert third["opened"] == 0 and third["reused"] == 1 and len(json.loads(state.read_text())["prs"]) == 2


def test_auto_pr_respects_a_reviewers_rejection(tmp_path, monkeypatch):
    repo = _repo(tmp_path, {"requirements.txt": "requests==2.31.0\n"})
    db, scan = _save(repo, [_item("REM-001", "requests", "2.31.0", "2.32.3")])
    cand = next(c for c in lifecycle.candidates(scan) if c.id == "REM-001")
    lifecycle.decide(db, scan, cand, "rejected", "alice", "breaks our build")
    chosen, rows = auto_pr.approve_eligible(db, scan, "tester")
    assert chosen == [] and rows[0]["status"] == "skipped" and "alice" in rows[0]["reason"]
    assert lifecycle.records(db, "auto1")["REM-001"]["state"] == "rejected"
