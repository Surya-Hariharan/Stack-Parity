"""Release-candidate regressions: approval bypasses, the shared write path, the execution/network policy, PR retries and the
dashboard's apply action. Each test names the bypass or failure it guards against."""
import ast
import json
import os
import socket
import stat
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from starlette.testclient import TestClient
from typer.testing import CliRunner

from cli.main import app as cli
from core import netpolicy
from remediation import lifecycle
from remediation.lifecycle import LifecycleError

runner = CliRunner()
SRC = Path(__file__).resolve().parent.parent / "src"


def _git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def _repo(tmp_path, files: dict[str, str], name="proj") -> Path:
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


def _save(repo, items, policy=None, scan_id="hard1"):
    from config.settings import get_settings
    from storage.database import Database
    db = Database(get_settings().db_path)
    db.save_scan({"repo": {"scan_id": scan_id, "url": f"local:{repo.as_posix()}", "name": repo.name, "scan_timestamp": "2026-01-01T00:00:00Z",
                           "commit_sha": _git(repo, "rev-parse", "HEAD"), "local_path": str(repo), "source": "local"},
                  "status": "completed", "summary": {}, "execution_policy": policy or {"mode": "offline", "origin": "scan --offline"},
                  "remediation": {"items": items}})
    lifecycle.ensure_schema(db)
    return db, db.load_scan(scan_id)


PY_ITEM = {"id": "REM-001", "title": "Upgrade requests", "ecosystem": "PyPI", "finding_ids": [], "confidence": "high",
           "changes": [{"package": "requests", "from": "2.19.0", "to": "2.32.3", "kind": "bump"}],
           "patch": {"path": "requirements.txt", "diff": "(stored)"}, "rationale": "fixes advisories"}
PY_ITEM2 = {**PY_ITEM, "id": "REM-002", "title": "Upgrade pyyaml", "changes": [{"package": "pyyaml", "from": "5.3", "to": "5.4", "kind": "bump"}]}
NPM_ITEM = {"id": "REM-001", "title": "Upgrade lodash", "ecosystem": "npm", "finding_ids": [], "confidence": "high",
            "changes": [{"package": "lodash", "from": "4.17.20", "to": "4.17.21", "kind": "bump"}],
            "patch": {"path": "package.json", "diff": "(stored)"}, "rationale": "fixes advisories"}
PKG = '{\n  "name": "p",\n  "version": "1.0.0",\n  "dependencies": {\n    "lodash": "4.17.20"\n  }\n}\n'
LOCK = json.dumps({"name": "p", "version": "1.0.0", "lockfileVersion": 3, "requires": True,
                   "packages": {"": {"name": "p", "version": "1.0.0", "dependencies": {"lodash": "4.17.20"}},
                                "node_modules/lodash": {"version": "4.17.20"}}}, indent=2) + "\n"


@pytest.fixture
def pyrepo(tmp_path):
    return _repo(tmp_path, {"requirements.txt": "requests==2.19.0\npyyaml==5.3\n"})


def _cand(scan, cid):
    return next(c for c in lifecycle.candidates(scan) if c.id == cid)


def _validated(db, scan, *ids):
    for cid in ids:
        lifecycle.decide(db, scan, _cand(scan, cid), "approved", "tester", "reviewed")
    run, files, error = lifecycle.validate_approved(db, scan, "tester")
    assert error is None and run.error is None, (error, run and run.error)
    return run, files


# ---------------------------------------------------------------------------------------------------------------- bypasses
def test_legacy_write_paths_are_gone():
    """Bypass: one-click commit, in-place accept, unchecked undo and the push-capable single-proposal worktree helper."""
    from remediation import apply_local, delivery, local_trial, worktree_pr
    assert not hasattr(delivery, "commit_and_create_pr_branch")
    assert not hasattr(local_trial, "accept_validated")
    assert not hasattr(apply_local, "undo_in_place")
    assert not hasattr(worktree_pr, "validate_and_prepare_worktree")


def test_legacy_streamlit_pages_cannot_modify_repositories():
    """Bypass: the legacy dashboard's Accept & Apply / Create PR / Commit / Undo / approval form. Its pages may only read."""
    forbidden = {"set_approval", "accept_validated", "commit_and_create_pr_branch", "undo_in_place", "apply_in_place", "validate_in_sandbox",
                 "run_git", "write_text", "write_bytes", "apply_to_working_tree", "validate_approved", "decide", "transition", "rename", "unlink"}
    for page in (SRC / "ui").rglob("*.py"):
        source = page.read_text(encoding="utf-8")
        tree = ast.parse(source)
        called = {n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "") for n in ast.walk(tree) if isinstance(n, ast.Call)}
        assert not called & forbidden, (page.name, called & forbidden)
        assert "subprocess" not in source and "os.replace" not in source, page.name


def test_apply_in_place_only_edits_trial_clones(pyrepo, tmp_path, monkeypatch):
    """Bypass: the clone helper used on a real repository."""
    from remediation.apply_local import apply_in_place
    monkeypatch.setenv("STACKPARITY_HOME", str(tmp_path / "home"))
    diff = "--- a/requirements.txt\n+++ b/requirements.txt\n@@ -1,2 +1,2 @@\n-requests==2.19.0\n+requests==2.32.3\n pyyaml==5.3\n"
    res = apply_in_place(pyrepo, {"id": "REM-001", "patch": {"diff": diff}})
    assert res["status"] == "error" and "trial clones" in res["error"]
    assert (pyrepo / "requirements.txt").read_text() == "requests==2.19.0\npyyaml==5.3\n"


def test_review_decisions_only_through_decide(pyrepo):
    """Bypass: transition() used to set any state, including approved, without a reviewed diff."""
    db, scan = _save(pyrepo, [PY_ITEM])
    cand = _cand(scan, "REM-001")
    for state in ("approved", "rejected", "skipped", "proposed"):
        with pytest.raises(LifecycleError):
            lifecycle.transition(db, scan, cand, state, "attacker", "no review")
    with pytest.raises(LifecycleError):
        lifecycle.transition(db, scan, cand, "applied_in_isolation", "attacker", "not approved")
    assert lifecycle.approved(db, scan) == []


def test_expired_approval_is_invalidated(pyrepo, monkeypatch):
    db, scan = _save(pyrepo, [PY_ITEM])
    lifecycle.decide(db, scan, _cand(scan, "REM-001"), "approved", "tester")
    assert [c.id for c in lifecycle.approved(db, scan)] == ["REM-001"]
    monkeypatch.setenv("STACKPARITY_APPROVAL_TTL_HOURS", "0")
    st = lifecycle.status(db, scan, _cand(scan, "REM-001"))
    assert st["state"] == "pending_review" and "expired" in st["reason"]
    assert lifecycle.approved(db, scan) == []


# ---------------------------------------------------------------------------------------------------------------- the one write path
def test_working_tree_apply_writes_only_validated_approved_changes(pyrepo):
    db, scan = _save(pyrepo, [PY_ITEM, PY_ITEM2])
    run, (files, originals) = _validated(db, scan, "REM-001")
    written = lifecycle.apply_to_working_tree(db, scan, run, files, originals, "tester")
    assert written == ["requirements.txt"]
    assert (pyrepo / "requirements.txt").read_text() == "requests==2.32.3\npyyaml==5.3\n", "REM-002 was never approved"
    assert lifecycle.records(db, "hard1")["REM-001"]["state"] == "applied"
    with pytest.raises(LifecycleError):  # applied once; the run cannot be replayed
        lifecycle.apply_to_working_tree(db, scan, run, files, originals, "tester")


@pytest.mark.parametrize("decision", ["rejected", "skipped", "pending_review"])
def test_working_tree_apply_refuses_after_a_later_decision(pyrepo, decision):
    """Bypass: replaying a validated run after the reviewer rejected, skipped or reopened the change."""
    db, scan = _save(pyrepo, [PY_ITEM])
    run, (files, originals) = _validated(db, scan, "REM-001")
    lifecycle.decide(db, scan, _cand(scan, "REM-001"), decision, "tester", "changed my mind")
    with pytest.raises(LifecycleError):
        lifecycle.apply_to_working_tree(db, scan, run, files, originals, "tester")
    assert (pyrepo / "requirements.txt").read_text() == "requests==2.19.0\npyyaml==5.3\n"


def test_working_tree_apply_refuses_stale_files_and_tampered_contents(pyrepo):
    db, scan = _save(pyrepo, [PY_ITEM])
    run, (files, originals) = _validated(db, scan, "REM-001")
    with pytest.raises(LifecycleError):  # contents that are not the approved change
        lifecycle.apply_to_working_tree(db, scan, run, {"requirements.txt": "evil==1.0\n"}, originals, "tester")
    (pyrepo / "requirements.txt").write_text("requests==2.19.0\npyyaml==5.3\n# edited after validation\n")
    with pytest.raises(LifecycleError):
        lifecycle.apply_to_working_tree(db, scan, run, files, originals, "tester")
    assert (pyrepo / "requirements.txt").read_text().endswith("# edited after validation\n")


def test_manifest_without_regenerated_lockfile_needs_explicit_consent(tmp_path):
    """Never silently produce a manifest and lockfile that disagree."""
    repo = _repo(tmp_path, {"package.json": PKG, "package-lock.json": LOCK})
    db, scan = _save(repo, [NPM_ITEM])
    run, (files, originals) = _validated(db, scan, "REM-001")
    assert not run.lock_consistent
    entry, = run.lockfiles
    assert entry["lockfile"] == "package-lock.json" and entry["adapter"] == "npm" and entry["status"] == "skipped"
    assert "npm install --package-lock-only --ignore-scripts" in entry["command"]
    with pytest.raises(LifecycleError, match="package-lock.json"):
        lifecycle.apply_to_working_tree(db, scan, run, files, originals, "tester")
    assert '"lodash": "4.17.20"' in (repo / "package.json").read_text()
    lifecycle.apply_to_working_tree(db, scan, run, files, originals, "tester", allow_inconsistent_lockfile=True)
    assert '"lodash": "4.17.21"' in (repo / "package.json").read_text()


# ---------------------------------------------------------------------------------------------------------------- network policy
def test_policy_categories_and_explicit_authorization():
    off = netpolicy.ExecutionPolicy(mode="offline", origin="scan --offline")
    assert not any(off.allows(op) for op in netpolicy.OPERATIONS)
    authorized = off.authorize(["git_remote", "pr_publish", "telemetry"], "tester")
    assert authorized.allows("git_remote") and authorized.allows("pr_publish")
    assert not authorized.allows("advisory") and not authorized.allows("telemetry"), "telemetry is never allowed"
    assert not netpolicy.ONLINE.allows("telemetry")
    with pytest.raises(ValueError):
        off.authorize(["everything"], "tester")
    with pytest.raises(netpolicy.NetworkDenied):
        off.require("ai", "anthropic")
    assert netpolicy.for_scan({"repo": {"scan_id": "x"}, "source_status": {"OSV": {"state": "offline"}}}).offline
    assert not netpolicy.for_scan({"repo": {"scan_id": "x"}, "execution_policy": {"mode": "online"}}).offline


@pytest.mark.own_network_guard
def test_offline_policy_refuses_sockets_and_fails_closed_in_bare_threads():
    netpolicy.guard()
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    seen = {}
    try:
        with netpolicy.use(netpolicy.ExecutionPolicy(mode="offline", origin="test")):
            with pytest.raises(netpolicy.NetworkDenied):
                socket.create_connection(("192.0.2.10", 443), timeout=0.2)
            with pytest.raises(netpolicy.NetworkDenied):
                socket.getaddrinfo("example.com", 443)
            socket.create_connection(server.getsockname(), timeout=2).close()  # loopback stays allowed
            t = threading.Thread(target=lambda: seen.update(policy=netpolicy.current()))  # no context propagation
            t.start()
            t.join()
        assert seen["policy"].offline, "a thread without the policy context fails closed while an offline step runs"
        assert not netpolicy.current().offline
    finally:
        server.close()


def test_http_client_and_compatibility_respect_the_policy(monkeypatch):
    from core.http import HttpClient, SourceUnavailable
    from remediation import compat

    def boom(*a, **k):
        raise AssertionError("no HTTP request may be attempted")
    monkeypatch.setattr("requests.Session.request", boom)
    with netpolicy.use(netpolicy.ExecutionPolicy(mode="offline", origin="test")):
        with pytest.raises(SourceUnavailable, match="not allowed"):
            HttpClient(offline=False, operation="registry").get_json("https://registry.npmjs.org/lodash")
        res = compat.static_compat({"ecosystem": "npm", "changes": [{"package": "lodash", "to": "4.17.21"}]}, Path("."))
    assert res["status"] == "unverified", "an offline compatibility check is never reported as passing"
    assert any("not queried" in c["detail"] for c in res["checks"])


def test_subprocess_environment_switches_tools_offline():
    off = netpolicy.ExecutionPolicy(mode="offline")
    env = netpolicy.subprocess_env({}, off)
    assert env["npm_config_offline"] == "true" and env["UV_OFFLINE"] == "1" and env["GOPROXY"] == "off"
    assert env["npm_config_ignore_scripts"] == "true" and env["SYFT_CHECK_FOR_APP_UPDATE"] == "false"
    online = netpolicy.subprocess_env({}, netpolicy.ONLINE)
    assert "npm_config_offline" not in online and online["DO_NOT_TRACK"] == "1"


def test_offline_scan_remediation_never_reaches_the_network(tmp_path, monkeypatch, network_guard):
    """End to end through the CLI: offline scan, approval, isolated validation with lockfile regeneration, and a PR attempt.

    The network guard (conftest) fails the test on any socket attempt; subprocesses are recorded and must be offline."""
    repo = _repo(tmp_path, {"package.json": PKG, "package-lock.json": LOCK, "app.py": "import yaml\n\n\ndef f(d):\n    return yaml.load(d)\n"})
    calls = []
    real_run = subprocess.run

    def spy(argv, *a, **kw):
        calls.append((list(argv) if isinstance(argv, (list, tuple)) else [argv], dict(kw.get("env") or {})))
        return real_run(argv, *a, **kw)
    monkeypatch.setattr(subprocess, "run", spy)
    out = runner.invoke(cli, ["scan", str(repo), "--offline", "--json"])
    assert out.exit_code == 0, out.output
    sid = json.loads(out.stdout)["scan_id"]
    from config.settings import get_settings
    from storage.database import Database
    db = Database(get_settings().db_path)
    scan = db.load_scan(sid)
    assert scan["execution_policy"]["mode"] == "offline"
    code = next(c for c in lifecycle.candidates(scan) if "safe_load" in c.diff)
    assert runner.invoke(cli, ["fix", sid, "--approve", code.id]).exit_code == 0
    applied = runner.invoke(cli, ["fix", sid, "--apply", "--lockfiles", "--non-interactive"])
    assert "Network: offline" in applied.output, applied.output
    published = runner.invoke(cli, ["pr", sid, "--non-interactive", "--yes"])
    assert "execution policy is offline" in published.output or "could not be opened automatically" in published.output, published.output
    tools = [Path(argv[0]).stem.lower() for argv, _ in calls]
    assert "gh" not in tools, "no GitHub CLI call while offline"
    assert not any(argv[:2] == ["git", "push"] or "push" in argv for argv, _ in calls if Path(argv[0]).stem.lower() == "git")
    for argv, env in calls:
        if Path(argv[0]).stem.lower() in ("npm", "pnpm", "uv"):
            assert "--offline" in argv and env.get("npm_config_offline") == "true", argv
    assert network_guard == []


# ---------------------------------------------------------------------------------------------------------------- PR retries
def _gh_shim(tmp_path) -> tuple[Path, Path]:
    state = tmp_path / "gh-state.json"
    state.write_text(json.dumps({"prs": [], "fail_create": 0}))
    script = tmp_path / "gh_shim.py"
    script.write_text('''import json, os, sys
state_file = os.environ["GH_SHIM_STATE"]
st = json.load(open(state_file))
a = sys.argv[1:]
def opt(name):
    return a[a.index(name) + 1] if name in a else None
if a[:2] == ["auth", "status"]:
    sys.exit(0)
if a[:2] == ["pr", "list"]:
    print(json.dumps([{"url": p["url"], "state": p["state"]} for p in st["prs"] if p["head"] == opt("--head")]))
    sys.exit(0)
if a[:2] == ["pr", "create"]:
    if st["fail_create"] > 0:
        st["fail_create"] -= 1
        json.dump(st, open(state_file, "w"))
        print("GraphQL: something went wrong", file=sys.stderr)
        sys.exit(1)
    url = "https://github.com/example/repo/pull/%d" % (len(st["prs"]) + 1)
    st["prs"].append({"url": url, "state": "OPEN", "head": opt("--head")})
    json.dump(st, open(state_file, "w"))
    print(url)
    sys.exit(0)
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


def test_pr_retry_reuses_pushed_branch_and_never_duplicates(pyrepo, tmp_path, monkeypatch):
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", str(origin)], check=True)
    _git(pyrepo, "remote", "add", "origin", str(origin))
    shim, state = _gh_shim(tmp_path)
    monkeypatch.setenv("STACKPARITY_GH_BIN", str(shim))
    monkeypatch.setenv("GH_SHIM_STATE", str(state))
    st = json.loads(state.read_text())
    st["fail_create"] = 1
    state.write_text(json.dumps(st))
    db, scan = _save(pyrepo, [PY_ITEM])
    publish_policy = netpolicy.ExecutionPolicy(mode="offline", origin="test").authorize(["git_remote", "pr_publish"], "tester")
    lifecycle.decide(db, scan, _cand(scan, "REM-001"), "approved", "tester")
    local_branches = _git(pyrepo, "branch", "--list")

    first, _, err = lifecycle.validate_approved(db, scan, "tester", publish=lambda run: True, policy=publish_policy)
    assert err is None and first.pushed and not first.published and "gh pr create failed" in first.error
    assert first.branch in _git(pyrepo, "ls-remote", "--heads", "origin")
    assert _git(pyrepo, "branch", "--list") == local_branches, "no local StackParity branch is kept"

    second, _, err = lifecycle.validate_approved(db, scan, "tester", publish=lambda run: True, policy=publish_policy)
    assert err is None and second.published and not second.pushed, second.error  # the pushed branch was reused, not pushed again
    assert second.branch == first.branch and second.pr_url.endswith("/pull/1")
    assert lifecycle.records(db, "hard1")["REM-001"]["state"] == "pr_created"

    from remediation.worktree_pr import run_isolated
    cand = _cand(scan, "REM-001")
    files, _ = lifecycle.materialize(pyrepo, [cand])
    third = run_isolated(pyrepo, scan, [cand], files, publish=lambda run: True, policy=publish_policy)
    assert third.reused_pr and third.pr_url == second.pr_url and not third.pushed
    assert len(json.loads(state.read_text())["prs"]) == 1, "exactly one pull request exists"


def test_pr_never_force_pushes_over_different_remote_content(pyrepo, tmp_path, monkeypatch):
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", str(origin)], check=True)
    _git(pyrepo, "remote", "add", "origin", str(origin))
    shim, state = _gh_shim(tmp_path)
    monkeypatch.setenv("STACKPARITY_GH_BIN", str(shim))
    monkeypatch.setenv("GH_SHIM_STATE", str(state))
    db, scan = _save(pyrepo, [PY_ITEM])
    from remediation.worktree_pr import _branch_name, run_isolated
    cand = _cand(scan, "REM-001")
    branch = _branch_name([cand])
    _git(pyrepo, "push", "-q", "origin", f"HEAD:refs/heads/{branch}")  # someone else's content under that name
    remote_before = _git(pyrepo, "ls-remote", "--heads", "origin")
    files, _ = lifecycle.materialize(pyrepo, [cand])
    policy = netpolicy.ExecutionPolicy(mode="offline").authorize(["git_remote", "pr_publish"], "tester")
    run = run_isolated(pyrepo, scan, [cand], files, publish=lambda r: True, policy=policy)
    assert "never force-pushes" in run.error and not run.pushed and not run.published
    assert _git(pyrepo, "ls-remote", "--heads", "origin") == remote_before
    assert json.loads(state.read_text())["prs"] == []


def test_publishing_an_offline_scan_needs_network_authorization(pyrepo, tmp_path, monkeypatch):
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", str(origin)], check=True)
    _git(pyrepo, "remote", "add", "origin", str(origin))
    db, scan = _save(pyrepo, [PY_ITEM])
    lifecycle.decide(db, scan, _cand(scan, "REM-001"), "approved", "tester")
    run, _, err = lifecycle.validate_approved(db, scan, "tester", publish=lambda r: True)  # the scan's own (offline) policy
    assert "not allowed" in run.error and not run.pushed
    assert _git(pyrepo, "ls-remote", "--heads", "origin") == ""


# ---------------------------------------------------------------------------------------------------------------- dashboard
def _client():
    from stackparity import web_server
    return web_server, TestClient(web_server.create_app(), base_url="http://127.0.0.1")


def test_dashboard_apply_needs_confirmation_and_the_reviewed_diff(pyrepo):
    db, scan = _save(pyrepo, [PY_ITEM])
    web_server, client = _client()
    h = {"X-StackParity-Token": web_server.SESSION_TOKEN}
    assert client.post("/api/scans/hard1/remediation/REM-001", json={"decision": "approved"}, headers=h).status_code == 200
    url = "/api/scans/hard1/remediation-actions/apply"
    assert client.post(url, json={}, headers=h).status_code == 400
    assert client.post(url, json={"confirm": "apply"}, headers=h).status_code == 400
    wrong = client.post(url, json={"confirm": "apply", "expected_diff_sha256": "0" * 64}, headers=h)
    assert wrong.status_code == 409 and "differs" in wrong.json()["error"]
    assert (pyrepo / "requirements.txt").read_text() == "requests==2.19.0\npyyaml==5.3\n"
    lifecycle.decide(db, scan, _cand(scan, "REM-001"), "approved", "tester")
    validated = client.post("/api/scans/hard1/remediation-actions/validate", json={}, headers=h).json()
    ok = client.post(url, json={"confirm": "apply", "expected_diff_sha256": validated["diff_sha256"]}, headers=h)
    assert ok.status_code == 200 and ok.json()["applied"] == ["requirements.txt"], ok.json()
    assert (pyrepo / "requirements.txt").read_text().startswith("requests==2.32.3")
    states = {c["id"]: c["status"]["state"] for c in json.loads(runner.invoke(cli, ["fix", "hard1", "--json"]).stdout)}
    assert states["REM-001"] == "applied"


def test_dashboard_publish_of_offline_scan_needs_allow_network(pyrepo):
    db, scan = _save(pyrepo, [PY_ITEM])
    lifecycle.decide(db, scan, _cand(scan, "REM-001"), "approved", "tester")
    web_server, client = _client()
    r = client.post("/api/scans/hard1/remediation-actions/publish", json={"confirm": "publish"},
                    headers={"X-StackParity-Token": web_server.SESSION_TOKEN})
    assert r.status_code == 409 and "offline" in r.json()["error"]


def test_dashboard_server_exits_when_its_launcher_is_killed():
    """A killed or closed `stackparity dashboard` must not leave the server running and holding the port."""
    import time
    launcher = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    env = {**os.environ, "STACKPARITY_PARENT_PID": str(launcher.pid), "PYTHONPATH": os.pathsep.join(sys.path)}
    server = subprocess.Popen([sys.executable, "-c", "import time, stackparity.web_server; print('ready', flush=True); time.sleep(60); print('outlived')"],
                              env=env, stdout=subprocess.PIPE, text=True)
    try:
        assert server.stdout.readline().strip() == "ready"
        launcher.kill()
        launcher.wait()
        t0 = time.monotonic()
        assert server.wait(timeout=20) == 0
        assert time.monotonic() - t0 < 10 and "outlived" not in server.stdout.read()
    finally:
        for p in (launcher, server):
            if p.poll() is None:
                p.kill()


def test_dashboard_security_headers():
    _, client = _client()
    for path in ("/", "/api/health"):
        r = client.get(path)
        assert r.headers["referrer-policy"] == "no-referrer" and r.headers["x-frame-options"] == "DENY"
        assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert client.get("/api/health").headers["cache-control"] == "no-store"


# ---------------------------------------------------------------------------------------------------------------- terminal
def test_review_handles_end_of_input_interrupts_and_resumes(pyrepo, monkeypatch):
    from rich.console import Console
    from cli import remediate
    db, scan = _save(pyrepo, [PY_ITEM, PY_ITEM2])
    console = Console(record=True, width=240)

    def eof(*a, **k):
        raise EOFError
    monkeypatch.setattr(remediate.Prompt, "ask", eof)
    assert remediate.review(console, db, scan) == {"approved": 0, "rejected": 0, "skipped": 0}
    assert "End of input" in console.export_text()

    answers = iter(["a", "ok"])
    monkeypatch.setattr(remediate.Prompt, "ask", lambda *a, **k: next(answers))
    remediate.review(console, db, scan, only=["REM-001"])

    def interrupt(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(remediate.Prompt, "ask", interrupt)
    with pytest.raises(SystemExit) as exc:
        remediate.review(console, db, scan)
    assert exc.value.code == 130
    text = console.export_text()
    assert "1 already decided and kept" in text and "reviewing the 1 undecided" in text, "a new session resumes with undecided candidates"
    assert lifecycle.records(db, "hard1")["REM-001"]["state"] == "approved"
    assert "REM-002" not in lifecycle.records(db, "hard1")


def test_confirmation_end_of_input_is_a_no():
    import io
    from rich.console import Console
    from cli import remediate
    console = Console(file=io.StringIO(), force_terminal=False)
    import rich.prompt
    orig = rich.prompt.Prompt.ask
    try:
        rich.prompt.Prompt.ask = classmethod(lambda cls, *a, **k: (_ for _ in ()).throw(EOFError()))
        assert remediate.confirm(console, "Push", interactive=True, yes=False) is False
    finally:
        rich.prompt.Prompt.ask = orig
