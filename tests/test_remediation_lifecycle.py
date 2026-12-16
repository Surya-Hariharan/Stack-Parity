"""Remediation lifecycle: exact changes, explicit approval, stale-approval invalidation, isolated execution, CLI/dashboard parity."""
import json
import subprocess
import sys

import pytest
from starlette.testclient import TestClient
from typer.testing import CliRunner

from cli.main import app as cli
from remediation import code_fixes, lifecycle
from remediation.lifecycle import LifecycleError

runner = CliRunner()

APP = """import yaml


def load(data):
    return yaml.load(data)


def calc(request):
    return eval(request.args)
"""
DEPLOY = """apiVersion: v1
kind: Pod
spec:
  containers:
    - name: web
      securityContext:
        privileged: true
"""


def _git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def project(tmp_path):
    repo = tmp_path / "sample project"
    (repo / "k8s").mkdir(parents=True)
    (repo / "requirements.txt").write_bytes(b"requests==2.19.0\npyyaml==5.3\n")
    (repo / "app.py").write_bytes(APP.encode())
    (repo / "k8s" / "pod.yaml").write_bytes(DEPLOY.encode())
    _git(repo, "init")
    for key, value in (("user.email", "ci@example.com"), ("user.name", "CI"), ("core.autocrlf", "false")):
        _git(repo, "config", key, value)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    return repo


def _scan(repo):
    """A real offline scan (non-CVE findings) plus two planner-shaped dependency remediations for the same manifest."""
    from config.settings import get_settings
    from core.scan_orchestrator import ScanOptions, run_scan
    from storage.database import Database
    result = run_scan(ScanOptions.for_profile(str(repo), offline=True))
    result["remediation"] = {"items": [
        {"id": "REM-001", "title": "Upgrade requests 2.19.0 -> 2.32.3", "ecosystem": "PyPI", "finding_ids": [], "confidence": "high",
         "changes": [{"package": "requests", "from": "2.19.0", "to": "2.32.3", "kind": "bump"}],
         "patch": {"path": "requirements.txt", "diff": "(stored)"}, "rationale": "fixes advisories"},
        {"id": "REM-002", "title": "Upgrade pyyaml 5.3 -> 5.4", "ecosystem": "PyPI", "finding_ids": [], "confidence": "high",
         "changes": [{"package": "pyyaml", "from": "5.3", "to": "5.4", "kind": "bump"}],
         "patch": {"path": "requirements.txt", "diff": "(stored)"}, "rationale": "fixes advisories"},
    ]}
    db = Database(get_settings().db_path)
    db.save_scan(result)
    return db, db.load_scan(result["repo"]["scan_id"])


def _by_id(scan, db=None):
    choices = lifecycle.choices_of(db, scan["repo"]["scan_id"]) if db else {}
    return {c.id: c for c in lifecycle.candidates(scan, choices)}


@pytest.mark.parametrize(("dirty", "view_dashboard"), [(False, False), (True, True)])
def test_guided_run_applies_only_after_validation_and_offers_dashboard(project, monkeypatch, dirty, view_dashboard):
    from cli import main, remediate

    source = project / "app.py"
    original = APP.split("def calc")[0].rstrip() + "\n"
    source.write_bytes(original.encode())
    _git(project, "rm", "k8s/pod.yaml")
    _git(project, "add", "app.py")
    _git(project, "commit", "-m", "Use one remediation candidate")
    if dirty:
        original += "\n# Local change\n"
        source.write_bytes(original.encode())

    monkeypatch.setattr(remediate, "is_interactive", lambda non_interactive=False: not non_interactive)
    opened = []
    monkeypatch.setattr(main, "_launch_dashboard", lambda *, scan_id: opened.append(scan_id) or 0)
    answers = "y\na\n\n" + ("" if dirty else "y\n") + ("y\n" if view_dashboard else "n\n")
    result = runner.invoke(cli, ["run", str(project), "--offline"], input=answers)
    assert result.exit_code == int(dirty), result.output
    assert result.stdout.count("View insights in the dashboard?") == 1
    assert source.read_bytes().decode() == (original if dirty else original.replace("yaml.load(", "yaml.safe_load("))
    assert f"Applied {0 if dirty else 1} fix(es)" in result.stdout
    if view_dashboard:
        assert len(opened) == 1
        assert f"Scan {opened[0]} saved" in result.stdout
    else:
        assert not opened


@pytest.mark.parametrize("non_interactive", [False, True])
def test_guided_run_scans_a_folder_without_git(tmp_path, monkeypatch, non_interactive):
    from cli import remediate

    source = tmp_path / "app.py"
    source.write_bytes(APP.encode())
    monkeypatch.setattr(remediate, "is_interactive", lambda flag=False: not flag)
    args = ["run", str(tmp_path), "--offline"]
    if non_interactive:
        args.append("--non-interactive")
    result = runner.invoke(cli, args, input="n\n")
    assert result.exit_code == 0, result.output
    assert source.read_bytes() == APP.encode()
    if non_interactive:
        assert "Non-interactive run: nothing was reviewed or changed" in result.stdout
        assert "View insights in the dashboard?" not in result.stdout
    else:
        assert "Local application requires scanning a Git repository root" in result.stdout
        assert result.stdout.count("View insights in the dashboard?") == 1


def test_stale_dashboard_read_cannot_overwrite_an_applied_fix(project):
    db, scan = _scan(project)
    candidate = next(c for c in _by_id(scan).values() if "yaml.safe_load" in c.diff)
    lifecycle.decide(db, scan, candidate, "approved", "fixture")
    run, files, error = lifecycle.validate_approved(db, scan, "fixture")
    assert error is None
    scan_id = scan["repo"]["scan_id"]
    before_apply = lifecycle.records(db, scan_id)[candidate.id]

    assert lifecycle.apply_to_working_tree(db, scan, run, *files, "fixture") == ["app.py"]
    assert lifecycle.status(db, scan, candidate, before_apply)["state"] == "applied"
    stored = lifecycle.records(db, scan_id)[candidate.id]
    assert stored["state"] == "applied"
    assert "pending_review" not in [event["state"] for event in stored["detail"]["history"]]


def test_code_fix_rules_change_only_the_reported_line():
    (rule, text), = [x for x in code_fixes.propose("a.py", APP, 5) if x[0].key == "py-yaml-safe-load"]
    assert text.splitlines()[4] == "    return yaml.safe_load(data)"
    assert sum(a != b for a, b in zip(APP.splitlines(), text.splitlines())) == 1
    (rule, text), = code_fixes.propose("a.py", APP, 9)
    assert rule.key == "py-eval-literal" and "import ast" in text and "ast.literal_eval(request.args)" in text
    assert code_fixes.propose("a.py", "yaml.load(x, Loader=yaml.SafeLoader)\n", 1) == []
    assert code_fixes.locate("k8s/pod.yaml", DEPLOY, "Privileged Kubernetes container 'web'") == 7
    assert code_fixes.locate("k8s/pod.yaml", DEPLOY + DEPLOY, "Privileged Kubernetes container") is None  # ambiguous: no guess


def test_candidates_carry_exact_diffs_evidence_and_manual_fallbacks(project):
    db, scan = _scan(project)
    cands = _by_id(scan)
    deps = [c for c in cands.values() if c.kind == "dependency"]
    assert {c.id for c in deps} == {"REM-001", "REM-002"}
    assert all(c.diff.startswith("--- a/requirements.txt") for c in deps)
    code = [c for c in cands.values() if c.kind == "code" and not c.manual]
    assert any("yaml.safe_load" in c.diff for c in code)
    assert any("privileged: false" in c.diff and c.targets[0]["line"] == 7 for c in code)
    for c in code:
        assert c.evidence and c.evidence[0]["file"] and c.rationale and c.compatibility


def test_approval_is_bound_to_patch_and_files(project):
    db, scan = _scan(project)
    rem = _by_id(scan)["REM-001"]
    assert lifecycle.decide(db, scan, rem, "approved", "tester", "reviewed")["state"] == "approved"
    assert [c.id for c in lifecycle.approved(db, scan)] == ["REM-001"], "approving one change approves nothing else"
    (project / "requirements.txt").write_bytes(b"requests==2.19.0\npyyaml==5.3\nflask==2.0.0\n")
    st = lifecycle.status(db, scan, _by_id(scan)["REM-001"])
    assert st["state"] == "pending_review" and st["stale"]
    assert lifecycle.approved(db, scan) == []
    assert lifecycle.records(db, scan["repo"]["scan_id"])["REM-001"]["state"] == "pending_review"  # persisted


def test_manual_and_published_candidates_cannot_be_approved(project):
    db, scan = _scan(project)
    manual = next((c for c in _by_id(scan).values() if c.manual), None)
    if manual:
        with pytest.raises(LifecycleError):
            lifecycle.decide(db, scan, manual, "approved", "tester")
    rem = _by_id(scan)["REM-002"]
    lifecycle.decide(db, scan, rem, "approved", "tester")
    with pytest.raises(LifecycleError):
        lifecycle.transition(db, scan, rem, "pr_created", "tester", "skipping validation is not a valid transition")
    for state in ("applied_in_isolation", "ready_for_pr", "pr_created"):
        lifecycle.transition(db, scan, rem, state, "tester", state)
    with pytest.raises(LifecycleError):
        lifecycle.decide(db, scan, rem, "rejected", "tester")
    assert lifecycle.approved(db, scan) == [], "a change with a pull request is never published twice"


def test_materialize_combines_changes_to_one_file(project):
    db, scan = _scan(project)
    cands = _by_id(scan)
    files, originals = lifecycle.materialize(project, [cands["REM-001"], cands["REM-002"]])
    assert files["requirements.txt"] == "requests==2.32.3\npyyaml==5.4\n"
    assert originals["requirements.txt"] == "requests==2.19.0\npyyaml==5.3\n"


def test_isolated_run_applies_only_approved_changes_and_leaves_checkout(project):
    db, scan = _scan(project)
    cands = _by_id(scan)
    safe_load = next(c for c in cands.values() if "safe_load" in c.diff)
    literal = next(c for c in cands.values() if "literal_eval" in c.diff)
    lifecycle.decide(db, scan, cands["REM-001"], "approved", "tester")
    lifecycle.decide(db, scan, safe_load, "approved", "tester")
    lifecycle.decide(db, scan, literal, "rejected", "tester")
    before = {p: (project / p).read_bytes() for p in ("requirements.txt", "app.py")}
    branches, status = _git(project, "branch", "--list"), _git(project, "status", "--porcelain")
    run, files, error = lifecycle.validate_approved(db, scan, "tester")
    assert error is None and run.patch_applied, run.error
    assert sorted(run.files_changed) == ["app.py", "requirements.txt"]
    assert "+requests==2.32.3" in run.diff and "yaml.safe_load" in run.diff
    assert "literal_eval" not in run.diff and "pyyaml==5.4" not in run.diff, "rejected/unapproved changes are not applied"
    assert run.tests_status == "skipped" and run.validation_status != "validated", "skipped tests are never reported as validated"
    assert {p: (project / p).read_bytes() for p in before} == before
    assert _git(project, "branch", "--list") == branches and _git(project, "status", "--porcelain") == status
    states = lifecycle.records(db, scan["repo"]["scan_id"])
    assert states["REM-001"]["state"] == "ready_for_pr" and states[literal.id]["state"] == "rejected"


def test_isolated_run_refuses_uncommitted_changes_in_affected_files(project):
    db, scan = _scan(project)
    lifecycle.decide(db, scan, _by_id(scan)["REM-001"], "approved", "tester")
    with open(project / "requirements.txt", "ab") as fh:
        fh.write(b"# my work in progress\n")
    # the approval is now stale; re-approve the regenerated patch to reach the uncommitted-change guard
    lifecycle.decide(db, scan, _by_id(scan)["REM-001"], "approved", "tester")
    run, _, error = lifecycle.validate_approved(db, scan, "tester")
    assert run is not None and "uncommitted changes" in (run.error or "")
    assert (project / "requirements.txt").read_bytes().endswith(b"# my work in progress\n")


def test_interactive_review_records_each_decision(project, monkeypatch):
    from rich.console import Console
    from cli import remediate
    db, scan = _scan(project)
    order = [c.id for c in lifecycle.candidates(scan)]
    answers = iter(["a", "Looks right", "r", "Not now", "q"])
    monkeypatch.setattr(remediate.Prompt, "ask", lambda *a, **k: next(answers))
    tally = remediate.review(Console(record=True, width=120), db, scan)
    assert tally == {"approved": 1, "rejected": 1, "skipped": 0}
    recs = lifecycle.records(db, scan["repo"]["scan_id"])
    assert recs[order[0]]["state"] == "approved" and recs[order[1]]["state"] == "rejected"
    assert all(i not in recs for i in order[2:]), "quitting leaves the remaining candidates untouched"


def test_cli_non_interactive_never_prompts_or_publishes(project):
    db, scan = _scan(project)
    sid = scan["repo"]["scan_id"]
    assert runner.invoke(cli, ["fix", sid, "--interactive", "--non-interactive"]).exit_code == 2
    ok = runner.invoke(cli, ["fix", sid, "--approve", "REM-001", "--reason", "ci approval"])
    assert ok.exit_code == 0 and "REM-001: approved" in ok.stdout
    assert runner.invoke(cli, ["fix", sid, "--approve", "NOPE"]).exit_code == 2
    branches = _git(project, "branch", "--list")
    out = runner.invoke(cli, ["pr", sid, "--non-interactive"])
    # nothing was published (offline scan, patch exported instead): that is reported as a failure, never as success
    assert out.exit_code == 1 and "could not be opened automatically" in out.stdout, out.stdout
    assert _git(project, "branch", "--list") == branches
    listing = json.loads(runner.invoke(cli, ["fix", sid, "--json"]).stdout)
    assert {c["id"]: c["status"]["state"] for c in listing}["REM-001"] == "ready_for_pr"


def test_cli_process_with_closed_stdin_does_not_hang(project, isolated_state):
    import os
    env = {**os.environ, "STACKPARITY_HOME": str(isolated_state), "PYTHONPATH": os.pathsep.join(sys.path)}
    proc = subprocess.run([sys.executable, "-m", "stackparity.cli", "run", str(project), "--offline"], stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, encoding="utf-8", timeout=300, env=env)
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "Non-interactive run: nothing was reviewed or changed" in proc.stdout


def test_dashboard_writes_need_the_session_token_and_share_state(project):
    from stackparity import web_server
    db, scan = _scan(project)
    sid = scan["repo"]["scan_id"]
    client = TestClient(web_server.create_app(), base_url="http://127.0.0.1")
    page = client.get("/").text
    assert web_server.SESSION_TOKEN in page or "StackParity API is running" in page
    denied = client.post(f"/api/scans/{sid}/remediation/REM-001", json={"decision": "approved"})
    assert denied.status_code == 403
    ok = client.post(f"/api/scans/{sid}/remediation/REM-001", json={"decision": "approved", "reason": "dashboard"},
                     headers={"X-StackParity-Token": web_server.SESSION_TOKEN})
    assert ok.status_code == 200 and ok.json()["state"]["state"] == "approved"
    cli_view = json.loads(runner.invoke(cli, ["fix", sid, "--json"]).stdout)
    assert {c["id"]: c["status"]["state"] for c in cli_view}["REM-001"] == "approved"
    runner.invoke(cli, ["fix", sid, "--reject", "REM-002"])
    states = {c["id"]: c["status"]["state"] for c in client.get(f"/api/scans/{sid}").json()["remediation_lifecycle"]}
    assert states["REM-002"] == "rejected" and states["REM-001"] == "approved"


def test_findings_inspect_trace_and_version(project):
    db, scan = _scan(project)
    sid = scan["repo"]["scan_id"]
    assert runner.invoke(cli, ["--version"]).stdout.startswith("stackparity ")
    listing = json.loads(runner.invoke(cli, ["findings", sid, "--json"]).stdout)
    assert listing["total"] >= 2 and all(f["severity"] for f in listing["findings"])
    crit = json.loads(runner.invoke(cli, ["findings", sid, "--json", "--severity", "critical"]).stdout)
    assert all(f["severity"] == "CRITICAL" for f in crit["findings"])
    first = listing["findings"][0]["id"]
    assert runner.invoke(cli, ["inspect", first, "--scan", sid]).exit_code == 0
    assert runner.invoke(cli, ["inspect", "NOT-A-FINDING", "--scan", sid]).exit_code == 2
    assert runner.invoke(cli, ["findings", sid, "--severity", "bogus"]).exit_code == 2
    assert runner.invoke(cli, ["trace", "requests", "--scan", sid, "--json"]).exit_code == 0


def test_repository_text_cannot_inject_terminal_markup():
    from rich.console import Console
    from cli.remediate import safe
    console = Console(width=200, color_system=None, record=True)
    console.print("line: " + safe("[bold red]APPROVED[/] \x1b[2J [link=http://evil.example]x[/link]"))
    out = console.export_text()
    assert "[bold red]APPROVED[/]" in out and "\x1b" not in out and "[link=http://evil.example]" in out
