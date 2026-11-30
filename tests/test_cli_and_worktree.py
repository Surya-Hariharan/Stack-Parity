"""Tests for the Typer+Rich sc-guardian CLI and isolated Git worktree remediation."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from typer.testing import CliRunner

_ROOT = Path(__file__).resolve().parent.parent
_SRC = _ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from cli.main import app  # noqa: E402

runner = CliRunner()

SAFE_ENV = {
    "PATH": os.environ.get("PATH", ""),
    "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
    "COMSPEC": os.environ.get("COMSPEC", ""),
    "TEMP": os.environ.get("TEMP", ""),
    "TMP": os.environ.get("TMP", ""),
}


def _git(args: list[str], cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True, env=SAFE_ENV, shell=False)


def test_cli_doctor_setup_and_auth_status():
    import stackparity
    from packaging.version import Version
    assert Version(stackparity.__version__) >= Version("0.1.0rc1")  # PEP 440; the build reads the same attribute

    res = runner.invoke(app, ["doctor"])
    assert res.exit_code == 0
    assert "StackParity Doctor" in res.stdout

    res_setup = runner.invoke(app, ["setup"])
    assert res_setup.exit_code == 0
    assert "StackParity Optional Scanner Setup" in res_setup.stdout

    res_auth = runner.invoke(app, ["auth", "login", "--status"])
    assert res_auth.exit_code == 0
    assert "Authentication" in res_auth.stdout


def test_cli_init_creates_starter_files(tmp_path: Path):
    res = runner.invoke(app, ["init", str(tmp_path)])
    assert res.exit_code == 0
    assert (tmp_path / "stackparity.toml").exists()
    assert (tmp_path / ".github" / "workflows" / "stackparity.yml").exists()


def test_cli_scan_offline_history_graph_report(tmp_path: Path):
    repo = tmp_path / "sample-app"
    repo.mkdir()
    (repo / "package.json").write_text(
        json.dumps({"name": "sample-app", "version": "1.0.0", "dependencies": {"lodash": "^4.17.21"}}),
        encoding="utf-8",
    )
    (repo / "app.py").write_text("def f(request):\n    return eval(request.args)\n", encoding="utf-8")

    scan_res = runner.invoke(app, ["scan", str(repo), "--offline", "--no-ai", "--json"])
    assert scan_res.exit_code == 0, scan_res.stdout + scan_res.stderr
    data = json.loads(scan_res.stdout)
    scan_id = data["scan_id"]
    assert scan_id
    assert data["standardized_findings"] >= 1

    hist_res = runner.invoke(app, ["history", "--limit", "5", "--json"])
    assert hist_res.exit_code == 0
    assert scan_id in hist_res.stdout

    graph_out = tmp_path / "graph.json"
    graph_res = runner.invoke(app, ["graph", scan_id, "--out", str(graph_out)])
    assert graph_res.exit_code == 0
    assert graph_out.exists()

    sarif_out = tmp_path / "report.sarif"
    rep_res = runner.invoke(app, ["report", scan_id, "--format", "sarif", "--out", str(sarif_out)])
    assert rep_res.exit_code == 0
    assert sarif_out.exists()
    sarif_json = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_json["version"] == "2.1.0"


def test_isolated_worktree_remediation_never_touches_active_dir(tmp_path: Path):
    """An approved npm change is validated in a temporary worktree through the lifecycle; the checkout is never modified."""
    from config.settings import get_settings
    from remediation import lifecycle
    from storage.database import Database
    repo = tmp_path / "wt-repo"
    repo.mkdir()
    pkg_file = repo / "package.json"
    orig_content = '{\n  "name": "wt-repo",\n  "version": "1.0.0",\n  "dependencies": {\n    "lodash": "4.17.20"\n  }\n}\n'
    pkg_file.write_text(orig_content, encoding="utf-8", newline="\n")
    _git(["init"], repo)
    _git(["config", "user.email", "ci@example.com"], repo)
    _git(["config", "user.name", "CI"], repo)
    _git(["config", "core.autocrlf", "false"], repo)
    _git(["add", "."], repo)
    _git(["commit", "-m", "init"], repo)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True).stdout.strip()
    db = Database(get_settings().db_path)
    db.save_scan({"repo": {"scan_id": "wt1", "url": f"local:{repo.as_posix()}", "name": "wt-repo", "scan_timestamp": "2026-01-01T00:00:00Z",
                           "commit_sha": head, "local_path": str(repo), "source": "local"},
                  "status": "completed", "summary": {}, "execution_policy": {"mode": "offline", "origin": "test"},
                  "remediation": {"items": [{"id": "REM-001", "title": "Upgrade lodash", "ecosystem": "npm", "finding_ids": [],
                                             "changes": [{"package": "lodash", "from": "4.17.20", "to": "4.17.21", "kind": "bump"}],
                                             "patch": {"path": "package.json", "diff": "(stored)"}}]}})
    scan = db.load_scan("wt1")
    cand = next(c for c in lifecycle.candidates(scan) if c.id == "REM-001")
    lifecycle.decide(db, scan, cand, "approved", "tester", "reviewed")
    run, files, error = lifecycle.validate_approved(db, scan, "tester")
    assert error is None and run.error is None, (error, run and run.error)
    assert run.patch_applied is True
    assert run.tests_status == "skipped"
    assert run.validation_status == "partially_validated_no_tests"
    assert '"lodash": "4.17.21"' in run.diff
    assert pkg_file.read_text(encoding="utf-8") == orig_content  # active working dir untouched
    assert subprocess.run(["git", "worktree", "list"], cwd=repo, capture_output=True, text=True).stdout.count("\n") == 1
