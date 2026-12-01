"""End-to-end contracts: coverage honesty, CLI/dashboard parity, plugins, failure reporting and safe delivery."""
import json
import os
import subprocess
import time
from pathlib import Path

import pytest
from starlette.testclient import TestClient
from typer.testing import CliRunner

from cli.main import app as cli
from core.scan_orchestrator import ScanOptions, run_scan
from reporting.view import coverage, dashboard_view
from stackparity import web_server

runner = CliRunner()


def _write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def polyglot(tmp_path):
    root = tmp_path / "polyglot project é"  # spaces and non-ASCII must work on every platform
    root.mkdir()
    _write(root, "api/requirements.txt", "requests==2.19.0\nflask>=1\n")
    _write(root, "api/app.py", "def f(request):\n    return eval(request.args)\n")
    _write(root, "web/package.json", json.dumps({"name": "web", "dependencies": {"lodash": "4.17.4", "react": "^18.0.0"}}))
    _write(root, "rust/Cargo.toml", '[package]\nname="a"\nversion="0.1.0"\n[dependencies]\nserde="=1.0.0"\n')
    _write(root, "mobile/pubspec.yaml", "name: x\ndependencies:\n  http: ^1.0.0\n")
    _write(root, "native/main.cpp", "int main() { return 0; }\n")
    _write(root, "Dockerfile", "FROM python:latest\n")
    return root


def _scan(path, **kw):
    return run_scan(ScanOptions.for_profile(str(path), offline=True, **kw))


def test_polyglot_inventory_and_support_levels(polyglot):
    before = sorted(p for p in polyglot.rglob("*"))
    result = _scan(polyglot)
    assert result["status"] == "completed", result["errors"]
    versions = {c["name"]: c.get("version") for c in result["components"]}
    assert versions["lodash"] == "4.17.4" and versions["serde"] == "1.0.0" and versions["requests"] == "2.19.0"
    assert "react" in versions and not versions["react"], "a range must stay unresolved, never guessed"
    support = {t["key"]: t["support"] for t in result["inspection"]["technologies"]}
    assert support["PyPI"] == "supported"
    assert support["npm"] == "partial"
    assert support["Pub"] == "detected-but-unsupported"
    assert support["C++"] == "unknown"
    assert not any("not implemented" in line for line in result["limitations"])
    assert sorted(p for p in polyglot.rglob("*")) == before, "scanning is read-only"
    consolidated = json.loads(Path(result["artifacts"]["consolidated"]).read_text(encoding="utf-8"))
    assert consolidated["orchestration"] == result["orchestration"]
    assert consolidated["artifacts"] == result["artifacts"]


def test_json_export_failure_preserves_the_scan_record(polyglot, monkeypatch):
    from config.settings import get_settings
    from reporting import json_exporter
    from storage.database import Database

    calls = []

    def fail_export(result, out_dir, prefix):
        calls.append(result["repo"]["scan_id"])
        raise OSError("test export failure")

    monkeypatch.setattr(json_exporter, "write_all", fail_export)
    result = _scan(polyglot)
    scan_id = result["repo"]["scan_id"]
    saved = Database(get_settings().db_path).load_scan(scan_id)
    assert calls == [scan_id]
    assert saved["status"] == "completed_with_errors"
    assert any(e["stage"] == "export" for e in saved["errors"])
    assert saved["coverage"]["complete"] is False


def test_lockfile_wins_over_manifest(tmp_path):
    _write(tmp_path, "package.json", json.dumps({"name": "a", "dependencies": {"lodash": "^4.0.0"}}))
    _write(tmp_path, "package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "a", "dependencies": {"lodash": "^4.0.0"}}, "node_modules/lodash": {"version": "4.17.21"}}}))
    result = _scan(tmp_path)
    assert [(c["name"], c["version"]) for c in result["components"] if c["name"] == "lodash"] == [("lodash", "4.17.21")]


def test_offline_scan_is_never_reported_as_clean(polyglot):
    result = _scan(polyglot)
    cov = result["coverage"]
    assert cov["vulnerability"]["state"] == "not_assessed" and not cov["complete"]
    assert "NOT assessed" in result["analyst"]["headline"]
    assert result["policy_result"]["coverage_complete"] is False
    shown = runner.invoke(cli, ["scan", str(polyglot), "--offline"])
    assert shown.exit_code == 0 and "not assessed" in shown.stdout and "Incomplete coverage" in shown.stdout
    assert runner.invoke(cli, ["scan", str(polyglot), "--offline", "--require-complete", "-q"]).exit_code == 2
    report = runner.invoke(cli, ["report", result["repo"]["scan_id"]])
    assert "Incomplete coverage" in report.stdout


def test_coverage_states():
    base = {"inventory_source": "syft", "components": []}
    for source, expected in (("ok", "assessed"), ("partial", "partial"), ("stale_cache", "partial"), ("unavailable", "not_assessed"), (None, "not_assessed")):
        result = {**base, "source_status": {"OSV": {"state": source}} if source else {}}
        assert coverage(result)["vulnerability"]["state"] == expected
    assert coverage({**base, "source_status": {"OSV": {"state": "ok"}}})["complete"]
    failed = coverage({**base, "source_status": {"OSV": {"state": "ok"}}, "scanner_status": {"x": {"status": "error", "error": "boom"}}})
    assert not failed["complete"] and "boom" in failed["gaps"][0]


def test_cli_api_and_exports_agree(polyglot):
    cli_out = runner.invoke(cli, ["scan", str(polyglot), "--offline", "--json"])
    assert cli_out.exit_code == 0, cli_out.exception
    summary = json.loads(cli_out.stdout)
    with TestClient(web_server.create_app(), base_url="http://localhost", headers={"X-StackParity-Token": web_server.SESSION_TOKEN}) as client:
        data = client.get(f"/api/scans/{summary['scan_id']}").json()
        view = data["view"]
        assert view["counts"]["components"] == summary["components"]
        assert view["counts"]["non_cve"] == summary["non_cve_findings"] == len(view["non_cve"]["findings"])
        assert view["coverage"] == summary["coverage"]
        assert view["counts"]["graph_nodes"] == len(data["graph"]["nodes"])
        assert {f["category"] for f in view["non_cve"]["findings"]} >= {"sast", "pipeline"}
        sarif = client.get(f"/api/scans/{summary['scan_id']}/export/sarif").json()["runs"][0]
        assert sarif["tool"]["driver"]["name"] == "StackParity"
        assert any(r["properties"]["kind"] == "sast" for r in sarif["results"])
        assert client.get("/api/does-not-exist").status_code == 404
        assert client.post("/api/job", json={"target": str(polyglot), "deep": "yes"}).status_code == 400


def test_diagnostics_never_expose_secrets(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "super-secret-nvd")
    monkeypatch.setenv("LLM_API_KEY", "super-secret-llm")
    with TestClient(web_server.create_app(), base_url="http://localhost", headers={"X-StackParity-Token": web_server.SESSION_TOKEN}) as client:
        response = client.get("/api/diagnostics")
    assert response.status_code == 200 and "super-secret" not in response.text
    info = response.json()
    assert info["credentials"] == {"nvd_api_key": True, "llm_api_key": True}
    assert {t["key"] for t in info["tools"]} >= {"git", "syft", "trivy", "semgrep"}
    parsed = {row["ecosystem"]: row["lockfile parsing"] for row in info["ecosystems"]}
    assert parsed["Dart / Pub"] is False and parsed["Node.js / npm"] is True
    doctor = runner.invoke(cli, ["doctor", "--json"])
    assert doctor.exit_code == 0 and "super-secret" not in doctor.stdout
    assert json.loads(doctor.stdout)["tools"]


def test_missing_external_scanner_falls_back(tmp_path, monkeypatch):
    from config.settings import get_settings
    from sbom import scanner_engine
    settings = get_settings()
    settings.syft_bin = settings.trivy_bin = str(tmp_path / "absent")
    out = scanner_engine.generate_sbom(tmp_path, [], tmp_path / "out", "p", "auto", settings, "x")
    assert out.scanner == "builtin"
    assert [(a["scanner"], a["ok"]) for a in out.attempts] == [("syft", False), ("trivy", False), ("builtin", True)]
    assert all(a["error"] for a in out.attempts[:2])


def test_plugins_extend_and_failures_are_visible(tmp_path, monkeypatch):
    import non_cve.base
    from core import plugins

    class Good:
        name, category = "plugin-rule", "licensing"

        def scan(self, ctx):
            return {"findings": [{"finding_id": "L-1", "title": "Missing licence file", "severity": "LOW"}]}

    class Broken:
        name, category = "plugin-broken", "licensing"

        def scan(self, ctx):
            raise RuntimeError("scanner exploded")

    class Entry:
        def __init__(self, name, fn):
            self.name, self._fn = name, fn

        def load(self):
            return self._fn

    def fail():
        raise ImportError("missing dependency")

    monkeypatch.setattr(non_cve.base, "_SCANNERS", list(non_cve.base._SCANNERS))
    monkeypatch.setattr(plugins, "_entry_points", lambda: [
        Entry("good", lambda: [non_cve.base.register_scanner(s) for s in (Good(), Broken())]), Entry("bad", fail)])
    monkeypatch.setattr(plugins, "_loaded", None)
    result = _scan(tmp_path)
    assert {p["name"]: p["status"] for p in result["plugins"]} == {"good": "loaded", "bad": "error"}
    assert result["scanner_status"]["plugin-broken"]["status"] == "error"
    assert any("plugin-broken" in gap for gap in result["coverage"]["gaps"])
    found = dashboard_view(result)["non_cve"]["findings"]
    assert any(f["category"] == "licensing" for f in found)
    assert any("missing dependency" in line for line in result["limitations"])


def test_large_dependency_graph_is_not_truncated(tmp_path):
    count = 3000
    packages = {"": {"name": "big", "dependencies": {"p0": "1.0.0"}}}
    for i in range(count):
        packages[f"node_modules/p{i}"] = {"version": "1.0.0", **({"dependencies": {f"p{i + 1}": "1.0.0"}} if i + 1 < count else {})}
    _write(tmp_path, "package-lock.json", json.dumps({"lockfileVersion": 3, "packages": packages}))
    _write(tmp_path, "package.json", json.dumps(packages[""]))
    started = time.perf_counter()
    result = _scan(tmp_path)
    elapsed = time.perf_counter() - started
    view = dashboard_view(result)
    assert view["counts"]["components"] == count
    assert view["counts"]["graph_nodes"] >= count and view["counts"]["graph_edges"] >= count
    print(f"\n{count}-package offline scan: {elapsed:.1f}s")


def _git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def git_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_bytes(b"requests==2.19.0\n")
    _git(repo, "init")
    for key, value in (("user.email", "ci@example.com"), ("user.name", "CI"), ("core.autocrlf", "false")):
        _git(repo, "config", key, value)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    return repo


REMEDIATION = {"id": "REM-001", "source_package": "requests", "action": "upgrade", "title": "Upgrade requests",
               "target": {"from": "2.19.0", "to": "2.32.0"}, "finding_ids": [],
               "patch": {"path": "requirements.txt", "diff": "--- a/requirements.txt\n+++ b/requirements.txt\n@@ -1 +1 @@\n-requests==2.19.0\n+requests==2.32.0\n"}}


def _lifecycle_scan(git_repo, scan_id="s1"):
    from config.settings import get_settings
    from storage.database import Database
    db = Database(get_settings().db_path)
    item = {**REMEDIATION, "ecosystem": "PyPI", "changes": [{"package": "requests", "from": "2.19.0", "to": "2.32.3", "kind": "bump"}]}
    db.save_scan({"repo": {"scan_id": scan_id, "url": "local:repo", "name": "repo", "scan_timestamp": "2026-01-01T00:00:00Z", "source": "local",
                           "commit_sha": _git(git_repo, "rev-parse", "HEAD"), "local_path": str(git_repo)},
                  "status": "completed", "summary": {}, "execution_policy": {"mode": "offline", "origin": "test"},
                  "remediation": {"items": [item]}})
    return db, db.load_scan(scan_id)


def test_branch_delivery_requires_approval_and_leaves_checkout_alone(git_repo):
    from remediation import delivery, lifecycle
    assert not hasattr(delivery, "commit_and_create_pr_branch"), "the approval-less branch helper must stay removed"
    (git_repo / "notes.txt").write_text("uncommitted work")
    head, branch = _git(git_repo, "rev-parse", "HEAD"), _git(git_repo, "branch", "--show-current")
    status, branches = _git(git_repo, "status", "--porcelain"), _git(git_repo, "branch", "--list")
    db, scan = _lifecycle_scan(git_repo)
    run, _, error = lifecycle.validate_approved(db, scan, "tester")
    assert run is None and "No approved changes" in error
    lifecycle.decide(db, scan, lifecycle.candidates(scan)[0], "approved", "tester", "ok")
    run, _, error = lifecycle.validate_approved(db, scan, "tester")
    assert error is None and run.patch_applied and "+requests==2.32.3" in run.diff, run.error
    assert _git(git_repo, "rev-parse", "HEAD") == head
    assert _git(git_repo, "branch", "--show-current") == branch
    assert _git(git_repo, "status", "--porcelain") == status
    assert _git(git_repo, "branch", "--list") == branches, "no StackParity branch is left behind"
    assert (git_repo / "requirements.txt").read_bytes() == b"requests==2.19.0\n"
    assert _git(git_repo, "worktree", "list").count("\n") == 0


def test_pr_command_does_nothing_without_authorization(git_repo):
    from config.settings import get_settings
    from storage.database import Database
    Database(get_settings().db_path).save_scan({
        "repo": {"scan_id": "s1", "url": "local:repo", "name": "repo", "scan_timestamp": "2026-01-01T00:00:00Z",
                 "commit_sha": _git(git_repo, "rev-parse", "HEAD"), "local_path": str(git_repo)},
        "status": "completed", "summary": {}, "remediation": {"items": [REMEDIATION]}})
    branches = _git(git_repo, "branch", "--list")
    declined = runner.invoke(cli, ["pr", "s1"], input="n\n")
    assert declined.exit_code == 1 and "No approved changes" in declined.stdout
    preview = runner.invoke(cli, ["fix", "s1"])
    assert preview.exit_code == 0 and "nothing was changed" in preview.stdout
    assert _git(git_repo, "branch", "--list") == branches
    assert (git_repo / "requirements.txt").read_bytes() == b"requests==2.19.0\n"


def test_cli_and_dashboard_share_scan_profiles():
    standard = ScanOptions.for_profile(".")
    deep = ScanOptions.for_profile(".", deep=True)
    offline = ScanOptions.for_profile(".", deep=True, offline=True)
    assert standard.reuse_cached and not standard.use_nvd
    assert deep.use_nvd and deep.use_kev and deep.registry_checks and not deep.reuse_cached
    assert not any((offline.use_nvd, offline.use_kev, offline.registry_checks, offline.metadata_registry))


def test_history_shows_real_repository_and_assessment(tmp_path):
    _write(tmp_path, "requirements.txt", "requests==2.19.0\n")
    result = _scan(tmp_path)
    shown = runner.invoke(cli, ["history"], env={"COLUMNS": "400"})
    assert "not assessed" in shown.stdout and "None" not in shown.stdout
    assert result["repo"]["scan_id"] in shown.stdout


def test_worktree_validation_leaves_no_branch_or_history(git_repo):
    from remediation import lifecycle, worktree_pr
    assert not hasattr(worktree_pr, "validate_and_prepare_worktree"), "the single-proposal path that could push must stay removed"
    db, scan = _lifecycle_scan(git_repo)
    stored = [s["scan_id"] for s in db.list_scans(5)]
    branches = _git(git_repo, "branch", "--list")
    lifecycle.decide(db, scan, lifecycle.candidates(scan)[0], "approved", "tester", "ok")
    run, _, error = lifecycle.validate_approved(db, scan, "tester")
    assert error is None and run.patch_applied and run.error is None
    assert _git(git_repo, "branch", "--list") == branches
    assert [s["scan_id"] for s in db.list_scans(5)] == stored, "the isolated rescan is not stored as a user scan"


def test_components_added_to_external_inventory_keep_their_service(tmp_path):
    from sbom.cyclonedx_validator import normalize_components
    doc = {"components": [{"name": "lodash", "version": "4.17.4", "purl": "pkg:npm/lodash@4.17.4",
                           "properties": [{"name": "stackparity:location:0:path", "value": "web/package.json"}]}]}
    from sbom.builtin_generator import PROP
    doc["components"][0]["properties"][0]["name"] = f"{PROP}:location:0:path"
    (component,) = normalize_components(doc, tmp_path, [".", "web"], tool="syft")
    assert component.service_dir == "web"
    assert not component.is_self, "a declared dependency is not the application itself"


def test_manifest_only_dependency_survives_external_scanner_merge(tmp_path, monkeypatch):
    """An external SBOM that misses a package.json-only dependency must not hide the one the built-in engine found."""
    from sbom import scanner_engine
    from sbom.syft_runner import ScannerResult

    def fake_syft(repo_dir, out_path, settings=None):
        out_path.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [], "dependencies": []}))
        return ScannerResult(ok=True, sbom_path=str(out_path), version="test")

    monkeypatch.setattr(scanner_engine, "run_syft", fake_syft)
    _write(tmp_path, "web/package.json", json.dumps({"name": "web", "dependencies": {"lodash": "4.17.4"}}))
    from core.http import HttpClient, SourceUnavailable

    def unreachable(*args, **kwargs):
        raise SourceUnavailable("network disabled in this test")

    monkeypatch.setattr(HttpClient, "request", unreachable)
    result = run_scan(ScanOptions(url=str(tmp_path), sbom_scanner="syft", use_nvd=False, use_kev=False, registry_checks=False,
                                  metadata_registry=False, investigate=False, remediate=False))
    lodash = [c for c in result["components"] if c["name"] == "lodash"]
    assert lodash and lodash[0]["service_dir"] == "web" and not lodash[0]["is_self"]

def test_capability_matrix_reflects_implementations():
    from ecosystems.registry import ECOSYSTEMS, Ecosystem, capability_matrix
    from remediation.patchers import PATCHABLE, patch_for
    rows = {r["ecosystem"]: r for r in capability_matrix()}
    assert rows["Python / PyPI"]["patch generation"] and rows["Python / PyPI"]["reachability"]
    assert rows["Docker / OCI images"]["pipeline rules"] and not rows["Dart / Pub"]["patch generation"]
    assert PATCHABLE <= set(ECOSYSTEMS)
    ECOSYSTEMS["Toy"] = Ecosystem("Toy", "Toy", "package", patcher=lambda path, text, name, to, kind: text.replace("1", to))
    try:
        assert patch_for("Toy", "toy.txt", "dep 1\n", "dep", "2", "upgrade")["new_text"] == "dep 2\n"
    finally:
        del ECOSYSTEMS["Toy"]
