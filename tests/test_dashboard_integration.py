"""Cross-interface checks over real persisted results in a temporary application home."""
import json
import time

import pytest
from starlette.testclient import TestClient
from typer.testing import CliRunner

from cli.main import app as cli
from stackparity import web_server
from sbom.exporters import stored_sbom_path


def test_offline_monorepo_dashboard_and_exports(tmp_path, monkeypatch):
    import requests
    calls = []
    def deny(*args, **kwargs):
        calls.append(True)
        raise AssertionError("Offline scan attempted HTTP")
    monkeypatch.setattr(requests.Session, "request", deny)
    from config import settings
    monkeypatch.setattr(settings, "_DEFAULT_BASE", tmp_path / "state")
    root = tmp_path / "project"
    root.mkdir()
    (root / "requirements.txt").write_text("example==1.0\n")
    service = root / "web"
    service.mkdir()
    (service / "package.json").write_text(json.dumps({"name":"web", "dependencies":{"react":"18.3.1"}}))
    (service / "package-lock.json").write_text(json.dumps({"lockfileVersion":3,"packages":{
        "":{"name":"web","dependencies":{"react":"18.3.1"}},
        "node_modules/react":{"version":"18.3.1"}}}))
    monkeypatch.chdir(root)
    runner = CliRunner()
    res = runner.invoke(cli, ["scan", "--offline", "--deep", "--json"])
    assert res.exit_code == 0, res.exception
    sid = json.loads(res.stdout)["scan_id"]
    with TestClient(web_server.create_app(), base_url="http://localhost", headers={"X-StackParity-Token": web_server.SESSION_TOKEN}) as client:
        data = client.get("/api/scans/latest").json()
        assert data["repo"]["scan_id"] == sid
        assert data["status"] == "completed", data.get("errors")
        assert data["source_status"]["OSV"]["state"] == "offline"
        assert set(data["inspection"]["ecosystems"]) >= {"PyPI", "npm"}
        assert data["graph"]["edges"], (data["graph"], data["sbom_tool"], data["lockfile_errors"])
        assert data["sbom"]["fused_validation"]["valid"]
        exported = runner.invoke(cli, ["sbom", sid])
        assert exported.exit_code == 0
        assert json.loads(exported.stdout) == client.get(f"/api/scans/{sid}/export/sbom").json()
        for kind in ("sarif", "vex", "html", "markdown", "consolidated", "vulnerabilities"):
            assert client.get(f"/api/scans/{sid}/export/{kind}").status_code == 200
        assert client.get("/api/scans?limit=-1").status_code == 400
        assert client.post("/api/job", json={}, headers={"Origin":"https://other.invalid"}).status_code == 403
        assert client.post("/api/job", content="{}").status_code == 415
        assert client.get("/api/health", headers={"host":"other.invalid"}).status_code == 400
        assert client.post("/api/job", json={"target":str(root),"offline":True}).status_code == 202
        assert client.request("DELETE", "/api/job", json={}).status_code == 202
        for _ in range(200):
            job = client.get("/api/job").json()
            if job["status"] != "cancelling":
                break
            time.sleep(.05)
        assert job["status"] == "cancelled", job
    assert not calls
    assert set(root.iterdir()) == {root/"requirements.txt", service}


def test_sbom_export_confined(tmp_path):
    outside = tmp_path / "private.json"
    outside.write_text("{}")
    with pytest.raises(FileNotFoundError):
        stored_sbom_path({"sbom_path":str(outside)}, tmp_path)


def test_dashboard_remediation_contract(tmp_path, monkeypatch):
    from config import settings
    monkeypatch.setattr(settings, "_DEFAULT_BASE", tmp_path)
    db = web_server._db()
    sid = "review"
    item = {"id":"REM-1", "fingerprint":"proposal-one", "title":"Update example",
            "action":"upgrade", "source_package":"example", "target":{"from":"1","to":"2"},
            "finding_ids":[], "ecosystem":"PyPI", "patch":{"diff":"patch preview"}}
    db.save_scan({"repo":{"scan_id":sid, "url":"local:fixture","name":"fixture","scan_timestamp":"2020-01-01T00:00:00Z",
                          "commit_sha":"test"}, "status":"completed","summary":{}, "remediation":{"items":[item]}})
    db.save_remediation_run(sid, item["id"], {"status":"unvalidated","tests":"skipped"})
    with TestClient(web_server.create_app(), base_url="http://localhost", headers={"X-StackParity-Token": web_server.SESSION_TOKEN}) as client:
        path = f"/api/scans/{sid}/remediation/REM-1"
        assert client.post(path, json={"decision":"invalid"}).status_code == 400
        assert client.post(path, json={"decision":"approved"}, headers={"X-StackParity-Token": "wrong"}).status_code == 403
        # a proposal without concrete changes is a recommendation: it cannot be approved for automatic application
        assert client.post(path, json={"decision":"approved","reason":"Reviewed patch"}).status_code == 409
        assert client.post(path, json={"decision":"rejected","reason":"Not wanted"}).status_code == 200
        result = client.get(f"/api/scans/{sid}").json()
        assert {c["id"]: c["status"]["state"] for c in result["remediation_lifecycle"]}["REM-1"] == "rejected"
        assert result["remediation_runs"]["REM-1"]["tests"] == "skipped"
        draft = client.get(path + "/preview")
        assert draft.status_code == 200 and "example" in draft.text


def test_registry_discovers_new_adapter(monkeypatch):
    from ecosystems.registry import classify_manifest, Ecosystem, ECOSYSTEMS
    monkeypatch.setitem(ECOSYSTEMS, "test-eco", Ecosystem("test-eco", "Test", "package", lockfiles=("example.lock",)))
    assert classify_manifest("example.lock") == ("lockfile", "test-eco")
    assert classify_manifest("Project.CSPROJ") == ("manifest", "NuGet")


def test_unknown_advisory_evidence():
    from core.finding_schema import from_cve_finding
    finding = from_cve_finding({"primary_id": "example"})
    assert finding.classification == "HEURISTIC_FLAG"
    assert finding.severity == "UNKNOWN"
    assert finding.provenance["sources"] == []
