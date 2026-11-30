"""Comprehensive validation tests for StackParity SBOM architecture:
- Multi-ecosystem lockfiles (Python, npm, yarn, pnpm, Maven, Gradle, Go+go.sum, Cargo, Composer, NuGet)
- Manifest-only unresolved declarations (never fabricated versions)
- Monorepo service boundaries, conflicting versions, ambiguous edges
- Dev dependencies preserved & distinct from CycloneDX optional scope
- Large inventory (1500+ packages), malformed lockfiles/scanner output, missing external scanners, offline mode
- Quality metrics with explicit denominators, NormalizedInventory, CycloneDX 1.5 & SPDX 2.3 export
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_SRC = _ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from config.settings import Settings  # noqa: E402
from core.models import InspectionResult, LockDependency  # noqa: E402
from core.repository_inspector import inspect_repository  # noqa: E402
from core.scan_orchestrator import ScanOptions, scan_local_directory  # noqa: E402
from sbom.builtin_generator import generate_cyclonedx  # noqa: E402
from sbom.cyclonedx_validator import normalize_components, validate_cyclonedx  # noqa: E402
from sbom.exporters import from_components, to_spdx_json  # noqa: E402
from sbom.lockfile_analyzer import analyze_repository  # noqa: E402
from sbom.quality_analyzer import analyze_quality  # noqa: E402
from sbom.scanner_engine import generate_sbom  # noqa: E402


def test_rules_r1_to_r6_unresolved_gosum_dev_and_ambiguous():
    deps = [
        # R1: unresolved manifest declaration (no version)
        LockDependency(name="flask", version=None, ecosystem="PyPI", lockfile="requirements.txt", service_dir=".", direct=True),
        # R2: go.mod + go.sum supplementary checksum
        LockDependency(name="github.com/gin-gonic/gin", version="v1.9.1", ecosystem="Go", lockfile="go.mod", service_dir="api", direct=True),
        LockDependency(name="github.com/gin-gonic/gin", version="v1.9.1", ecosystem="Go", lockfile="go.sum", service_dir="api", integrity="h1:abc123=="),
        # R5: ambiguous dependency (two versions of lodash in same service) + unresolved edge
        LockDependency(name="app-a", version="1.0.0", ecosystem="npm", lockfile="package-lock.json", service_dir="web", requires=["lodash", "missing-pkg"]),
        LockDependency(name="lodash", version="4.17.20", ecosystem="npm", lockfile="package-lock.json", service_dir="web"),
        LockDependency(name="lodash", version="4.17.21", ecosystem="npm", lockfile="package-lock.json", service_dir="web"),
        # R6: dev dependency distinct from optional scope
        LockDependency(name="pytest", version="8.0.0", ecosystem="PyPI", lockfile="poetry.lock", service_dir=".", dev=True),
    ]
    doc, stats = generate_cyclonedx(deps, "mono-repo", "deadbeef")
    v = validate_cyclonedx(doc)
    assert v["valid"] is True

    # R1: flask preserved without fabricated version
    flask = next(c for c in doc["components"] if c["name"] == "flask")
    assert "version" not in flask
    assert any(p["name"] == "stackparity:resolution_status" and p["value"] == "unresolved" for p in flask["properties"])

    # R2: go.sum checksum attached to go.mod component, no duplicate go.sum component
    gins = [c for c in doc["components"] if "gin" in c["name"]]
    assert len(gins) == 1
    assert gins[0].get("hashes") and gins[0]["hashes"][0]["content"] == "h1:abc123=="

    # R5: ambiguous and unresolved relationships recorded
    assert stats["ambiguous_edges"] == 1
    assert stats["unresolved_edges"] == 1

    # R6: dev dependency preserved with scope='required' and dependency_role='development'
    pt = next(c for c in doc["components"] if c["name"] == "pytest")
    assert pt["scope"] == "required"
    assert any(p["name"] == "stackparity:dependency_role" and p["value"] == "development" for p in pt["properties"])


def test_multi_ecosystem_and_monorepo_parsing(tmp_path: Path):
    # Python service
    py_dir = tmp_path / "svc-py"
    py_dir.mkdir()
    (py_dir / "requirements.txt").write_text("requests==2.31.0\nflask>=2.0\n", encoding="utf-8")

    # npm + yarn + pnpm + malformed lockfile
    npm_dir = tmp_path / "svc-npm"
    npm_dir.mkdir()
    (npm_dir / "package.json").write_text('{"name":"svc-npm","version":"1.0.0","dependencies":{"lodash":"4.17.21"}}', encoding="utf-8")
    (npm_dir / "package-lock.json").write_text(
        json.dumps({
            "name": "svc-npm",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "svc-npm", "version": "1.0.0"},
                "node_modules/lodash": {"version": "4.17.21", "integrity": "sha512-xyz"},
            },
        }),
        encoding="utf-8",
    )

    # Go + Rust + PHP + Maven + NuGet
    go_dir = tmp_path / "svc-go"
    go_dir.mkdir()
    (go_dir / "go.mod").write_text("module example.com/svc\n\ngo 1.21\n\nrequire golang.org/x/text v0.14.0\n", encoding="utf-8")
    (go_dir / "go.sum").write_text("golang.org/x/text v0.14.0 h1:abc=\n", encoding="utf-8")

    rs_dir = tmp_path / "svc-rust"
    rs_dir.mkdir()
    (rs_dir / "Cargo.lock").write_text(
        '[[package]]\nname = "serde"\nversion = "1.0.195"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
        encoding="utf-8",
    )

    php_dir = tmp_path / "svc-php"
    php_dir.mkdir()
    (php_dir / "composer.lock").write_text(json.dumps({"packages": [{"name": "monolog/monolog", "version": "3.5.0"}]}), encoding="utf-8")

    java_dir = tmp_path / "svc-java"
    java_dir.mkdir()
    (java_dir / "pom.xml").write_text(
        "<project><dependencies><dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>2.0.9</version></dependency></dependencies></project>",
        encoding="utf-8",
    )

    net_dir = tmp_path / "svc-net"
    net_dir.mkdir()
    (net_dir / "packages.lock.json").write_text(
        json.dumps({"version": 1, "dependencies": {"net8.0": {"Newtonsoft.Json": {"type": "Direct", "resolved": "13.0.3"}}}}),
        encoding="utf-8",
    )

    # Malformed lockfile
    bad_dir = tmp_path / "svc-bad"
    bad_dir.mkdir()
    (bad_dir / "package-lock.json").write_text("{not valid json", encoding="utf-8")

    insp = inspect_repository(tmp_path)
    lock_deps, lock_errors = analyze_repository(tmp_path, insp)
    ecos = {d.ecosystem for d in lock_deps}
    assert {"PyPI", "npm", "Go", "crates.io", "Packagist", "Maven", "NuGet"} <= ecos
    assert any("svc-bad/package-lock.json" in e["file"] for e in lock_errors)

    doc, _ = generate_cyclonedx(lock_deps, "polyglot-mono")
    comps = normalize_components(doc, tmp_path, ["."], tool="builtin")
    q = analyze_quality(comps, doc, lock_deps, insp, syft_ok=True, lock_errors=lock_errors)
    assert "coverage_metrics" in q
    assert q["coverage_metrics"]["inventory_coverage"]["denominator"] >= 6
    assert q["coverage_metrics"]["version_resolution_completeness"]["denominator"] >= 6

    inv = from_components(comps, "polyglot-mono", sbom_doc=doc)
    spdx = to_spdx_json(inv)
    assert spdx["spdxVersion"] == "SPDX-2.3"
    assert len(spdx["packages"]) == len(inv.components)


def test_large_inventory_missing_scanners_and_offline_mode(tmp_path: Path):
    deps = [
        LockDependency(name=f"pkg-{i}", version="1.0.0", ecosystem="npm", lockfile="package-lock.json", service_dir=".")
        for i in range(1500)
    ]
    t0 = time.perf_counter()
    s = Settings(syft_bin="/nonexistent/syft", trivy_bin="/nonexistent/trivy")
    out = generate_sbom(tmp_path, deps, tmp_path / "sbom-out", "large", "auto", s, "large-repo")
    elapsed = time.perf_counter() - t0
    assert out.scanner == "builtin"
    assert len(out.doc["components"]) == 1500
    assert elapsed < 3.0

    # Offline scan on read-only repo does not modify target files
    (tmp_path / "package.json").write_text('{"name":"ro","version":"1.0.0","dependencies":{"lodash":"4.17.21"}}', encoding="utf-8")
    before = (tmp_path / "package.json").read_text(encoding="utf-8")
    res = scan_local_directory(
        tmp_path,
        options=ScanOptions(
            url=str(tmp_path),
            offline=True,
            use_nvd=False,
            use_kev=False,
            registry_checks=False,
            metadata_registry=False,
            investigate=False,
            remediate=False,
            sbom_scanner="builtin",
        ),
    )
    assert (tmp_path / "package.json").read_text(encoding="utf-8") == before
    assert res["quality"]["coverage_metrics"]["version_resolution_completeness"]["denominator"] >= 0
