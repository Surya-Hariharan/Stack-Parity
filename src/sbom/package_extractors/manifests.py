"""Declaration files (package.json, pyproject.toml, Cargo.toml, composer.json) for services that have no lockfile.

Only an exactly pinned requirement yields a version. A range is recorded with ``version=None`` so it appears in the
inventory as unresolved; a version is never guessed. These records are all direct dependencies.
"""
from __future__ import annotations

import json
import re
from typing import Optional

from core.models import LockDependency
from sbom.package_extractors.common import classify_source, make_purl, normalize_name

try:
    import tomllib
except ImportError:  # pragma: no cover
    import tomli as tomllib  # type: ignore

_SEMVER = re.compile(r"^=?\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$")
_PEP508 = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$")


def _record(eco: str, name: str, spec: str, path: str, service_dir: str, version: Optional[str], dev: bool, section: str) -> LockDependency:
    source = classify_source(spec) if (":" in spec or spec.startswith((".", "/"))) else "registry"
    return LockDependency(name=normalize_name(eco, name) if eco == "PyPI" else name, version=version, ecosystem=eco,
                          purl=make_purl(eco, name, version), lockfile=path, service_dir=service_dir, direct=True,
                          dev=True if dev else None, record=f"{section}: {name} {spec}".strip()[:200],
                          source_type=source if source != "unknown" else "registry", meta={"declared": spec[:100]})


def _exact(spec: str) -> Optional[str]:
    m = _SEMVER.match(spec.strip())
    return m.group(1) if m else None


def parse_package_json(text: str, lockfile: str, service_dir: str, **_) -> list[LockDependency]:
    data = json.loads(text)
    out, seen = [], set()
    for section, dev in (("dependencies", False), ("optionalDependencies", False), ("devDependencies", True)):
        for name, spec in (data.get(section) or {}).items():
            if name in seen or not isinstance(spec, str) or spec.startswith("workspace:"):
                continue
            seen.add(name)
            out.append(_record("npm", name, spec, lockfile, service_dir, _exact(spec), dev, section))
    return out


def parse_composer_json(text: str, lockfile: str, service_dir: str, **_) -> list[LockDependency]:
    data = json.loads(text)
    out = []
    for section, dev in (("require", False), ("require-dev", True)):
        for name, spec in (data.get(section) or {}).items():
            if "/" not in name or not isinstance(spec, str):  # platform requirements such as php or ext-json
                continue
            out.append(_record("Packagist", name, spec, lockfile, service_dir, _exact(spec), dev, section))
    return out


def parse_cargo_toml(text: str, lockfile: str, service_dir: str, **_) -> list[LockDependency]:
    data = tomllib.loads(text)
    out = []
    for section, dev in (("dependencies", False), ("build-dependencies", False), ("dev-dependencies", True)):
        for name, value in (data.get(section) or {}).items():
            table = value if isinstance(value, dict) else {"version": value}
            if table.get("path") or table.get("workspace"):
                continue
            spec = str(table.get("version") or table.get("git") or "")
            # in Cargo only "=x.y.z" is an exact pin; a bare "x.y.z" is a caret range
            version = _exact(spec) if spec.startswith("=") else None
            out.append(_record("crates.io", str(table.get("package") or name), spec, lockfile, service_dir, version, dev, section))
    return out


def parse_pyproject(text: str, lockfile: str, service_dir: str, **_) -> list[LockDependency]:
    data = tomllib.loads(text)
    project = data.get("project") or {}
    declared: list[tuple[str, bool, str]] = [(d, False, "dependencies") for d in project.get("dependencies") or []]
    for group, deps in (project.get("optional-dependencies") or {}).items():
        declared += [(d, False, f"optional-dependencies.{group}") for d in deps]
    for group, deps in (data.get("dependency-groups") or {}).items():
        declared += [(d, True, f"dependency-groups.{group}") for d in deps if isinstance(d, str)]
    out = []
    for dep, dev, section in declared:
        m = _PEP508.match(dep.split(";", 1)[0])
        if not m:
            continue
        spec = m.group(2).strip()
        pin = re.match(r"^={2,3}\s*([A-Za-z0-9.!+_-]+)$", spec)
        out.append(_record("PyPI", m.group(1), spec, lockfile, service_dir, pin.group(1) if pin else None, dev, section))
    poetry = (data.get("tool") or {}).get("poetry") or {}
    for section, dev in (("dependencies", False), ("dev-dependencies", True)):
        for name, value in (poetry.get(section) or {}).items():
            if name.lower() == "python":
                continue
            table = value if isinstance(value, dict) else {"version": value}
            if table.get("path"):
                continue
            spec = str(table.get("version") or table.get("git") or "")
            out.append(_record("PyPI", name, spec, lockfile, service_dir, _exact(spec), dev, f"tool.poetry.{section}"))
    return out
