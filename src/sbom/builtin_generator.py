"""Built-in rule-based SBOM generator: lockfile/manifest records -> CycloneDX 1.5 JSON.

First-class baseline capability requiring no external binaries (Syft/Trivy).
Supports npm/yarn/pnpm, pip/poetry/uv/Pipfile, Go, Cargo, Composer, NuGet, Maven, Gradle.

Refined Rules (R1-R6):
  R1  Preserve unresolved manifest dependencies (no fabricated version; tagged resolution_status=unresolved)
  R2  Use go.sum as supplementary checksum evidence for go.mod components rather than duplicate inventory
  R3  One component per (service_dir, ecosystem, normalized_name, version); repeats merge lockfile locations
  R4  Component identity is PURL (or ecosystem:name); distinct services keep distinct bom-refs
  R5  Record resolved edges plus explicit unresolved and ambiguous dependency relationships
  R6  Distinguish development/build dependencies from CycloneDX optional scope and preserve them for security analysis
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from core.models import LockDependency
from sbom.package_extractors.common import make_purl, normalize_name, parse_purl

TOOL_NAME = "stackparity-rule-engine"
TOOL_VERSION = "1.1"
PROP = "stackparity"


def _parse_integrity_hash(integrity: Optional[str]) -> list[dict[str, str]]:
    if not integrity:
        return []
    if integrity.startswith("sha512-"):
        return [{"alg": "SHA-512", "content": integrity[7:]}]
    if integrity.startswith("sha256-"):
        return [{"alg": "SHA-256", "content": integrity[7:]}]
    if integrity.startswith("h1:"):
        return [{"alg": "SHA-256", "content": integrity}]
    if ":" in integrity:
        alg, val = integrity.split(":", 1)
        return [{"alg": alg.upper(), "content": val}]
    return []


def generate_cyclonedx(
    lock_deps: list[LockDependency],
    repo_name: str,
    commit_sha: str = "",
    own_version: Optional[str] = None,
) -> tuple[dict, dict]:
    """Return (cyclonedx_document, stats). Never raises on odd records."""
    stats: dict = {
        "records": len(lock_deps),
        "skipped_unpinned": 0,  # kept for backward-compatible stat consumers
        "unresolved_declarations": 0,
        "go_sum_enriched": 0,
        "skipped_go_sum": 0,
        "merged_duplicates": 0,
        "edges": 0,
        "ambiguous_edges": 0,
        "unresolved_edges": 0,
        "ambiguous_relationship_details": [],
        "unresolved_relationship_details": [],
    }
    has_go_mod = {d.service_dir for d in lock_deps if d.lockfile.endswith("go.mod")}

    # R2: index go.sum integrity hashes as supplementary checksum evidence
    go_sum_hashes: dict[tuple[str, str, str], str] = {}
    for d in lock_deps:
        if d.lockfile.endswith("go.sum") and d.version and d.integrity:
            go_sum_hashes[(d.service_dir, normalize_name(d.ecosystem, d.name), d.version)] = d.integrity

    comps: dict[tuple, dict] = {}
    meta: dict[tuple, LockDependency] = {}
    used_refs: set[str] = set()

    for d in lock_deps:
        if d.lockfile.endswith("go.sum") and d.service_dir in has_go_mod:
            stats["skipped_go_sum"] += 1  # R2: supplementary checksums merged onto go.mod components
            continue

        is_resolved = bool(d.version)
        if not is_resolved:
            stats["skipped_unpinned"] += 1
            stats["unresolved_declarations"] += 1

        ver_key = d.version or "__unresolved__"
        key = (d.service_dir, d.ecosystem, normalize_name(d.ecosystem, d.name), ver_key)
        if key in comps:
            stats["merged_duplicates"] += 1  # R3
            c = comps[key]
            n = sum(1 for p in c["properties"] if p["name"].startswith(f"{PROP}:location:"))
            if not any(p["value"] == d.lockfile for p in c["properties"] if p["name"].startswith(f"{PROP}:location:")):
                c["properties"].append({"name": f"{PROP}:location:{n}:path", "value": d.lockfile})
            if d.direct:
                _set_prop(c, f"{PROP}:direct", "true")
            if d.dev:
                _set_prop(c, f"{PROP}:dev", "true")
                _set_prop(c, f"{PROP}:dependency_role", "development")
            continue

        purl = d.purl or (make_purl(d.ecosystem, d.name, d.version) if is_resolved else None)
        pp = parse_purl(purl) if purl else None
        ref = purl or f"{d.ecosystem}:{d.name}@{d.version or 'unresolved'}"
        if ref in used_refs:  # R4
            ref = f"{ref}#{d.service_dir}"
        used_refs.add(ref)

        props = [
            {"name": f"{PROP}:package:foundBy", "value": f"{TOOL_NAME}:{d.lockfile.rsplit('/', 1)[-1]}"},
            {"name": f"{PROP}:location:0:path", "value": d.lockfile},
            {"name": f"{PROP}:service", "value": d.service_dir},
            {"name": f"{PROP}:resolution_status", "value": "resolved" if is_resolved else "unresolved"},
            {"name": f"{PROP}:origin", "value": "resolved" if is_resolved else "declared"},
        ]
        c: dict = {
            "bom-ref": ref,
            "type": "library",
            "name": pp["name"] if pp else d.name,
            "properties": props,
        }
        if is_resolved and d.version:
            c["version"] = d.version  # R1: never fabricate version for unresolved declarations
        if pp and pp.get("namespace"):
            c["group"] = pp["namespace"]
        if purl:
            c["purl"] = purl

        # R6: distinguish development dependencies from CycloneDX optional scope
        if d.dev:
            c["scope"] = "required"
            props.append({"name": f"{PROP}:dev", "value": "true"})
            props.append({"name": f"{PROP}:dependency_role", "value": "development"})
        else:
            c["scope"] = "required"
            props.append({"name": f"{PROP}:dependency_role", "value": "runtime"})

        if d.direct:
            props.append({"name": f"{PROP}:direct", "value": "true"})
        if d.integrity:
            props.append({"name": f"{PROP}:integrity", "value": d.integrity})
            hashes = _parse_integrity_hash(d.integrity)
            if hashes:
                c["hashes"] = hashes
        elif d.ecosystem == "Go" and d.version:
            gs = go_sum_hashes.get((d.service_dir, normalize_name(d.ecosystem, d.name), d.version))
            if gs:
                stats["go_sum_enriched"] += 1
                props.append({"name": f"{PROP}:go_sum_integrity", "value": gs})
                hashes = _parse_integrity_hash(gs)
                if hashes:
                    c["hashes"] = hashes

        if d.resolved:
            props.append({"name": f"{PROP}:resolved", "value": d.resolved[:300]})
        comps[key] = c
        meta[key] = d

    # R5: relationships recorded by lockfiles + explicit ambiguous/unresolved tracking
    by_name: dict[tuple, list[str]] = {}
    for key, c in comps.items():
        by_name.setdefault((key[0], key[1], key[2]), []).append(c["bom-ref"])
    dependsOn: dict[str, list[str]] = {c["bom-ref"]: [] for c in comps.values()}
    for key, d in meta.items():
        parent = comps[key]["bom-ref"]
        for req in d.requires or []:
            cands = [r for r in by_name.get((d.service_dir, d.ecosystem, normalize_name(d.ecosystem, req)), []) if r != parent]
            if len(cands) == 1:
                if cands[0] not in dependsOn[parent]:
                    dependsOn[parent].append(cands[0])
                    stats["edges"] += 1
            elif len(cands) > 1:
                stats["ambiguous_edges"] += 1
                if len(stats["ambiguous_relationship_details"]) < 50:
                    stats["ambiguous_relationship_details"].append({
                        "parent": parent,
                        "requires": req,
                        "candidates": len(cands),
                    })
            else:
                stats["unresolved_edges"] += 1
                if len(stats["unresolved_relationship_details"]) < 50:
                    stats["unresolved_relationship_details"].append({
                        "parent": parent,
                        "requires": req,
                    })

    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "description": "StackParity built-in rule-based SBOM generator (lockfile/manifest parsing)",
                    }
                ]
            },
            "component": {
                "bom-ref": f"app:{repo_name}",
                "type": "application",
                "name": repo_name,
                **({"version": commit_sha[:12]} if commit_sha else {}),
            },
            "properties": [
                {"name": f"{PROP}:generator", "value": "lockfile rules R1-R6 (see sbom/builtin_generator.py)"},
                {"name": f"{PROP}:unresolved_declarations", "value": str(stats["unresolved_declarations"])},
                {"name": f"{PROP}:ambiguous_edges", "value": str(stats["ambiguous_edges"])},
                {"name": f"{PROP}:unresolved_edges", "value": str(stats["unresolved_edges"])},
            ],
        },
        "components": list(comps.values()),
        "dependencies": [{"ref": ref, "dependsOn": deps} for ref, deps in dependsOn.items()],
    }
    return doc, stats


def _set_prop(c: dict, name: str, value: str) -> None:
    for p in c["properties"]:
        if p["name"] == name:
            p["value"] = value
            return
    c["properties"].append({"name": name, "value": value})
