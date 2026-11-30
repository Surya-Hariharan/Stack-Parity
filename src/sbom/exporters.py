"""Format-independent normalized inventory model and versioned SBOM exporters (CycloneDX 1.5, SPDX 2.3)."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

from core.models import Component

OriginKind = Literal["declared", "resolved", "installed", "inferred", "scanner_discovered"]


def _tool_version() -> str:
    try:
        from stackparity import __version__
        return __version__
    except ImportError:
        return "unknown"


def stored_sbom_path(result: dict, artifacts_dir: Path) -> Path:
    """Resolve a persisted scan's generated CycloneDX file inside the configured SBOM store."""
    raw = result.get("sbom_path")
    if not isinstance(raw, str) or not raw:
        raise FileNotFoundError("Scan has no stored SBOM")
    path = Path(raw).resolve()
    scan_id = (result.get("repo") or {}).get("scan_id")
    if not isinstance(scan_id, str) or not path.name.startswith(scan_id + "-"):
        raise FileNotFoundError("SBOM artifact does not belong to this scan")
    if path.parent != (artifacts_dir / "sbom").resolve() or not path.name.endswith(".json") or not path.is_file():
        raise FileNotFoundError("Stored SBOM unavailable in the configured artifact directory")
    return path


class NormalizedComponent(BaseModel):
    bom_ref: str
    name: str
    version: Optional[str] = None
    ecosystem: Optional[str] = None
    purl: Optional[str] = None
    service_dir: str = "."
    origin: OriginKind = "resolved"
    dependency_role: str = "runtime"  # runtime | development | optional
    licenses: list[str] = Field(default_factory=list)
    hashes: list[dict[str, str]] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)


class NormalizedInventory(BaseModel):
    repo_name: str
    commit_sha: str = ""
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    components: list[NormalizedComponent] = Field(default_factory=list)
    edges: list[tuple[str, str]] = Field(default_factory=list)


def from_components(
    components: list[Component],
    repo_name: str,
    commit_sha: str = "",
    sbom_doc: Optional[dict[str, Any]] = None,
) -> NormalizedInventory:
    """Build a format-independent NormalizedInventory from Component models."""
    norm_comps: list[NormalizedComponent] = []
    for c in components:
        if c.is_self:
            continue
        origin: OriginKind = "resolved"
        if not c.version:
            origin = "declared"
        elif c.resolution == "registry-resolved":
            origin = "inferred"
        elif any(s in (c.sources or []) for s in ("syft", "trivy")) and "lockfile" not in (c.sources or []):
            origin = "scanner_discovered"
        role = "development" if c.scope == "dev" else ("optional" if c.scope == "optional" else "runtime")
        norm_comps.append(
            NormalizedComponent(
                bom_ref=c.bom_ref,
                name=c.name,
                version=c.version,
                ecosystem=c.ecosystem,
                purl=c.purl,
                service_dir=c.service_dir or ".",
                origin=origin,
                dependency_role=role,
                licenses=list(c.licenses or []),
                hashes=list(c.hashes or []),
                sources=list(c.sources or []),
            )
        )
    edges: list[tuple[str, str]] = []
    for d in (sbom_doc or {}).get("dependencies") or []:
        ref = d.get("ref")
        for tgt in d.get("dependsOn") or []:
            if ref and tgt:
                edges.append((ref, tgt))
    return NormalizedInventory(repo_name=repo_name, commit_sha=commit_sha, components=norm_comps, edges=edges)


def to_spdx_json(inv: NormalizedInventory) -> dict[str, Any]:
    """Export a NormalizedInventory as an SPDX 2.3 JSON document."""
    doc_ns = f"https://stackparity.dev/spdx/{inv.repo_name}/{uuid.uuid4()}"
    packages = []
    rels = []
    package_ids = {}
    for idx, c in enumerate(inv.components, start=1):
        spdx_id = f"SPDXRef-Package-{idx}"
        pkg: dict[str, Any] = {
            "SPDXID": spdx_id,
            "name": c.name,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": " AND ".join(c.licenses) if c.licenses else "NOASSERTION",
            "licenseDeclared": " AND ".join(c.licenses) if c.licenses else "NOASSERTION",
            "copyrightText": "NOASSERTION",
        }
        if c.version:
            pkg["versionInfo"] = c.version
        if c.purl:
            pkg["externalRefs"] = [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": c.purl,
                }
            ]
        package_ids[c.bom_ref] = spdx_id
        packages.append(pkg)
        rels.append({
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": spdx_id,
        })
    for parent, child in dict.fromkeys(inv.edges):
        if parent in package_ids and child in package_ids:
            rels.append({"spdxElementId": package_ids[parent], "relationshipType": "DEPENDS_ON",
                         "relatedSpdxElement": package_ids[child]})
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": inv.repo_name,
        "documentNamespace": doc_ns,
        "creationInfo": {
            "created": inv.timestamp,
            "creators": [f"Tool: stackparity-{_tool_version()}"],
        },
        "packages": packages,
        "relationships": rels,
    }
