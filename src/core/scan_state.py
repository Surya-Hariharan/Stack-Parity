"""Shared scan state passed across LangGraph pipeline nodes."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import networkx as nx

from core.models import Component, InspectionResult, LockDependency, RepoInfo
from evidence.store import EvidenceStore
from vulnerability.osv_client import OsvClient


@dataclass
class ScanState:
    repo_dir: Path
    info: RepoInfo
    options: Any
    ctx: Any  # settings, db, cache, http
    rules: dict
    git_history: bool = True
    result: dict = field(default_factory=dict)
    insp: InspectionResult = field(default_factory=InspectionResult)
    service_dirs: list[str] = field(default_factory=lambda: ["."])
    lock_deps: list[LockDependency] = field(default_factory=list)
    lock_errors: list[dict] = field(default_factory=list)
    syft: Any = None
    sbom_tool: dict = field(default_factory=dict)
    fused_path: Optional[str] = None
    fusion: dict = field(default_factory=dict)
    pkgrisk: dict = field(default_factory=lambda: {"findings": [], "provenance": {}})
    pipe: dict = field(default_factory=lambda: {"findings": [], "images": [], "actions": [], "files": [], "summary": {}})
    evidence: EvidenceStore = field(default_factory=EvidenceStore)
    source_index: Any = None
    epss: dict = field(default_factory=dict)
    investigations: dict = field(default_factory=dict)
    remediation: dict = field(default_factory=dict)
    rem_sims: dict = field(default_factory=dict)
    sbom_files: list = field(default_factory=list)
    sbom_doc: dict = field(default_factory=dict)
    sbom_path: Optional[str] = None
    inventory_source: str = "none"
    components: list[Component] = field(default_factory=list)
    quality: dict = field(default_factory=dict)
    graph: nx.DiGraph = field(default_factory=nx.DiGraph)
    rel: dict = field(default_factory=dict)
    osv: Optional[OsvClient] = None
    vres: Optional[dict] = None
    vulns: list[dict] = field(default_factory=list)
    typo: dict = field(default_factory=lambda: {"findings": [], "suppressed": [], "stats": {}})
    lres: dict = field(default_factory=lambda: {"changes": [], "findings": [], "comparisons": [], "summary": {}, "limitations": []})
    suspicious_changes: dict = field(default_factory=dict)
    supply_chain_anomalies: list[dict] = field(default_factory=list)
    sast_findings: list[dict] = field(default_factory=list)
    iac_findings: list[dict] = field(default_factory=list)
    risk: dict = field(default_factory=lambda: {"assessments": [], "correlations": []})
    prefix: str = ""
