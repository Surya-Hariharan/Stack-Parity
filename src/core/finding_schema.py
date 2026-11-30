"""Standardized finding schema shared across all StackParity detection engines.

Every detection engine (OSV/CVE, Suspicious Changes, Supply-Chain Anomaly,
SAST/Taint, IaC/Pipeline, Typosquatting, Package Risk, Lockfile History) can
emit or normalize into ``StandardFinding``. This guarantees consistent:
- distinction between confirmed vulnerabilities and heuristic flags
- severity, confidence, provenance, evidence, and remediation fields
- backward compatibility with existing engine-specific schemas
"""
from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field

Classification = Literal[
    "CONFIRMED_VULNERABILITY",
    "OBSERVED_CHANGE",
    "HEURISTIC_FLAG",
    "CONFIGURATION_RISK",
]

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]
Confidence = Literal["HIGH", "MEDIUM", "LOW"]


class FindingEvidence(BaseModel):
    kind: str = "static"  # static | advisory | git_diff | registry | ast | taint | pipeline
    source: str = ""
    file_path: Optional[str] = None
    line: Optional[int] = None
    snippet: Optional[str] = None
    detail: dict[str, Any] = Field(default_factory=dict)


class StandardFinding(BaseModel):
    finding_id: str
    source_engine: str
    category: str
    rule_id: str = ""
    title: str
    description: str = ""
    classification: Classification = "HEURISTIC_FLAG"
    severity: Severity = "UNKNOWN"
    confidence: Confidence = "MEDIUM"
    confidence_score: float = 0.5
    non_cve: bool = True
    cve_ids: list[str] = Field(default_factory=list)
    advisory_urls: list[str] = Field(default_factory=list)
    provenance: dict[str, Any] = Field(default_factory=dict)
    evidence: list[FindingEvidence] = Field(default_factory=list)
    affected_target: dict[str, Any] = Field(default_factory=dict)
    remediation: dict[str, Any] = Field(default_factory=dict)


_SEV_SET = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"}


def _norm_sev(val: Any, default: str = "UNKNOWN") -> Severity:
    s = str(val or default).upper().strip()
    s = {"MODERATE": "MEDIUM", "INFORMATIONAL": "INFO"}.get(s, s)
    return s if s in _SEV_SET else "UNKNOWN"  # type: ignore[return-value]


def _norm_conf(val: Any, default: str = "MEDIUM") -> tuple[Confidence, float]:
    s = str(val or default).upper().strip()
    if s in ("HIGH", "CONFIRMED"):
        return "HIGH", 0.9
    if s in ("LOW", "WEAK"):
        return "LOW", 0.3
    return "MEDIUM", 0.6


def from_cve_finding(f: dict[str, Any]) -> StandardFinding:
    """Normalize a vulnerability finding from OSV/Trivy correlation."""
    status = f.get("affected_status") or "unknown"
    classification: Classification = (
        "CONFIRMED_VULNERABILITY" if status == "confirmed_affected" else "HEURISTIC_FLAG"
    )
    conf_label: Confidence = "HIGH" if f.get("cross_verified") else "MEDIUM"
    conf_score = 0.95 if f.get("cross_verified") else 0.7
    ev = [
        FindingEvidence(
            kind="advisory",
            source=",".join(f.get("sources") or []),
            detail={
                "primary_id": f.get("primary_id"),
                "affected_status": status,
                "dependency_type": f.get("dependency_type"),
                "source_packages": f.get("source_packages", []),
            },
        )
    ]
    return StandardFinding(
        finding_id=str(f.get("finding_id") or f.get("primary_id") or "VULN-UNKNOWN"),
        source_engine="vulnerability_correlator",
        category="cve",
        rule_id=str(f.get("primary_id") or ""),
        title=f"{f.get('package_name', 'unknown')}@{f.get('installed_version', '?')} ({f.get('primary_id', '')})",
        description=str(f.get("summary") or f.get("affected_status_reason") or ""),
        classification=classification,
        severity=_norm_sev(f.get("severity"), "UNKNOWN"),
        confidence=conf_label,
        confidence_score=conf_score,
        non_cve=False,
        cve_ids=list(f.get("cve_ids") or []),
        advisory_urls=list(f.get("advisory_urls") or []),
        provenance={
            "sources": f.get("sources") or [],
            "cross_verified": bool(f.get("cross_verified")),
            "ecosystem": f.get("ecosystem"),
        },
        evidence=ev,
        affected_target={
            "package_name": f.get("package_name"),
            "installed_version": f.get("installed_version"),
            "ecosystem": f.get("ecosystem"),
            "purl": f.get("purl"),
            "service_dir": f.get("service_dir"),
        },
        remediation={
            "fixed_versions": f.get("fixed_versions") or [],
            "recommended_fix": f.get("recommended_fix"),
            "summary": f"Upgrade to {f['recommended_fix']}" if f.get("recommended_fix") else "Review advisory for mitigation.",
        },
    )


def from_suspicious_finding(f: dict[str, Any]) -> StandardFinding:
    """Normalize a finding from ChangeAnalyzer / SuspiciousChangeAgent."""
    ev_type = str(f.get("evidence_type") or "HEURISTIC_FLAG").upper()
    classification: Classification = (
        "OBSERVED_CHANGE" if ev_type == "OBSERVED_CHANGE" else "HEURISTIC_FLAG"
    )
    conf_label, conf_score = _norm_conf(f.get("confidence"), "MEDIUM")
    ev = [
        FindingEvidence(
            kind="git_diff" if ev_type == "OBSERVED_CHANGE" else "static",
            source=str(f.get("category") or "suspicious_changes"),
            file_path=f.get("affected_file"),
            line=f.get("line_number"),
            snippet=f.get("evidence_excerpt") or f.get("snippet"),
            detail={"introduced_status": f.get("introduced_status"), "commit": f.get("commit")},
        )
    ]
    return StandardFinding(
        finding_id=str(f.get("finding_id") or f.get("id") or "SUSP-UNKNOWN"),
        source_engine="suspicious_changes",
        category=str(f.get("category") or "supply_chain").lower().replace(" ", "_"),
        rule_id=str(f.get("rule_id") or f.get("signal_type") or ""),
        title=str(f.get("title") or f.get("summary") or "Suspicious supply-chain signal"),
        description=str(f.get("description") or f.get("rationale") or ""),
        classification=classification,
        severity=_norm_sev(f.get("severity"), "MEDIUM"),
        confidence=conf_label,
        confidence_score=conf_score,
        non_cve=True,
        provenance={
            "evidence_type": ev_type,
            "introduced_status": f.get("introduced_status"),
            "commit": f.get("commit"),
        },
        evidence=ev,
        affected_target={
            "file_path": f.get("affected_file"),
            "line": f.get("line_number"),
            "package_name": f.get("package_name"),
            "ecosystem": f.get("ecosystem"),
        },
        remediation={
            "summary": str(f.get("remediation") or f.get("recommended_action") or "Inspect the flagged file/change before merging."),
        },
    )


def from_pipeline_finding(f: dict[str, Any]) -> StandardFinding:
    """Normalize a Dockerfile / Compose / CI / IaC finding."""
    conf_label, conf_score = _norm_conf(f.get("confidence"), "HIGH")
    return StandardFinding(
        finding_id=str(f.get("finding_id") or "PIPE-UNKNOWN"),
        source_engine=str(f.get("source_engine") or "pipeline_analysis"),
        category=str(f.get("category") or "pipeline"),
        rule_id=str(f.get("rule_id") or ""),
        title=str(f.get("title") or "Pipeline / IaC configuration risk"),
        description=str(f.get("description") or f.get("rationale") or ""),
        classification="CONFIGURATION_RISK",
        severity=_norm_sev(f.get("severity"), "MEDIUM"),
        confidence=conf_label,
        confidence_score=conf_score,
        non_cve=True,
        provenance={"scanner": f.get("source_engine") or "pipeline_analysis", "rule_id": f.get("rule_id")},
        evidence=[
            FindingEvidence(
                kind="pipeline",
                source=str(f.get("rule_id") or "pipeline"),
                file_path=f.get("file"),
                line=f.get("line"),
                snippet=f.get("snippet"),
            )
        ],
        affected_target={"file_path": f.get("file"), "line": f.get("line")},
        remediation={"summary": str(f.get("remediation") or "Pin versions/digests and enforce least-privilege configuration.")},
    )


def from_generic_non_cve(f: dict[str, Any], source_engine: str, category: str) -> StandardFinding:
    """Normalize a finding from modular Non-CVE scanners (supply-chain anomaly, SAST/taint, IaC)."""
    conf_label, conf_score = _norm_conf(f.get("confidence"), "MEDIUM")
    cls_raw = str(f.get("classification") or "HEURISTIC_FLAG").upper()
    classification: Classification = (
        cls_raw if cls_raw in ("CONFIRMED_VULNERABILITY", "OBSERVED_CHANGE", "HEURISTIC_FLAG", "CONFIGURATION_RISK") else "HEURISTIC_FLAG"  # type: ignore[assignment]
    )
    ev_list = []
    if f.get("evidence"):
        for item in f["evidence"]:
            if isinstance(item, FindingEvidence):
                ev_list.append(item)
            elif isinstance(item, dict):
                ev_list.append(FindingEvidence(**item))
            else:
                ev_list.append(FindingEvidence(kind="static", source=source_engine, snippet=str(item)))
    else:
        ev_list.append(
            FindingEvidence(
                kind=str(f.get("evidence_kind") or "static"),
                source=source_engine,
                file_path=f.get("file_path") or f.get("file"),
                line=f.get("line"),
                snippet=f.get("snippet"),
            )
        )
    return StandardFinding(
        finding_id=str(f.get("finding_id") or "NONCVE-UNKNOWN"),
        source_engine=source_engine,
        category=category,
        rule_id=str(f.get("rule_id") or ""),
        title=str(f.get("title") or "Non-CVE security finding"),
        description=str(f.get("description") or ""),
        classification=classification,
        severity=_norm_sev(f.get("severity"), "MEDIUM"),
        confidence=conf_label,
        confidence_score=conf_score,
        non_cve=True,
        provenance=dict(f.get("provenance") or {"scanner": source_engine}),
        evidence=ev_list,
        affected_target=dict(f.get("affected_target") or {"file_path": f.get("file_path") or f.get("file"), "line": f.get("line"), "package_name": f.get("package_name")}),
        remediation=dict(f.get("remediation") or {"summary": str(f.get("remediation_text") or "Review and remediate the flagged pattern.")}),
    )


def normalize_all_findings(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Produce a deduplicated, standardized list of all findings in a scan result."""
    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def _add(sf: StandardFinding) -> None:
        key = f"{sf.source_engine}:{sf.finding_id}"
        if key not in seen_ids:
            seen_ids.add(key)
            out.append(sf.model_dump())

    for v in result.get("vulnerabilities") or []:
        _add(from_cve_finding(v))
    for p in (result.get("pipeline") or {}).get("findings") or []:
        _add(from_pipeline_finding(p))
    for s in (result.get("suspicious_changes") or {}).get("findings") or []:
        _add(from_suspicious_finding(s))
    for pr in (result.get("package_risk") or {}).get("findings") or []:
        _add(from_generic_non_cve({
            "finding_id": pr.get("finding_id"),
            "rule_id": pr.get("rule_id"),
            "title": pr.get("title"),
            "description": pr.get("rationale") or pr.get("description") or "",
            "severity": pr.get("severity") or "MEDIUM",
            "confidence": "HIGH" if pr.get("rule_id") == "PKG-INT" else "MEDIUM",
            "classification": "OBSERVED_CHANGE" if pr.get("rule_id") == "PKG-INT" else "HEURISTIC_FLAG",
            "package_name": pr.get("subject"),
            "remediation_text": pr.get("remediation") or "Inspect package metadata and pinned integrity.",
        }, "package_risk", "supply_chain"))
    for sa in (result.get("sast_findings") or []):
        _add(from_generic_non_cve(sa, "sast_taint", "sast"))
    for sc in (result.get("supply_chain_anomalies") or []):
        _add(from_generic_non_cve(sc, "supply_chain_anomaly", "supply_chain"))
    for iac in (result.get("iac_findings") or []):
        _add(from_generic_non_cve(iac, "iac_scanner", "iac"))
    for plug in (result.get("plugin_findings") or []):
        _add(from_generic_non_cve(plug, str(plug.get("source_engine") or "plugin"), str(plug.get("category") or "plugin")))
    risks = {a.get("finding_id"): a for a in result.get("risk_assessments") or []}
    for t in (result.get("typosquatting") or []):
        _add(from_generic_non_cve({
            "finding_id": t.get("finding_id"), "title": f"{t.get('package_name')} resembles {t.get('similar_to')}",
            "description": t.get("why_flagged") or "Name similarity is a signal, not proof of malice.",
            "severity": (risks.get(t.get("finding_id")) or {}).get("label") or "UNKNOWN", "confidence": t.get("evidence_strength"),
            "classification": "HEURISTIC_FLAG", "package_name": t.get("package_name"),
            "remediation_text": "Confirm the package name is the intended one.",
        }, "typosquatting", "typosquatting"))
    for c in (result.get("lockfile_changes") or []):
        if c.get("classification") in ("normal_update", "insufficient_baseline"):
            continue
        _add(from_generic_non_cve({
            "finding_id": c.get("finding_id"), "title": f"{str(c.get('change_type')).replace('_', ' ')}: {c.get('package_name')}",
            "description": " ".join(c.get("reasons") or []), "severity": (risks.get(c.get("finding_id")) or {}).get("label") or "UNKNOWN",
            "confidence": c.get("evidence_strength"), "classification": "OBSERVED_CHANGE", "file_path": c.get("file"),
            "package_name": c.get("package_name"), "remediation_text": "Verify the lockfile change was intentional.",
        }, "lockfile_history", "lockfile_history"))
    return out
