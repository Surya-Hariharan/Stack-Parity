"""Authoritative read model over a scan result: assessment coverage and every derived number a client displays.

The CLI summary, the policy gate, the reports and the dashboard all read these functions, so none of them computes its
own security figures. Works on persisted results (including scans stored by earlier versions) and never invents values:
a stage that did not run is reported as ``not_assessed``, not as zero findings.
"""
from __future__ import annotations

from typing import Any, Optional

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
_SEV_RANK = {s: len(SEVERITIES) - i for i, s in enumerate(SEVERITIES)}
_SEV_RANK["UNKNOWN"] = 0
NON_CVE_LABELS = {"supply_chain": "Supply chain", "suspicious_change": "Suspicious change", "sast": "SAST", "iac": "IaC",
                  "pipeline": "Pipeline & container", "typosquatting": "Typosquatting", "lockfile_history": "Lockfile history"}
_OSV_REASONS = {
    "offline": "Offline scan: no advisory database was queried.",
    "unavailable": "OSV could not be reached.",
    "failed": "Vulnerability correlation failed.",
    "not_queried": "No component had a known ecosystem and version to query.",
    "partial": "OSV answered for only some packages.",
    "stale_cache": "Some advisories came from an expired local cache.",
}


def coverage(result: dict) -> dict[str, Any]:
    """What this scan actually assessed. ``complete`` is True only when nothing material was skipped."""
    gaps: list[str] = []
    state = ((result.get("source_status") or {}).get("OSV") or {}).get("state") or "unrecorded"
    unscanned = (result.get("vuln_coverage") or {}).get("unscanned_components") or 0
    if state == "ok":
        vuln = "partial" if unscanned else "assessed"
        reason = f"{unscanned} component(s) could not be queried." if unscanned else ""
    elif state in ("partial", "stale_cache"):
        vuln, reason = "partial", _OSV_REASONS[state]
    else:
        vuln, reason = "not_assessed", _OSV_REASONS.get(state, "No advisory source status was recorded.")
    if vuln != "assessed":
        gaps.append(f"Known vulnerabilities {vuln.replace('_', ' ')}: {reason}")

    source = result.get("inventory_source")
    unresolved = sum(1 for c in result.get("components") or [] if c.get("type") not in ("file", "container") and not c.get("version") and not c.get("is_self"))
    technologies = (result.get("inspection") or {}).get("technologies") or []
    uncovered = [t["name"] for t in technologies if t.get("support") in ("detected-but-unsupported", "unknown")]
    if source in (None, "", "none"):
        inventory = "not_assessed"
        gaps.append("Dependency inventory not assessed: no SBOM was generated.")
    elif unresolved or uncovered:
        inventory = "partial"
        if unresolved:
            gaps.append(f"{unresolved} dependency declaration(s) have no resolved version.")
        if uncovered and source == "builtin":
            gaps.append("Not inventoried by the built-in engine: " + ", ".join(uncovered) + ".")
    else:
        inventory = "assessed"
    for e in result.get("errors") or []:
        gaps.append(f"Stage '{e.get('stage')}' failed: {str(e.get('error'))[:200]}")
    for name, meta in (result.get("scanner_status") or {}).items():
        if meta.get("status") == "error":
            gaps.append(f"Scanner '{name}' failed: {meta.get('error')}")
    if (result.get("inspection") or {}).get("truncated"):
        gaps.append("Repository file walk was truncated.")
    return {"vulnerability": {"state": vuln, "source_state": state, "reason": reason, "unscanned_components": unscanned},
            "inventory": {"state": inventory, "source": source or "unrecorded", "unresolved": unresolved},
            "complete": not gaps, "gaps": gaps}


def _sev(value: Any) -> str:
    s = str(value or "UNKNOWN").upper()
    s = {"MODERATE": "MEDIUM", "INFORMATIONAL": "INFO"}.get(s, s)
    return s if s in SEVERITIES else "UNKNOWN"


def _standardized(result: dict) -> list[dict]:
    from core.finding_schema import normalize_all_findings
    return normalize_all_findings(result)


def non_cve_findings(result: dict) -> list[dict]:
    """Every non-CVE finding from every engine, in one flat shape, highest severity first."""
    risks = {a["finding_id"]: a for a in result.get("risk_assessments") or []}
    out = []
    for f in _standardized(result):
        if not f.get("non_cve"):
            continue
        ev = (f.get("evidence") or [{}])[0]
        target = f.get("affected_target") or {}
        category = {"pipeline_analysis": "pipeline", "suspicious_changes": "suspicious_change", "package_risk": "supply_chain",
                    "sast_taint": "sast", "supply_chain_anomaly": "supply_chain", "iac_scanner": "iac"}.get(f["source_engine"], f["category"])
        a = risks.get(f["finding_id"]) or {}
        out.append({"uid": f"{f['source_engine']}:{f['finding_id']}", "finding_id": f["finding_id"], "category": category,
                    "category_label": NON_CVE_LABELS.get(category, category.replace("_", " ").title()), "engine": f["source_engine"],
                    "rule_id": f.get("rule_id") or "", "title": f.get("title") or "Finding", "description": f.get("description") or "",
                    "classification": f.get("classification"), "confidence": f.get("confidence"), "severity": _sev(f.get("severity")),
                    "file": ev.get("file_path") or target.get("file_path"), "line": ev.get("line") or target.get("line"),
                    "package": target.get("package_name"), "snippet": ev.get("snippet"),
                    "recommendation": (f.get("remediation") or {}).get("summary"), "risk": a.get("label"), "priority": a.get("priority")})
    out.sort(key=lambda x: (-_SEV_RANK[x["severity"]], x["category"], x["uid"]))
    return out


def dashboard_view(result: dict, approvals: Optional[dict] = None) -> dict[str, Any]:
    vulns = result.get("vulnerabilities") or []
    components = result.get("components") or []
    approvals = approvals if approvals is not None else (result.get("approvals") or {})
    by_sev = {s: 0 for s in SEVERITIES}
    for v in vulns:
        by_sev[_sev(v.get("severity"))] += 1
    total = len(vulns)

    from reporting.counts import package_components
    packages = package_components(components)
    ecosystems: dict[str, int] = {}
    for c in packages:
        name = c.get("ecosystem") or c.get("purl_type") or "unknown"
        ecosystems[name] = ecosystems.get(name, 0) + 1

    risks = {a["finding_id"]: a for a in result.get("risk_assessments") or []}
    ranked = sorted(vulns, key=lambda v: (-((risks.get(v.get("finding_id")) or {}).get("score") or 0), -_SEV_RANK[_sev(v.get("severity"))], str(v.get("primary_id"))))
    top = [{"finding_id": v.get("finding_id"), "primary_id": v.get("primary_id"), "package_name": v.get("package_name"),
            "installed_version": v.get("installed_version"), "ecosystem": v.get("ecosystem"), "severity": _sev(v.get("severity")),
            "cvss_score": v.get("cvss_score"), "fixed_version": (v.get("fixed_versions") or [None])[0],
            "risk": (risks.get(v.get("finding_id")) or {}).get("label"), "priority": (risks.get(v.get("finding_id")) or {}).get("priority"),
            "score": (risks.get(v.get("finding_id")) or {}).get("score")} for v in ranked[:8]]

    other = non_cve_findings(result)
    by_category: dict[str, int] = {}
    for f in other:
        by_category[f["category"]] = by_category.get(f["category"], 0) + 1

    graph = result.get("graph") or {}
    nodes = graph.get("nodes") or []
    relationships = graph.get("relationships") or {}
    tiers: dict[str, str] = {}
    for n in nodes:
        kinds = (relationships.get(n["id"]) or {}).values()
        tiers[n["id"]] = "root" if n.get("kind") == "root" else "direct" if any(str(k).startswith("direct") for k in kinds) else "other"
    vulnerable: dict[str, int] = {}
    for v in vulns:
        for ref in {*(v.get("component_refs") or []), v.get("component_ref")}:
            if ref:
                vulnerable[ref] = vulnerable.get(ref, 0) + 1

    items = (result.get("remediation") or {}).get("items") or []
    pipeline = result.get("pipeline") or {}
    return {
        "coverage": coverage(result),
        "counts": {"components": len(packages), "vulnerabilities": total, "non_cve": len(other), "remediations": len(items),
                   "graph_nodes": len(nodes), "graph_edges": len(graph.get("edges") or []), "pipeline": len(pipeline.get("findings") or [])},
        "severity": [{"severity": s, "count": by_sev[s], "percent": round(100 * by_sev[s] / total) if total else 0} for s in SEVERITIES],
        "exposure": {"direct": sum(str(v.get("dependency_type", "")).startswith("direct") for v in vulns),
                     "transitive": sum(v.get("dependency_type") == "transitive" for v in vulns),
                     "fixable": sum(bool(v.get("fixed_versions")) for v in vulns), "kev": sum(bool(v.get("kev")) for v in vulns)},
        "ecosystems": [{"name": k, "count": c, "percent": round(100 * c / len(packages))} for k, c in sorted(ecosystems.items(), key=lambda kv: (-kv[1], kv[0]))],
        "top_findings": top,
        "non_cve": {"findings": other, "by_category": [{"category": k, "label": NON_CVE_LABELS.get(k, k.replace("_", " ").title()), "count": c}
                                                      for k, c in sorted(by_category.items(), key=lambda kv: (-kv[1], kv[0]))]},
        "graph": {"tiers": tiers, "vulnerable": vulnerable, "direct": sum(t == "direct" for t in tiers.values()),
                  "other": sum(t == "other" for t in tiers.values())},
        "pipeline": {"files_analysed": (pipeline.get("summary") or {}).get("files_analysed", len(pipeline.get("files") or [])),
                     "critical_high": sum(_sev(f.get("severity")) in ("CRITICAL", "HIGH") for f in pipeline.get("findings") or []),
                     "container_assets": len(pipeline.get("container_assets") or [])},
        "remediation": {"total": len(items), "high_priority": sum(i.get("priority") in ("P0", "P1") for i in items),
                        "approved": sum((approvals.get(i.get("fingerprint")) or {}).get("state") == "approved" for i in items),
                        "with_patch": sum(bool((i.get("patch") or {}).get("diff")) for i in items)},
    }
