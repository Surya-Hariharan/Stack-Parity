"""Layer 1 Non-CVE Scanner: Supply-Chain Anomaly, Tarball-vs-Git Comparison & Registry Intelligence."""
from __future__ import annotations

import math
import re
from typing import Any

from non_cve.base import ScanContext, register_scanner

_OBFUSCATION_PATTERNS = [
    (re.compile(r"\beval\s*\(|new\s+Function\s*\(|\bexec\s*\("), "SC-OBF-001", "Dynamic code execution in package/install script", "HIGH"),
    (re.compile(r"atob\s*\(|Buffer\.from\s*\([^,]+,\s*['\"]base64['\"]\)|base64\s+-d"), "SC-OBF-002", "Base64 payload decoding in script", "HIGH"),
    (re.compile(r"(?:curl|wget|Invoke-WebRequest|fetch)\s+[^\n]*\|\s*(?:sh|bash|zsh|pwsh|powershell)"), "SC-RCE-001", "Remote script pipe-to-shell execution", "CRITICAL"),
    (re.compile(r"(?:\.ssh/|\.aws/credentials|\.npmrc|\.pypirc|GITHUB_TOKEN|NPM_TOKEN|AWS_SECRET_ACCESS_KEY)"), "SC-EXF-001", "Credential or secret file access in package metadata/script", "HIGH"),
]


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


class SupplyChainAnomalyScanner:
    name = "supply_chain_anomaly"
    category = "supply_chain"

    def scan(self, ctx: ScanContext) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        limitations: list[str] = []
        checked = 0

        for comp in ctx.components:
            if getattr(comp, "is_self", False):
                continue
            checked += 1
            pkg = getattr(comp, "name", "") or "unknown"
            eco = getattr(comp, "ecosystem", "") or "unknown"
            ver = getattr(comp, "version", "") or ""
            resolved = getattr(comp, "resolved_url", None) or ""
            src_type = getattr(comp, "source_type", None) or ""
            ext_refs = getattr(comp, "external_refs", None) or []
            integrity = getattr(comp, "integrity", None) or {}
            install_script = bool(getattr(comp, "install_script", False))

            # 1. Tarball-vs-Git / Source Repository Verification
            has_vcs = any((r.get("type") in ("vcs", "repository", "source")) and r.get("url") for r in ext_refs if isinstance(r, dict))
            if src_type in ("url", "git") and resolved:
                findings.append({
                    "finding_id": f"SC-SRC-{len(findings) + 1:03d}",
                    "rule_id": "SC-TARBALL-001",
                    "title": f"Non-registry / mutable {src_type} dependency source for {pkg}",
                    "description": (
                        f"{pkg}@{ver} ({eco}) resolves from '{resolved}' instead of an immutable registry release. "
                        "Tarball-vs-Git integrity cannot be guaranteed by registry checksums."
                    ),
                    "classification": "OBSERVED_CHANGE",
                    "severity": "HIGH" if src_type == "url" else "MEDIUM",
                    "confidence": "HIGH",
                    "package_name": pkg,
                    "snippet": resolved[:240],
                    "provenance": {"scanner": self.name, "ecosystem": eco, "source_type": src_type},
                    "remediation_text": f"Pin {pkg} to a verified registry release with an integrity hash.",
                })
            elif ext_refs and not has_vcs and install_script:
                findings.append({
                    "finding_id": f"SC-VCS-{len(findings) + 1:03d}",
                    "rule_id": "SC-TARBALL-002",
                    "title": f"Package {pkg} has install scripts but no verifiable VCS source link",
                    "description": (
                        f"{pkg}@{ver} ({eco}) executes install-time scripts and lacks a declared source repository reference, "
                        "preventing tarball-vs-Git source auditing."
                    ),
                    "classification": "HEURISTIC_FLAG",
                    "severity": "HIGH",
                    "confidence": "MEDIUM",
                    "package_name": pkg,
                    "provenance": {"scanner": self.name, "ecosystem": eco},
                    "remediation_text": f"Audit the published tarball for {pkg}@{ver} before installing.",
                })

            # 2. Registry Integrity & Attestation Anomalies
            if integrity.get("status") == "mismatch":
                findings.append({
                    "finding_id": f"SC-INT-{len(findings) + 1:03d}",
                    "rule_id": "SC-INTEGRITY-001",
                    "title": f"Lockfile digest mismatch against registry for {pkg}@{ver}",
                    "description": "The lockfile integrity hash differs from the upstream package registry digest (possible tarball tampering or cache poisoning).",
                    "classification": "OBSERVED_CHANGE",
                    "severity": "CRITICAL",
                    "confidence": "HIGH",
                    "package_name": pkg,
                    "provenance": {"scanner": self.name, "integrity": integrity},
                    "remediation_text": f"Re-verify {pkg}@{ver} lockfile checksums and inspect recent registry releases.",
                })

        # 3. Inspect lockfile-embedded scripts / resolved URLs for obfuscated payloads
        for dep in ctx.lock_deps:
            meta = getattr(dep, "meta", None) or {}
            script_text = " ".join(str(v) for k, v in meta.items() if "script" in k.lower() and v)
            if not script_text:
                continue
            for pat, rule_id, title, sev in _OBFUSCATION_PATTERNS:
                m = pat.search(script_text)
                if m:
                    findings.append({
                        "finding_id": f"SC-BEH-{len(findings) + 1:03d}",
                        "rule_id": rule_id,
                        "title": f"{title} ({dep.name})",
                        "description": f"Suspicious behavioral pattern detected in lockfile metadata for {dep.name}@{dep.version or '?'}.",
                        "classification": "HEURISTIC_FLAG",
                        "severity": sev,
                        "confidence": "MEDIUM",
                        "package_name": dep.name,
                        "file_path": getattr(dep, "lockfile", None),
                        "snippet": m.group(0)[:200],
                        "provenance": {"scanner": self.name, "ecosystem": dep.ecosystem},
                        "remediation_text": f"Inspect {dep.lockfile} and package {dep.name} before running package manager install scripts.",
                    })
            if len(script_text) > 120 and _shannon_entropy(script_text) > 5.0:
                findings.append({
                    "finding_id": f"SC-ENT-{len(findings) + 1:03d}",
                    "rule_id": "SC-OBF-003",
                    "title": f"High-entropy obfuscated script in {dep.name}",
                    "description": f"Install script metadata for {dep.name} has unusually high Shannon entropy ({_shannon_entropy(script_text):.2f}).",
                    "classification": "HEURISTIC_FLAG",
                    "severity": "HIGH",
                    "confidence": "MEDIUM",
                    "package_name": dep.name,
                    "file_path": getattr(dep, "lockfile", None),
                    "snippet": script_text[:160],
                    "provenance": {"scanner": self.name, "entropy": round(_shannon_entropy(script_text), 2)},
                    "remediation_text": "Decode and review the obfuscated script or replace the dependency.",
                })

        return {
            "findings": findings,
            "limitations": limitations,
            "meta": {"components_checked": checked, "lock_deps_checked": len(ctx.lock_deps), "findings": len(findings)},
        }


register_scanner(SupplyChainAnomalyScanner())
