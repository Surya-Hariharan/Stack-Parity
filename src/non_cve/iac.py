"""Layer 3 Non-CVE Scanner: Infrastructure-as-Code (Kubernetes, Terraform, Helm) security rules."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from core.repository_inspector import safe_read_text, walk_repo
from non_cve.base import ScanContext, register_scanner

_K8S_KINDS = {"Pod", "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job", "CronJob"}

_TF_RULES: list[tuple[re.Pattern[str], str, str, str, str]] = [
    (re.compile(r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]'), "IAC-TF-001", "Terraform security group open to 0.0.0.0/0", "HIGH",
     "Restrict ingress CIDR blocks to trusted IP ranges."),
    (re.compile(r'acl\s*=\s*"public-read(?:-write)?"'), "IAC-TF-002", "Public S3 bucket ACL configured", "CRITICAL",
     "Set S3 bucket ACL to 'private' and enforce public access blocks."),
    (re.compile(r'storage_encrypted\s*=\s*false|encrypted\s*=\s*false'), "IAC-TF-003", "Unencrypted storage resource in Terraform", "HIGH",
     "Enable encryption at rest (encrypted = true / storage_encrypted = true)."),
    (re.compile(r'"Action"\s*:\s*"\*"[^}]*"Resource"\s*:\s*"\*"', re.S), "IAC-TF-004", "Wildcard IAM policy (*:*) in Terraform", "CRITICAL",
     "Scope IAM actions and resources to least-privilege."),
]


def _scan_k8s_doc(rel_path: str, doc: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not isinstance(doc, dict) or doc.get("kind") not in _K8S_KINDS:
        return out
    spec = doc.get("spec") or {}
    if "template" in spec and isinstance(spec["template"], dict):
        spec = spec["template"].get("spec") or {}
    if not isinstance(spec, dict):
        return out

    if spec.get("hostNetwork") or spec.get("hostPID") or spec.get("hostIPC"):
        out.append({
            "finding_id": f"IAC-K8S-{len(out) + 1:03d}",
            "rule_id": "IAC-K8S-001",
            "title": "Kubernetes Pod shares host namespace (hostNetwork/hostPID/hostIPC)",
            "description": f"{doc.get('kind')} in {rel_path} enables host-level namespace sharing.",
            "classification": "CONFIGURATION_RISK",
            "severity": "HIGH",
            "confidence": "HIGH",
            "file_path": rel_path,
            "evidence_kind": "pipeline",
            "remediation_text": "Disable hostNetwork, hostPID, and hostIPC unless strictly required.",
        })

    for c in (spec.get("containers") or []) + (spec.get("initContainers") or []):
        if not isinstance(c, dict):
            continue
        cname = c.get("name", "container")
        sc = c.get("securityContext") or {}
        if sc.get("privileged") is True:
            out.append({
                "finding_id": f"IAC-K8S-{len(out) + 1:03d}",
                "rule_id": "IAC-K8S-002",
                "title": f"Privileged Kubernetes container '{cname}'",
                "description": f"Container '{cname}' in {rel_path} runs with privileged: true.",
                "classification": "CONFIGURATION_RISK",
                "severity": "CRITICAL",
                "confidence": "HIGH",
                "file_path": rel_path,
                "evidence_kind": "pipeline",
                "remediation_text": "Set privileged: false and drop unnecessary Linux capabilities.",
            })
        if sc.get("allowPrivilegeEscalation") is True:
            out.append({
                "finding_id": f"IAC-K8S-{len(out) + 1:03d}",
                "rule_id": "IAC-K8S-003",
                "title": f"Privilege escalation allowed on container '{cname}'",
                "description": f"Container '{cname}' in {rel_path} allows privilege escalation.",
                "classification": "CONFIGURATION_RISK",
                "severity": "HIGH",
                "confidence": "HIGH",
                "file_path": rel_path,
                "evidence_kind": "pipeline",
                "remediation_text": "Set allowPrivilegeEscalation: false.",
            })
        img = str(c.get("image") or "")
        if img and (":" not in img.split("/")[-1] or img.endswith(":latest")) and "@sha256:" not in img:
            out.append({
                "finding_id": f"IAC-K8S-{len(out) + 1:03d}",
                "rule_id": "IAC-K8S-004",
                "title": f"Unpinned Kubernetes container image '{img}'",
                "description": f"Container '{cname}' in {rel_path} uses an unpinned or ':latest' image tag.",
                "classification": "CONFIGURATION_RISK",
                "severity": "MEDIUM",
                "confidence": "HIGH",
                "file_path": rel_path,
                "evidence_kind": "pipeline",
                "remediation_text": "Pin container images to an immutable version tag or @sha256 digest.",
            })
    return out


class IacSecurityScanner:
    name = "iac_scanner"
    category = "iac"

    def scan(self, ctx: ScanContext) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        files_scanned = 0
        for rel_path, size in walk_repo(ctx.repo_dir):
            if size > 512 * 1024:
                continue
            ext = Path(rel_path).suffix.lower()
            if ext not in (".tf", ".yaml", ".yml"):
                continue
            text = safe_read_text(ctx.repo_dir, rel_path, max_bytes=512 * 1024)
            if not text:
                continue
            files_scanned += 1
            if ext == ".tf":
                for pat, rule_id, title, sev, rem in _TF_RULES:
                    for m in pat.finditer(text):
                        ln = text.count("\n", 0, m.start()) + 1
                        findings.append({
                            "finding_id": f"IAC-TF-{len(findings) + 1:03d}",
                            "rule_id": rule_id,
                            "title": title,
                            "description": f"Terraform security rule {rule_id} matched in {rel_path}:{ln}.",
                            "classification": "CONFIGURATION_RISK",
                            "severity": sev,
                            "confidence": "HIGH",
                            "file_path": rel_path,
                            "line": ln,
                            "snippet": m.group(0).strip()[:200],
                            "evidence_kind": "pipeline",
                            "remediation_text": rem,
                        })
            elif ext in (".yaml", ".yml") and "kind:" in text:
                try:
                    for doc in yaml.safe_load_all(text):
                        if isinstance(doc, dict):
                            findings.extend(_scan_k8s_doc(rel_path, doc))
                except yaml.YAMLError:
                    pass
        return {"findings": findings, "limitations": [], "meta": {"files_scanned": files_scanned, "findings": len(findings)}}


register_scanner(IacSecurityScanner())
