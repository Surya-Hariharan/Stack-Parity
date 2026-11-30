"""Modular Non-CVE detection framework (Supply-Chain Anomalies, SAST/Taint, IaC)."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol


@dataclass
class ScanContext:
    repo_dir: Path
    components: list[Any] = field(default_factory=list)
    lock_deps: list[Any] = field(default_factory=list)
    inspection: Any = None
    scan_timestamp: str = ""
    http_client: Any = None
    registry_checks: bool = True
    extra: dict[str, Any] = field(default_factory=dict)


class NonCveScanner(Protocol):
    name: str
    category: str

    def scan(self, ctx: ScanContext) -> dict[str, Any]:
        """Return {'findings': list[dict], 'limitations': list[str], 'meta': dict}."""
        ...


_SCANNERS: list[NonCveScanner] = []


def register_scanner(scanner: NonCveScanner) -> NonCveScanner:
    if not any(s.name == scanner.name for s in _SCANNERS):
        _SCANNERS.append(scanner)
    return scanner


def registered_scanners() -> list[NonCveScanner]:
    return list(_SCANNERS)


def run_all_scanners(ctx: ScanContext) -> dict[str, Any]:
    """Execute all registered Non-CVE scanners with per-scanner error isolation."""
    by_category: dict[str, list[dict[str, Any]]] = {}
    limitations: list[str] = []
    meta: dict[str, Any] = {}
    for sc in _SCANNERS:
        try:
            applicable = getattr(sc, "applicable", None)
            if applicable and not applicable(ctx):
                meta[sc.name] = {"status": "skipped", "reason": "No applicable repository inputs"}
                continue
            res = sc.scan(ctx)
            findings = res.get("findings") or []
            by_category.setdefault(sc.category, []).extend(findings)
            limitations.extend(res.get("limitations") or [])
            meta[sc.name] = {"findings": len(findings), "status": "ok", **(res.get("meta") or {})}
        except Exception as exc:
            limitations.append(f"Non-CVE scanner '{sc.name}' failed ({type(exc).__name__}: {str(exc)[:160]}).")
            meta[sc.name] = {"findings": 0, "status": "error", "error": str(exc)[:160]}
    return {"by_category": by_category, "limitations": limitations, "meta": meta}
