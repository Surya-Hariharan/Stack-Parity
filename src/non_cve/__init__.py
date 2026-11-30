"""Modular Non-CVE scanner registry and built-in layers."""
from __future__ import annotations

from non_cve.base import NonCveScanner, ScanContext, register_scanner, registered_scanners, run_all_scanners
from non_cve import iac, sast, supply_chain  # noqa: F401  (registers built-in scanners)

__all__ = ["NonCveScanner", "ScanContext", "register_scanner", "registered_scanners", "run_all_scanners"]
