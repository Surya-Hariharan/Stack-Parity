"""Review tiers of remediation proposals.

Branch creation, commits, pushes and pull requests happen only through ``remediation.lifecycle`` (approval bound to the scan,
revision and patch) and ``remediation.worktree_pr.run_isolated``. The former one-click ``commit_and_create_pr_branch`` was
removed because it committed changes without that binding.
"""
from __future__ import annotations

from typing import Optional


def get_remediation_severity_tier(rem: dict, vulns: Optional[list[dict]] = None) -> tuple[str, str]:
    """Review tier of a proposal, used to order review work. Every tier requires explicit approval before delivery.

    Returns (automation_tier, severity_label): ('automated', 'Low/Medium') for routine upgrades or
    ('manual_review', 'High/Critical').
    """
    prio = rem.get("priority", "P3")
    if prio in ("P0", "P1"):
        return "manual_review", "High/Critical"

    # Also check severities of individual findings fixed by this remediation
    if vulns:
        finding_ids = set(rem.get("finding_ids", []))
        for v in vulns:
            if v.get("finding_id") in finding_ids:
                sev = str(v.get("severity", "")).upper()
                if sev in ("CRITICAL", "HIGH"):
                    return "manual_review", "High/Critical"

    return "automated", "Low/Medium"
