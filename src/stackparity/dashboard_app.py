"""StackParity dashboard entry point (packaged inside the wheel so 'stackparity dashboard' works from pipx/uv/PyPI installs)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

# Ensure parent package directory (src/ in dev or site-packages in wheel) is on sys.path
_PKG_PARENT = str(Path(__file__).resolve().parent.parent)
if _PKG_PARENT not in sys.path:
    sys.path.insert(0, _PKG_PARENT)

import streamlit as st  # noqa: E402

from ui.pages import (  # noqa: E402
    fixes_page,
    graph_page,
    pipeline_page,
    remediation_page,
    reports_page,
    sbom_page,
    suspicious_page,
    vulns_page,
)
from ui.state import get_active_scan, list_recent_scans, load_scan_from_db  # noqa: E402
from ui.theme import SHIELD_SVG, inject_theme_css  # noqa: E402

st.set_page_config(
    page_title="StackParity",
    page_icon=":material/security:",
    layout="wide",
    initial_sidebar_state="expanded",
)

NAVIGATION_PAGES = {
    "Security Analysis": [
        st.Page(vulns_page.render, title="Vulnerability Findings", icon=":material/security:", url_path="vulnerabilities", default=True),
        st.Page(sbom_page.render, title="SBOM Explorer", icon=":material/inventory_2:", url_path="sbom"),
        st.Page(graph_page.render, title="Dependency Graph", icon=":material/account_tree:", url_path="graph"),
        st.Page(suspicious_page.render, title="Non-CVE & Changes", icon=":material/warning:", url_path="suspicious"),
        st.Page(pipeline_page.render, title="Pipeline & Containers", icon=":material/deployed_code:", url_path="pipeline"),
    ],
    "Remediation & Reports": [
        st.Page(remediation_page.render, title="Remediation", icon=":material/build:", url_path="remediation"),
        st.Page(fixes_page.render, title="Fix Report", icon=":material/task_alt:", url_path="fixes"),
        st.Page(reports_page.render, title="Reports & Exports", icon=":material/description:", url_path="reports"),
    ],
}


def main() -> None:
    inject_theme_css()

    recent_scans = list_recent_scans(15)
    if get_active_scan() is None:
        init_id = (os.environ.get("STACKPARITY_INITIAL_SCAN_ID") or os.environ.get("SC_GUARDIAN_INITIAL_SCAN_ID") or "").strip()
        if init_id:
            load_scan_from_db(init_id)
        elif recent_scans:
            load_scan_from_db(recent_scans[0]["scan_id"])

    with st.sidebar:
        st.markdown(
            f"<div style='font-size:17px; font-weight:700; color:#F1F5F9; display:flex; align-items:center; gap:8px; margin-bottom:2px;'>"
            f"{SHIELD_SVG}<span>StackParity</span>"
            "</div>",
            unsafe_allow_html=True,
        )
        st.caption("Post-CLI review · Static analysis")

        if recent_scans:
            active = get_active_scan()
            active_id = (active or {}).get("repo", {}).get("scan_id")
            scan_ids = [s["scan_id"] for s in recent_scans]
            idx = scan_ids.index(active_id) if active_id in scan_ids else 0
            selected_id = st.selectbox(
                "Active Scan",
                options=scan_ids,
                index=idx,
                format_func=lambda sid: next(
                    (f"{s.get('repo_name') or 'repo'} · {(s.get('commit_sha') or '')[:7] or sid[:8]}" for s in recent_scans if s["scan_id"] == sid),
                    sid,
                ),
                key="sidebar_scan_selector",
            )
            if selected_id and selected_id != active_id:
                load_scan_from_db(selected_id)
                st.rerun()

    pg = st.navigation(NAVIGATION_PAGES)
    pg.run()


if __name__ == "__main__":
    main()
