"""Design tokens, typography, and semantic theme helpers for StackParity.

Provides consistent severity styling, status indicators, SVG icons, and global CSS
aligned with the Slate/Obsidian palette in .streamlit/config.toml.
"""
from __future__ import annotations

from typing import Optional

import streamlit as st

# Semantic Severity Palette (WCAG 2.1 AA contrast on #0B0F17 / #111827)
SEV_COLORS: dict[Optional[str], str] = {
    "CRITICAL": "#EF4444",
    "HIGH": "#F97316",
    "MEDIUM": "#EAB308",
    "LOW": "#38BDF8",
    "INFORMATIONAL": "#94A3B8",
    "UNKNOWN": "#64748B",
    None: "#64748B",
}

SEV_BG_COLORS: dict[Optional[str], str] = {
    "CRITICAL": "rgba(239, 68, 68, 0.14)",
    "HIGH": "rgba(249, 115, 22, 0.14)",
    "MEDIUM": "rgba(234, 179, 8, 0.14)",
    "LOW": "rgba(56, 189, 248, 0.14)",
    "INFORMATIONAL": "rgba(148, 163, 184, 0.14)",
    "UNKNOWN": "rgba(100, 116, 139, 0.14)",
    None: "rgba(100, 116, 139, 0.14)",
}

SEV_BORDER_COLORS: dict[Optional[str], str] = {
    "CRITICAL": "rgba(239, 68, 68, 0.35)",
    "HIGH": "rgba(249, 115, 22, 0.35)",
    "MEDIUM": "rgba(234, 179, 8, 0.35)",
    "LOW": "rgba(56, 189, 248, 0.35)",
    "INFORMATIONAL": "rgba(148, 163, 184, 0.30)",
    "UNKNOWN": "rgba(100, 116, 139, 0.30)",
    None: "rgba(100, 116, 139, 0.30)",
}

SEV_RANK: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFORMATIONAL": 0,
    "UNKNOWN": 0,
}

# Plain-text severity indicators (emoji-free, safe for widgets/dataframes)
RISK_ICON: dict[Optional[str], str] = {
    "CRITICAL": "[CRIT]",
    "HIGH": "[HIGH]",
    "MEDIUM": "[MED]",
    "LOW": "[LOW]",
    "INFORMATIONAL": "[INFO]",
    "UNKNOWN": "[UNK]",
    None: "[UNK]",
}

STATUS_COLORS: dict[str, tuple[str, str, str]] = {
    # status -> (text_color, bg_color, border_color)
    "completed": ("#10B981", "rgba(16, 185, 129, 0.14)", "rgba(16, 185, 129, 0.35)"),
    "completed_with_errors": ("#EAB308", "rgba(234, 179, 8, 0.14)", "rgba(234, 179, 8, 0.35)"),
    "failed": ("#EF4444", "rgba(239, 68, 68, 0.14)", "rgba(239, 68, 68, 0.35)"),
    "running": ("#38BDF8", "rgba(56, 189, 248, 0.14)", "rgba(56, 189, 248, 0.35)"),
    "cache": ("#A78BFA", "rgba(167, 139, 250, 0.14)", "rgba(167, 139, 250, 0.35)"),
    "default": ("#94A3B8", "rgba(148, 163, 184, 0.14)", "rgba(148, 163, 184, 0.30)"),
}

SHIELD_SVG = (
    '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" '
    'stroke="#3B82F6" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" '
    'style="flex-shrink:0;">'
    '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
    '<path d="m9 12 2 2 4-4"/>'
    "</svg>"
)


def inject_theme_css() -> None:
    """Inject global typography, card surfaces, and spacing overrides."""
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

        html, body, [class*="css"] {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
        }
        code, pre, .stCode, [data-testid="stCode"] {
            font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace !important;
        }

        /* Compact main container spacing */
        .block-container {
            padding-top: 1.5rem !important;
            padding-bottom: 2rem !important;
            max-width: 1360px;
        }

        /* Headings */
        h1, h2, h3, h4 {
            font-weight: 600 !important;
            letter-spacing: -0.02em !important;
            color: #F1F5F9 !important;
        }

        /* Metric cards */
        [data-testid="stMetric"] {
            background-color: #111827;
            border: 1px solid #1E293B;
            border-radius: 8px;
            padding: 12px 14px;
            font-variant-numeric: tabular-nums;
        }
        [data-testid="stMetricLabel"] {
            font-size: 12px !important;
            font-weight: 500 !important;
            color: #94A3B8 !important;
        }
        [data-testid="stMetricValue"] {
            font-size: 22px !important;
            font-weight: 600 !important;
            color: #F1F5F9 !important;
        }

        /* Sidebar refinement */
        [data-testid="stSidebar"] {
            background-color: #0F1522 !important;
            border-right: 1px solid #1E293B !important;
        }
        [data-testid="stSidebarNav"] a {
            border-radius: 6px;
            font-size: 13.5px;
            font-weight: 500;
        }

        /* Expanders and containers */
        [data-testid="stExpander"] {
            background-color: #111827;
            border: 1px solid #1E293B !important;
            border-radius: 8px !important;
        }

        /* Tables */
        [data-testid="stDataFrame"] {
            border: 1px solid #1E293B;
            border-radius: 8px;
            overflow: hidden;
        }

        /* Tabs */
        .stTabs [data-baseweb="tab-list"] {
            gap: 6px;
            border-bottom: 1px solid #1E293B;
        }
        .stTabs [data-baseweb="tab"] {
            font-size: 13px;
            font-weight: 500;
            padding: 8px 14px;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def text_badge(label: Optional[str]) -> str:
    """Plain-text severity badge safe for widgets that do not render raw HTML."""
    key = (label or "UNKNOWN").upper()
    return key if key != "UNKNOWN" else "n/a"


def severity_pill_html(label: Optional[str]) -> str:
    """HTML pill badge for rendering inside markdown or HTML contexts."""
    key = (label or "UNKNOWN").upper()
    color = SEV_COLORS.get(key, "#94A3B8")
    bg = SEV_BG_COLORS.get(key, "rgba(148, 163, 184, 0.14)")
    border = SEV_BORDER_COLORS.get(key, "rgba(148, 163, 184, 0.30)")
    return (
        f'<span style="display:inline-block; font-size:11px; font-weight:600; line-height:1; '
        f'padding:3px 8px; border-radius:9999px; color:{color}; background-color:{bg}; '
        f'border:1px solid {border}; vertical-align:middle; letter-spacing:0.4px;">'
        f'{key}</span>'
    )


def status_pill_html(status: str, display_name: Optional[str] = None) -> str:
    """HTML status pill badge (e.g. completed, with errors, from cache)."""
    clean_key = status.lower().replace(" ", "_")
    color, bg, border = STATUS_COLORS.get(clean_key, STATUS_COLORS["default"])
    text = display_name or status.replace("_", " ").title()
    return (
        f'<span style="display:inline-block; font-size:11px; font-weight:600; line-height:1; '
        f'padding:3px 8px; border-radius:9999px; color:{color}; background-color:{bg}; '
        f'border:1px solid {border}; vertical-align:middle;">'
        f'{text}</span>'
    )
