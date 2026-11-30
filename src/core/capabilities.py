"""One registry of the external tools StackParity can use.

``doctor``, ``setup`` and the dashboard diagnostics all read it, so a tool (built-in or added by a plugin) is described
exactly once. Detection only looks for the executable; it never runs repository code and never installs anything.
"""
from __future__ import annotations

import importlib.util
import platform
import shutil
import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from config.settings import Settings


@dataclass(frozen=True)
class Tool:
    key: str
    label: str
    purpose: str
    required: bool = False
    fallback: str = ""  # what happens when it is absent
    executable: Optional[Callable[[Settings], str]] = None  # defaults to ``key``
    install: dict[str, list[str]] = field(default_factory=dict)  # platform.system().lower() -> argv
    source: str = ""


TOOLS: dict[str, Tool] = {}


def register_tool(tool: Tool) -> Tool:
    TOOLS[tool.key] = tool
    return tool


def _brew_winget(brew: str, winget_id: str) -> dict[str, list[str]]:
    return {"windows": ["winget", "install", "--exact", "--id", winget_id], "darwin": ["brew", "install", brew], "linux": ["brew", "install", brew]}


register_tool(Tool("git", "Git", "repository history, remote cloning, isolated worktree remediation",
                   fallback="local folders are scanned without history; remote scans and fix --apply are unavailable", source="https://git-scm.com"))
register_tool(Tool("syft", "Syft", "external SBOM generation", fallback="built-in SBOM engine", executable=lambda s: s.syft_bin,
                   install=_brew_winget("syft", "Anchore.Syft"), source="Anchore.Syft (winget) / Homebrew"))
register_tool(Tool("trivy", "Trivy", "external SBOM generation and container image analysis", fallback="built-in SBOM engine; images are not scanned",
                   executable=lambda s: s.trivy_bin, install=_brew_winget("trivy", "AquaSecurity.Trivy"), source="AquaSecurity.Trivy (winget) / Homebrew"))
register_tool(Tool("semgrep", "Semgrep", "additional static analysis rules (online scans only)", fallback="built-in AST and pattern rules",
                   install={"windows": [sys.executable, "-m", "pip", "install", "semgrep"], "darwin": ["brew", "install", "semgrep"],
                            "linux": [sys.executable, "-m", "pip", "install", "semgrep"]}, source="PyPI (semgrep) / Homebrew"))
register_tool(Tool("gh", "GitHub CLI", "opening pull requests", fallback="stackparity pr is unavailable; patches can still be exported",
                   install=_brew_winget("gh", "GitHub.cli"), source="GitHub.cli (winget) / Homebrew"))
register_tool(Tool("docker", "Docker", "running a repository's tests in a sandbox during fix validation", fallback="tests are reported as unavailable",
                   source="https://docs.docker.com/get-docker/"))
register_tool(Tool("node", "Node.js", "semantic-version compatibility checks for npm fixes", fallback="those checks are reported as unverified",
                   source="https://nodejs.org"))


def find_executable(tool: Tool, settings: Settings) -> Optional[str]:
    from sbom.tool_locator import find_tool
    name = tool.executable(settings) if tool.executable else tool.key
    return shutil.which(name) or find_tool(name)


def detect(settings: Settings) -> list[dict[str, Any]]:
    rows = []
    for t in TOOLS.values():
        path = find_executable(t, settings)
        rows.append({"key": t.key, "label": t.label, "available": bool(path), "path": path, "required": t.required, "purpose": t.purpose, "fallback": t.fallback})
    return rows


def install_command(key: str) -> Optional[list[str]]:
    cmds = TOOLS[key].install
    return cmds.get(platform.system().lower()) or cmds.get("linux")


OPTIONAL_EXTRAS = {"dashboard": ("starlette", "uvicorn"), "legacy-dashboard": ("streamlit", "pandas"), "reports": ("reportlab",)}


def extras() -> list[dict[str, Any]]:
    out = []
    for extra, modules in OPTIONAL_EXTRAS.items():
        missing = [m for m in modules if importlib.util.find_spec(m) is None]
        out.append({"extra": extra, "installed": not missing, "missing": missing})
    return out


def diagnostics(settings: Settings) -> dict[str, Any]:
    """Environment report shared by ``stackparity doctor --json`` and ``GET /api/diagnostics``. Contains no secrets."""
    from core.plugins import load_plugins
    from ecosystems.registry import capability_matrix
    from non_cve import registered_scanners
    from stackparity import __version__
    return {
        "version": __version__,
        "python": platform.python_version(),
        "platform": platform.system(),
        "builtin": {"sbom_engine": True, "scanners": [{"name": s.name, "category": s.category} for s in registered_scanners()]},
        "tools": detect(settings),
        "extras": extras(),
        "plugins": load_plugins(),
        "ecosystems": capability_matrix(),
        "credentials": {"nvd_api_key": bool(settings.nvd_api_key), "llm_api_key": bool(settings.llm_api_key)},
        "storage": {"database": str(settings.db_path), "artifacts": str(settings.artifacts_dir)},
        "configuration_problems": list(settings.problems),
    }
