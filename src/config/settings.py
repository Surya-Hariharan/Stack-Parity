"""Runtime configuration (layered: env > .env > scanner.toml > defaults; see config/loader.py). Secrets come from environment variables only."""
from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (src/config/ -> repo)
_IS_REPO_CHECKOUT = (ROOT / "pyproject.toml").exists() and os.access(ROOT, os.W_OK)
APP_HOME = Path(os.environ.get("STACKPARITY_HOME") or os.environ.get("SC_GUARDIAN_HOME") or (Path.home() / ".stackparity")).expanduser().resolve()

load_dotenv(APP_HOME / ".env")

# Preserve existing checkout history unless the operator selects a new home.
_legacy_store = _IS_REPO_CHECKOUT and (ROOT / "data" / "scanner.db").is_file()
_DEFAULT_BASE = ROOT if _legacy_store and not (os.getenv("STACKPARITY_HOME") or os.getenv("SC_GUARDIAN_HOME")) else APP_HOME


def _env_path(name: str, default: Path) -> Path:
    v = os.environ.get(name)
    return Path(v).expanduser().resolve() if v else default


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: _env_path("STACKPARITY_DATA_DIR", _env_path("SCANNER_DATA_DIR", _DEFAULT_BASE / "data")))
    workspace_dir: Path = field(default_factory=lambda: _env_path("STACKPARITY_WORKSPACE_DIR", _env_path("SCANNER_WORKSPACE_DIR", _DEFAULT_BASE / ".workspaces")))
    artifacts_dir: Path = field(default_factory=lambda: _DEFAULT_BASE / "artifacts")
    syft_bin: str = field(default_factory=lambda: os.environ.get("SYFT_BIN") or shutil.which("syft") or "syft")
    trivy_bin: str = field(default_factory=lambda: os.environ.get("TRIVY_BIN") or shutil.which("trivy") or "trivy")
    nvd_api_key: str | None = field(default_factory=lambda: os.environ.get("NVD_API_KEY") or None)
    llm_api_key: str | None = field(default_factory=lambda: os.environ.get("LLM_API_KEY") or os.environ.get("ANTHROPIC_API_KEY") or None)
    llm_provider: str | None = field(default_factory=lambda: os.environ.get("LLM_PROVIDER") or None)  # groq | gemini | anthropic | openai | openai_compatible (auto-detected from the key)
    llm_model: str | None = field(default_factory=lambda: os.environ.get("LLM_MODEL") or os.environ.get("EXPLAIN_LLM_MODEL") or None)
    llm_base_url: str | None = field(default_factory=lambda: os.environ.get("LLM_BASE_URL") or None)

    # clone / scan limits
    clone_timeout_s: int = 180
    clone_depth: int = 50
    max_repo_bytes: int = 600 * 1024 * 1024
    max_files_walked: int = 200_000
    syft_timeout_s: int = 600
    max_file_bytes: int = 20 * 1024 * 1024  # per parsed manifest/lockfile

    # container scanning (opt-in Trivy container image vulnerability analysis)
    container_scan_enabled: bool = field(default_factory=lambda: os.environ.get("CONTAINER_SCAN_ENABLED", "").lower() in ("1", "true", "yes"))
    container_scan_os_packages: bool = True
    container_scan_app_packages: bool = True
    container_scan_timeout_s: int = 180
    container_scan_max_images: int = 5
    container_scan_allow_remote_pull: bool = False

    # network
    http_timeout_s: int = 25
    http_retries: int = 3
    osv_batch_size: int = 500
    osv_workers: int = 16
    http_pool_size: int = 32  # keep-alive connections per host shared by the scan's thread pools
    nvd_max_cves_no_key: int = 20
    nvd_max_cves_with_key: int = 300

    # metadata fusion
    metadata_budget_s: int = 120  # wall-clock budget for registry look-ups per scan (results are cached)
    metadata_workers: int = 16

    # freshness / retention
    scan_cache_ttl_s: int = 24 * 3600  # a stored scan of the same commit is reused only while younger than this
    workspace_max_age_s: int = 3600  # orphaned clone workspaces older than this are removed at start
    keep_scans_per_repo: int = 20

    # investigator
    investigator_llm_max: int = 8  # findings the optional LLM may investigate per scan
    investigator_max_steps: int = 5  # tool calls per LLM investigation

    # remediation
    remediation_max_groups: int = 300  # source-package groups planned per scan (highest priority first)
    remediation_budget_s: int = 900  # wall-clock budget for planning
    remediation_workers: int = 8  # source-package groups planned concurrently (network-bound)

    # opt-in automatic pull requests (stackparity scan --auto-pr / stackparity pr --auto)
    auto_pr_max_semver: str = "patch,minor"  # every version change of an auto-approved item must be one of these
    auto_pr_max_severity: str = "high"  # highest finding severity --auto-pr may approve: low | medium | high | critical (critical/P0 stay manual by default)
    auto_pr_allow_pins: bool = field(default_factory=lambda: os.environ.get("STACKPARITY_AUTO_PR_ALLOW_PINS", "").lower() in ("1", "true", "yes"))  # pins force versions outside the parent's declared range: manual review by default
    auto_pr_max_prs: int = 10  # pull requests opened per run
    remediation_checkout_max_age_s: int = 7 * 24 * 3600  # managed checkouts of GitHub-URL scans

    # cache bounds
    cache_max_rows: int = 2_000_000
    cache_max_age_days: int = 120

    # graph
    max_paths_per_target: int = 25
    max_path_depth: int = 40

    # optional localhost dashboard (the bind address is always 127.0.0.1)
    dashboard_port: int = 8501

    # filled by config.loader.apply(): where each value came from and what was wrong with the configuration
    sources: dict = field(default_factory=dict, repr=False)
    problems: list = field(default_factory=list, repr=False)
    config_file: str | None = field(default=None, repr=False)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "scanner.db"


def get_settings() -> Settings:
    from config.loader import apply
    s = apply(Settings())
    s.data_dir.mkdir(parents=True, exist_ok=True)
    s.workspace_dir.mkdir(parents=True, exist_ok=True)
    for sub in ("sbom", "scans", "reports", "graphs"):
        (s.artifacts_dir / sub).mkdir(parents=True, exist_ok=True)
    return s
