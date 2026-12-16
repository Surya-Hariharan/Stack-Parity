"""StackParity CLI — CLI-first, local-first software supply-chain security platform.

Exit codes (CI/CD documented):
  0   = Success / policy gate passed
  1   = Policy gate failed, or fix validation failed
  2   = Execution or configuration error, or incomplete coverage with --require-complete
  130 = Interrupted
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import webbrowser
from pathlib import Path
from typing import Optional

import typer
from rich.panel import Panel
from rich.table import Table

# Ensure src/ is importable even when invoked directly as a script
_SRC = Path(__file__).resolve().parent.parent
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from cli.term import SafeConsole  # noqa: E402
from config.settings import ROOT, get_settings  # noqa: E402
from storage.database import Database  # noqa: E402

app = typer.Typer(
    name="stackparity",
    help="StackParity — CLI-first, local-first software supply-chain security platform.",
    no_args_is_help=True,
    add_completion=False,
)
auth_app = typer.Typer(help="Manage GitHub CLI and scanner authentication.")
app.add_typer(auth_app, name="auth")


def _version(value: bool) -> None:
    if value:
        from stackparity import __version__
        print(f"stackparity {__version__}")
        raise typer.Exit()


@app.callback(epilog=(
    "Typical workflow: stackparity scan -> stackparity findings -> stackparity fix --interactive -> stackparity fix --apply "
    "-> stackparity pr. Or run the whole guided flow with: stackparity run.\n\n"
    "Exit codes: 0 success, 1 policy gate or validation failed, 2 usage/configuration/execution error, 130 interrupted."))
def _root(version: bool = typer.Option(False, "--version", "-V", callback=_version, is_eager=True, help="Show the version and exit.")) -> None:
    """StackParity: CLI-first software supply-chain security. Scans are read-only; every change needs your explicit approval."""

for _stream in (sys.stdout, sys.stderr):
    # pipes and redirected output on Windows default to a legacy code page, which corrupts non-ASCII text
    if hasattr(_stream, "reconfigure") and not _stream.isatty():
        _stream.reconfigure(encoding="utf-8", errors="replace")

# Repository content, package metadata and tool output are printed throughout; SafeConsole keeps their control characters
# (escape sequences, bidi overrides) visible and inert on every code path (see cli/term.py).
console = SafeConsole(stderr=False)
err_console = SafeConsole(stderr=True)


def _load_scan(db: Database, which: str = "latest") -> dict:
    """Resolve 'latest' to the newest scan of the repository in the current directory, else the newest scan overall."""
    scans = db.list_scans(200)
    if not scans:
        err_console.print("[red]No persisted scans found. Run 'stackparity scan' in your repository first.[/red]")
        raise typer.Exit(code=2)
    sid = which
    if which == "latest":
        here = {_repo_url_for(Path.cwd()), "local:" + Path.cwd().resolve().as_posix()}
        sid = next((s["scan_id"] for s in scans if s["repo_url"] in here and s["status"] != "failed"), scans[0]["scan_id"])
    res = db.load_scan(sid)
    if not res:
        err_console.print(f"[red]Scan '{sid}' not found in SQLite.[/red]")
        raise typer.Exit(code=2)
    return res


def _repo_url_for(path: Path) -> Optional[str]:
    """The repo_url a local scan of ``path`` (or its Git root) is stored under."""
    from core.git_manager import run_git
    try:
        top = run_git(["rev-parse", "--show-toplevel"], cwd=path, timeout=10, check=False).stdout.strip()
    except Exception:
        top = ""
    root = Path(top) if top else path
    return "local:" + root.resolve().as_posix()


def _port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def _pick_port(preferred: int, strict: bool) -> int:
    """The preferred loopback port, else the next free one (or an OS-assigned one); ``strict`` refuses to move."""
    if _port_free(preferred):
        return preferred
    if strict:
        err_console.print(f"[red]Port {preferred} is already in use. Choose another with --port.[/red]")
        raise typer.Exit(code=2)
    for port in range(preferred + 1, preferred + 50):
        if _port_free(port):
            return port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_ready(url: str, proc: subprocess.Popen, timeout: float = 45.0) -> bool:
    import time
    import urllib.request
    deadline = time.monotonic() + timeout
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # loopback probe: never through a configured proxy
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with direct.open(url, timeout=2) as resp:  # noqa: S310 - loopback health check
                if resp.status == 200:
                    return True
        except OSError:
            pass
        time.sleep(0.3)
    return False


def _stop(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def _launch_dashboard(scan_id: Optional[str] = None, port: Optional[int] = None, open_browser: bool = True, legacy: bool = False) -> int:
    """Start the dashboard on 127.0.0.1, wait until it answers, print the real URL, and stop it cleanly on Ctrl+C."""
    import secrets
    from urllib.parse import urlencode
    if legacy:
        missing = [m for m in ("streamlit", "pandas") if not _importable(m)]
        extra = "legacy-dashboard"
    else:
        missing = [m for m in ("uvicorn", "starlette") if not _importable(m)]
        extra = "dashboard"
    if missing:
        err_console.print(f"[red]The dashboard dependencies are not installed ({', '.join(missing)} missing).[/red]\n"
                          f"Install them with:  pip install \"stackparity\\[{extra}]\"   (pipx: pipx inject stackparity {' '.join(missing)})")
        raise typer.Exit(code=2)
    from stackparity.web_server import WEB_DIST_DIR
    if not legacy and not (WEB_DIST_DIR / "index.html").exists():
        err_console.print("[yellow]The compiled dashboard UI is missing from this installation; the API will run without the web UI.[/yellow]")

    port = _pick_port(port or get_settings().dashboard_port, strict=port is not None)
    token = secrets.token_urlsafe(24)
    import stackparity
    pkg_parent = str(Path(stackparity.__file__).resolve().parent.parent)
    env = {**os.environ, "STACKPARITY_DASHBOARD_TOKEN": token, "STACKPARITY_PARENT_PID": str(os.getpid()),
           "PYTHONPATH": os.pathsep.join(p for p in (pkg_parent, os.environ.get("PYTHONPATH")) if p)}
    if legacy:
        import stackparity.dashboard_app as dash_mod
        env["STACKPARITY_INITIAL_SCAN_ID" if scan_id else "STACKPARITY_AUTOLOAD_LATEST"] = scan_id or "1"
        cmd = [sys.executable, "-m", "streamlit", "run", str(Path(dash_mod.__file__).resolve()), "--server.address", "127.0.0.1",
               "--server.port", str(port), "--server.headless", "true", "--browser.gatherUsageStats", "false"]
        health = f"http://127.0.0.1:{port}/_stcore/health"
    else:
        cmd = [sys.executable, "-m", "uvicorn", "stackparity.web_server:app", "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"]
        health = f"http://127.0.0.1:{port}/api/health"
    url = f"http://127.0.0.1:{port}" + ("/?" + urlencode({"scan": scan_id}) if scan_id and not legacy else "")

    err_console.print(f"Starting the StackParity dashboard on 127.0.0.1:{port} ...")
    proc = subprocess.Popen(cmd, env=env, shell=False)
    try:
        if not _wait_ready(health, proc):
            err_console.print("[red]The dashboard server did not start.[/red] Run 'stackparity doctor' to check the installation.")
            _stop(proc)
            raise typer.Exit(code=2)
        console.print(Panel.fit(
            f"[bold green]StackParity dashboard is running[/bold green]\n"
            f"URL: [cyan]{url}[/cyan]\n"
            f"Bound to the loopback interface only; changes require this session's token.\n"
            f"Scan: {scan_id or 'latest persisted scan'}\n"
            f"Press [bold]Ctrl+C[/bold] to stop the server.",
            border_style="green"))
        if open_browser:
            try:
                webbrowser.open(url)
            except Exception:
                pass
        code = proc.wait()
    except KeyboardInterrupt:
        err_console.print("Stopping the dashboard ...")
        _stop(proc)
        err_console.print(f"Dashboard stopped; port {port} released." if _port_free(port) else "Dashboard stopped.")
        return 0
    finally:
        _stop(proc)  # whatever ends this function, the server process does not outlive it
    return code


def _importable(module: str) -> bool:
    import importlib.util
    return importlib.util.find_spec(module) is not None


def _print_scan_summary(result: dict) -> None:
    from reporting.view import dashboard_view
    repo = result.get("repo") or {}
    view = dashboard_view(result)
    cov, counts = view["coverage"], view["counts"]
    sources = ", ".join(f"{name}: {s.get('state')}" for name, s in (result.get("source_status") or {}).items()) or "no source queried"

    table = Table(title=f"StackParity Scan Summary: {repo.get('name', 'repo')} ({repo.get('scan_id', '')})")
    table.add_column("Category", style="cyan")
    table.add_column("Count", justify="right", style="bold")
    table.add_column("Notes", style="dim")
    table.add_row("Components", str(counts["components"]), f"inventory {cov['inventory']['state'].replace('_', ' ')} ({cov['inventory']['source']})")
    state = cov["vulnerability"]["state"]
    table.add_row("Known vulnerabilities", "n/a" if state == "not_assessed" else str(counts["vulnerabilities"]),
                  f"{state.replace('_', ' ')}; {sources}")
    severe = ", ".join(f"{row['count']} {row['severity'].lower()}" for row in view["severity"] if row["count"])
    if severe:
        table.add_row("  by severity", "", severe)
    for row in view["non_cve"]["by_category"]:
        table.add_row(row["label"], str(row["count"]), "non-CVE findings")
    if not view["non_cve"]["by_category"]:
        table.add_row("Non-CVE findings", "0", "no engine reported a finding")
    table.add_row("Remediation proposals", str(counts["remediations"]), f"{view['remediation']['with_patch']} with a patch")
    policy = result.get("policy_result")
    if policy:
        table.add_row("Policy gate", "PASS" if policy.get("passed") else "FAIL",
                      f"{policy.get('policy')}: {policy.get('blocking')} blocking, {policy.get('warnings')} warning(s)")
    console.print(table)
    if not cov["complete"]:
        console.print("[yellow]Incomplete coverage (an absent finding is not proof of safety):[/yellow]")
        for gap in cov["gaps"]:
            console.print(f"  - {gap}", markup=False)
    if result.get("from_cache"):
        console.print("[dim]Reused the stored scan of this commit. Use --deep to force a rescan.[/dim]")


def _print_environment(result: dict) -> None:
    import platform
    insp = result.get("inspection") or {}
    repo = result.get("repo") or {}
    techs = insp.get("technologies") or []
    langs = ", ".join(insp.get("headline_languages") or list((insp.get("languages") or {}).keys())[:6]) or "none detected"
    frameworks = ", ".join(f if isinstance(f, str) else str(f.get("name", f)) for f in insp.get("frameworks") or []) or "none detected"
    supported = [t["name"] for t in techs if t.get("support") == "supported"]
    partial = [t["name"] for t in techs if t.get("support") == "partial"]
    unsupported = [t["name"] for t in techs if t.get("support") not in ("supported", "partial")] + [str(u) for u in insp.get("unsupported") or []]
    engines = [f"SBOM: {(result.get('sbom_tool') or {}).get('used') or 'none'}"]
    engines += [f"{k}: {v.get('status')}" for k, v in (result.get("scanner_status") or {}).items()]
    engines += [f"{k}: {v.get('state')}" for k, v in (result.get("source_status") or {}).items()]
    services = insp.get("services") or []
    lines = [f"Repository: [bold]{repo.get('name')}[/bold]  {repo.get('local_path') or repo.get('url')}  commit {(repo.get('commit_sha') or '')[:12]}",
             f"Environment: {platform.system()} {platform.release()}, Python {platform.python_version()}",
             f"Languages: {langs}   Frameworks: {frameworks}",
             f"Ecosystems: supported {', '.join(supported) or 'none'}" + (f"; partial {', '.join(partial)}" if partial else ""),
             f"Manifests and lockfiles: {len(insp.get('manifests') or [])}   Services: {len(services)}   "
             f"Container/CI files: {len(insp.get('dockerfiles') or []) + len(insp.get('container_files') or []) + len(insp.get('ci_files') or [])}",
             f"Engines: {', '.join(engines)}"]
    if unsupported:
        lines.append(f"[yellow]Detected but not supported: {', '.join(unsupported)}[/yellow]")
    console.print(Panel("\n".join(lines), title="Scan context", border_style="cyan"))


def _print_stages(result: dict) -> None:
    steps = [(a.get("agent"), s) for a in result.get("agents") or [] for s in a.get("steps") or []]
    if not steps:
        return
    counts: dict[str, int] = {}
    for _, s in steps:
        counts[s.get("status") or "unknown"] = counts.get(s.get("status") or "unknown", 0) + 1
    failed = [f"{agent}: {s.get('label')}" for agent, s in steps if s.get("status") in ("failed", "error")]
    console.print("Stages: " + ", ".join(f"{n} {k}" for k, n in sorted(counts.items())) + f"   Duration: {result.get('total_seconds', '?')}s")
    for f in failed:
        console.print(f"  [red]failed[/red] {f}", markup=True)


def _next_steps(result: dict) -> None:
    rem = len((result.get("remediation") or {}).get("items") or [])
    steps = ["stackparity findings            list every finding", "stackparity inspect <FINDING_ID>  evidence and dependency paths"]
    if rem or result.get("sast_findings") or result.get("iac_findings"):
        steps.append("stackparity fix --interactive    review and approve exact changes")
    steps.append("stackparity dashboard            open the localhost dashboard")
    console.print("Next: " + "\n      ".join(steps), markup=False)


@app.command()
def scan(
    target: str = typer.Argument(".", help="Local project directory or public GitHub HTTPS URL."),
    ref: Optional[str] = typer.Option(None, "--ref", help="Git branch or tag (for GitHub URLs)."),
    mode: str = typer.Option("auto", "--mode", help="SBOM scanner mode: auto | builtin | syft | trivy."),
    deep: bool = typer.Option(False, "--deep", help="Enable deep analysis (NVD, KEV, registry checks, investigator, remediation)."),
    dashboard: bool = typer.Option(False, "--dashboard", help="Launch localhost dashboard after scan completes."),
    offline: bool = typer.Option(False, "--offline", help="Offline mode: disable NVD, KEV, and registry network lookups."),
    no_ai: bool = typer.Option(True, "--no-ai/--ai", help="Disable or enable optional grounded LLM reasoning."),
    policy: Optional[str] = typer.Option(None, "--policy", help="Evaluate policy gate (default | strict | path)."),
    fmt: Optional[str] = typer.Option(None, "--format", help="Export format: md | html | json | sarif | vex."),
    out: Optional[Path] = typer.Option(None, "--out", help="Output file path for --format."),
    json_out: bool = typer.Option(False, "--json", help="Print machine-readable JSON summary to stdout."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress progress output."),
    require_complete: bool = typer.Option(False, "--require-complete", help="Exit 2 when any part of the analysis was skipped or failed."),
    non_interactive: bool = typer.Option(False, "--non-interactive", help="CI mode: plain log lines on stderr, no prompts or animations."),
    auto_pr: bool = typer.Option(False, "--auto-pr", help="After the scan, approve the low-risk verified upgrades (patch/minor, what-if proven) and open one validated pull request per package. Never merges."),
) -> None:
    """Scan a repository or local folder for CVE and Non-CVE supply-chain risks (read-only unless --auto-pr).

    Examples:\n
      stackparity scan                      scan the current directory\n
      stackparity scan ./service --deep     add NVD, CISA KEV and registry checks\n
      stackparity scan --offline            no network access; coverage gaps are reported\n
      stackparity scan https://github.com/you/app --auto-pr   open pull requests for the safe upgrades\n
      stackparity scan --non-interactive --format json --out result.json
    """
    if mode not in ("auto", "builtin", "syft", "trivy"):
        raise typer.BadParameter("Choose auto, builtin, syft or trivy", param_hint="--mode")
    if auto_pr and offline:
        err_console.print("--auto-pr pushes branches and opens pull requests, which needs the network: drop --offline, "
                          "or scan offline and run 'stackparity pr --auto --online' afterwards.", markup=False)
        raise typer.Exit(code=2)
    if not target.startswith("https://") and not Path(target).expanduser().is_dir():
        err_console.print(f"[red]'{target}' is not a directory or an https:// GitHub URL.[/red]")
        raise typer.Exit(code=2)
    from cli.remediate import is_interactive
    interactive = is_interactive(non_interactive)
    result = _run_scan(target, ref=ref, mode=mode, deep=deep, offline=offline, no_ai=no_ai, policy=policy,
                       show_progress=not (quiet or json_out or (fmt and not out)), live=interactive and err_console.is_terminal)
    from storage.memory import Memory
    db = Database(get_settings().db_path)

    if result.get("status") == "failed":
        err_console.print(f"[red]Scan failed: {result.get('error')}[/red]")
        raise typer.Exit(code=2)

    exit_code = 0
    if policy:
        pr = result.get("policy_result")
        if not pr:
            err_console.print("Requested policy could not be evaluated.")
            raise typer.Exit(code=2)
        if not pr.get("passed"):
            exit_code = 1

    from reporting.view import coverage, dashboard_view
    cov = coverage(result)
    if policy and not cov["complete"] and not quiet:
        err_console.print("Warning: the policy gate was evaluated on incomplete coverage: " + " ".join(cov["gaps"]), markup=False, soft_wrap=True)
    if require_complete and not cov["complete"]:
        err_console.print("Incomplete coverage (--require-complete): " + " ".join(cov["gaps"]), markup=False, soft_wrap=True)
        exit_code = exit_code or 2

    if fmt:
        _export_report(result, fmt, out, Memory(db).decisions(result["repo"]["url"]))
    elif json_out:
        counts = dashboard_view(result)["counts"]
        console.print_json(json.dumps({
            "scan_id": result["repo"]["scan_id"],
            "status": result.get("status"),
            "components": counts["components"],
            "vulnerabilities": counts["vulnerabilities"],
            "non_cve_findings": counts["non_cve"],
            "coverage": cov,
            "standardized_findings": len(result.get("standardized_findings") or []),
            "remediations": len((result.get("remediation") or {}).get("items") or []),
            "policy_result": result.get("policy_result"),
            "limitations": result.get("limitations", []),
        }, default=str))
    elif not quiet:
        _print_environment(result)
        _print_scan_summary(result)
        _print_stages(result)
        _next_steps(result)

    if auto_pr:
        stored = db.load_scan(result["repo"]["scan_id"]) or result  # the lifecycle works on the persisted scan
        exit_code = _auto_remediate(db, stored, online=False, interactive=interactive) or exit_code

    if dashboard:
        dashboard_code = _launch_dashboard(scan_id=result["repo"]["scan_id"], open_browser=interactive)
        exit_code = exit_code or dashboard_code

    raise typer.Exit(code=exit_code)


def _run_scan(target: str, *, ref: Optional[str] = None, mode: str = "auto", deep: bool = False, offline: bool = False, no_ai: bool = True,
              policy: Optional[str] = None, show_progress: bool = True, live: bool = False) -> dict:
    """Run the pipeline with progress driven by the pipeline's own events (no timers)."""
    from core.scan_orchestrator import ScanOptions, run_scan
    opts = ScanOptions.for_profile(target, deep=deep, offline=offline, policy=policy or "default", ref=ref,
                                   use_llm=(not no_ai) and not offline, sbom_scanner=mode)
    s = get_settings()
    db = Database(s.db_path)
    progress = None
    task = None
    if show_progress and live:
        from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
        progress = Progress(SpinnerColumn(), TextColumn("{task.description}"), BarColumn(), TextColumn("{task.percentage:>3.0f}%"),
                            TimeElapsedColumn(), console=err_console, transient=True)
        task = progress.add_task("Starting", total=100)

    def on_event(e: dict) -> None:
        if not show_progress:
            return
        kind = e.get("kind")
        pct = int((e.get("progress") or 0) * 100)
        msg = str(e.get("message", ""))[:110]
        if progress is not None:
            progress.update(task, completed=pct, description=f"[cyan]{e.get('agent')}[/cyan] {msg}")
            if kind in ("done", "warning", "error"):
                mark = {"done": "[green]done[/green]", "warning": "[yellow]warn[/yellow]", "error": "[red]fail[/red]"}[kind]
                progress.console.print(f"  {mark} {e.get('agent')}: {msg}")
        elif kind in ("start", "done", "warning", "error"):
            err_console.print(f"[{pct:3d}%] {e.get('agent')}: {kind}: {msg}", markup=False, highlight=False)

    try:
        if progress is not None:
            with progress:
                result = run_scan(opts, settings=s, db=db, on_event=on_event)
        else:
            result = run_scan(opts, settings=s, db=db, on_event=on_event)
    except KeyboardInterrupt:
        err_console.print("[yellow]Scan interrupted; no result was saved.[/yellow]")
        raise typer.Exit(code=130)
    except Exception as exc:
        err_console.print(f"Scan failed: {exc}", markup=False)
        raise typer.Exit(code=2)
    if result.get("status") == "failed":
        err_console.print(f"Scan failed: {result.get('error')}", markup=False)
        raise typer.Exit(code=2)
    return result


AUTO_STYLE = {"opened": "bold green", "reused": "green", "validated": "green", "approved": "green", "failed": "red", "needs_review": "yellow",
              "skipped": "dim", "deferred": "yellow"}


def _auto_remediate(db, res: dict, *, online: bool, interactive: bool, publish: bool = True, lockfiles: bool = True,
                    run_tests: bool = False, base: Optional[str] = None) -> int:
    """--auto-pr / pr --auto: approve the eligible low-risk upgrades and open one validated PR per package. Returns an exit code."""
    from rich.table import Table
    from cli import remediate as ui
    from remediation import auto_pr, lifecycle
    lifecycle.ensure_schema(db)
    ops = ["git_remote", "compatibility", "package_manager"] + (["pr_publish"] if publish else [])
    policy = ui.network_policy(console, res, ops, "Automatic remediation", online=online, interactive=interactive)
    if publish and not policy.allows("pr_publish"):
        err_console.print("Automatic pull requests need network access; this scan ran offline. Add --online to allow it.", markup=False)
        return 2
    if publish:
        from remediation import checkout
        from remediation.worktree_pr import gh_executable
        if checkout.is_remote(res):  # the managed checkout is created next; only GitHub CLI access can be checked now
            gh = gh_executable()
            problems = [] if gh else ["GitHub CLI (gh) is not installed: https://cli.github.com"]
            if gh and subprocess.run([gh, "auth", "status", "--hostname", "github.com"], capture_output=True, timeout=30, shell=False).returncode != 0:
                problems.append("GitHub CLI is not authenticated: run 'gh auth login'.")
        else:
            root = lifecycle.repo_root_of(res)
            problems = ui.git_context(root)["problems"] if root else ["The scanned folder is no longer available; rescan it."]
        if problems:
            err_console.print("A pull request cannot be opened automatically:", markup=False)
            for p in problems:
                err_console.print(f"  - {p}", markup=False)
            return 2
    console.print("Automatic remediation: approving only low-risk, what-if-verified upgrades "
                  f"(allowed version changes: {get_settings().auto_pr_max_semver}); everything else stays in review.", markup=False)
    status = console.status("Validating each change in an isolated worktree...") if console.is_terminal else None
    progress = (lambda m: status.update(m)) if status else (lambda m: console.print(m, markup=False))
    if status:
        status.start()
    try:
        out = auto_pr.run_auto_pr(db, res, ui.actor(), policy=policy, publish=publish, lockfiles=lockfiles, run_tests=run_tests, base=base,
                                  on_progress=progress)
    finally:
        if status:
            status.stop()
    if out["error"]:
        err_console.print(out["error"], markup=False)
        return 2
    t = Table(title="Automatic remediation (one change per pull request)")
    for col in ("ID", "Change", "Result", "Detail"):
        t.add_column(col)
    for r in out["rows"]:
        style = AUTO_STYLE.get(r["status"], "white")
        detail = r.get("pr_url") or r.get("reason") or ""
        if r.get("pr_url") and r.get("reason"):
            detail = f"{r['pr_url']}  ({r['reason']})"
        t.add_row(ui.safe(r["id"]), ui.safe(r.get("change") or r.get("title") or ""), f"[{style}]{r['status'].replace('_', ' ')}[/]", ui.safe(detail))
    console.print(t)
    pending = sum(1 for r in out["rows"] if r["status"] == "needs_review")
    console.print(f"{out['opened']} pull request(s) opened, {out['reused']} already open, {out['failed']} failed, {pending} left for manual review "
                  "(stackparity fix --interactive). Pull requests are never merged automatically.", markup=False)
    return 1 if out["failed"] else 0


def _candidate_rows(db, res):
    from remediation import lifecycle
    recs = lifecycle.records(db, res["repo"]["scan_id"])
    cands = lifecycle.candidates(res, {k: v["choice"] for k, v in recs.items() if v.get("choice")})
    return [(c, lifecycle.status(db, res, c, recs.get(c.id))) for c in cands]


@app.command()
def fix(
    scan_id: str = typer.Argument("latest", help="Persisted scan ID (default: latest scan of this repository)."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show every candidate and its exact diff; change nothing (the default)."),
    interactive_review: bool = typer.Option(False, "--interactive", "-i", help="Review candidates one by one and approve, reject or skip each."),
    apply: bool = typer.Option(False, "--apply", help="Validate the APPROVED changes in an isolated Git worktree, then offer to apply them."),
    approve: list[str] = typer.Option([], "--approve", help="Approve this candidate ID (repeatable). Explicit, scoped authorization for CI."),
    reject: list[str] = typer.Option([], "--reject", help="Reject this candidate ID (repeatable)."),
    choose: list[str] = typer.Option([], "--choose", help="Select an alternative fix: ID=RULE (see the alternatives in --dry-run)."),
    reason: str = typer.Option("", "--reason", help="Reason recorded with --approve/--reject."),
    proposal_id: list[str] = typer.Option([], "--id", help="Limit the view or review to these candidate IDs."),
    export: Optional[Path] = typer.Option(None, "--export", help="Write the approved changes as a patch file."),
    run_tests: bool = typer.Option(False, "--run-tests", help="With --apply: run the project's tests in a network-isolated container (Docker)."),
    lockfiles: bool = typer.Option(False, "--lockfiles", help="With --apply: regenerate and verify lockfiles (npm, pnpm, uv) without running package scripts."),
    to_working_tree: bool = typer.Option(False, "--to-working-tree", help="With --apply: write validated changes into your checkout (asks first)."),
    online: bool = typer.Option(False, "--online", help="Allow network access for this step after an --offline scan (registry metadata, lockfiles, test dependencies)."),
    allow_stale_lockfile: bool = typer.Option(False, "--allow-stale-lockfile", help="Accept writing a manifest whose lockfile could not be regenerated."),
    allow_build_code: bool = typer.Option(False, "--allow-build-code", help="Let Poetry/Pipenv build source distributions while locking (runs package code)."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Answer yes to the confirmation prompts of this command."),
    non_interactive: bool = typer.Option(False, "--non-interactive", help="Never prompt; anything needing consent is declined unless --yes."),
    json_out: bool = typer.Option(False, "--json", help="Print candidates and states as JSON."),
    auto: bool = typer.Option(False, "--auto", help="Approve the low-risk verified upgrades (patch/minor, what-if proven); combine with --apply --to-working-tree to write them."),
) -> None:
    """Review, approve and apply remediations. Nothing in your checkout changes without an explicit confirmation.

    Examples:\n
      stackparity fix                         list candidates with their diffs (dry run)\n
      stackparity fix --interactive           approve / reject / skip each change\n
      stackparity fix --approve REM-001 --reason "reviewed"   record one approval (CI)\n
      stackparity fix --apply                 validate approved changes in an isolated worktree\n
      stackparity fix --apply --to-working-tree   then write them into your checkout\n
      stackparity fix --auto --apply --to-working-tree   approve the low-risk upgrades and write them
    """
    from cli import remediate as ui
    from remediation import lifecycle
    from remediation.lifecycle import LifecycleError

    if sum(bool(x) for x in (interactive_review, apply, dry_run)) > 1:
        err_console.print("Choose one of --dry-run, --interactive or --apply.", markup=False)
        raise typer.Exit(code=2)
    interactive = ui.is_interactive(non_interactive)
    if interactive_review and not interactive:
        err_console.print("--interactive needs a terminal. In CI, record decisions with --approve/--reject instead.", markup=False)
        raise typer.Exit(code=2)
    db = Database(get_settings().db_path)
    res = _load_scan(db, scan_id)
    lifecycle.ensure_schema(db)
    wanted = {x.upper() for x in proposal_id}

    from remediation import checkout
    if checkout.is_remote(res) and (auto or approve or choose or interactive_review or apply or export):
        # a GitHub-URL scan: its changes apply to a checkout of the scanned commit that StackParity manages
        problem = checkout.prepare(res, ui.network_policy(console, res, ["git_remote"], "Fetching the scanned commit", online=online,
                                                          interactive=interactive))
        if problem:
            err_console.print(problem, markup=False)
            raise typer.Exit(code=2)

    if auto:
        from remediation import auto_pr
        chosen, rows = auto_pr.approve_eligible(db, res, ui.actor())
        t = Table(title="Automatic approval")
        for col in ("ID", "Change", "Result", "Why"):
            t.add_column(col)
        for r in rows:
            t.add_row(ui.safe(r["id"]), ui.safe(r.get("change") or ""), f"[{AUTO_STYLE.get(r['status'], 'white')}]{r['status'].replace('_', ' ')}[/]",
                      ui.safe(r.get("pr_url") or r.get("reason") or ""))
        console.print(t)
        console.print(f"{len(chosen)} change(s) approved automatically; the rest stay in review.", markup=False)
        if not apply:
            if chosen:
                console.print("Next: stackparity fix --apply --to-working-tree (write them) or stackparity pr --auto (one PR each).", markup=False)
            raise typer.Exit(code=0)
        if not lifecycle.approved(db, res):
            raise typer.Exit(code=0)
        lockfiles = True  # an automatic upgrade is only written together with its regenerated, verified lockfile

    if choose or approve or reject:
        rows = {c.id: c for c, _ in _candidate_rows(db, res)}
        code = 0
        for spec in choose:
            cid, _, rule = spec.partition("=")
            cand = rows.get(cid.upper())
            if not cand or not rule:
                err_console.print(f"--choose expects ID=RULE with a known ID: {spec}", markup=False)
                raise typer.Exit(code=2)
            try:
                rows[cand.id] = lifecycle._rechoose(res, cand, rule) if cand.kind == "code" else cand
                lifecycle.transition(db, res, rows[cand.id], "pending_review", ui.actor(), f"Selected alternative {rule}")
            except (LifecycleError, StopIteration) as exc:
                err_console.print(str(exc) or f"{cid}: unknown alternative", markup=False)
                code = 2
        for decision, ids in (("approved", approve), ("rejected", reject)):
            for cid in ids:
                cand = rows.get(cid.upper())
                if not cand:
                    err_console.print(f"Unknown candidate ID: {cid}", markup=False)
                    code = 2
                    continue
                try:
                    st = lifecycle.decide(db, res, cand, decision, ui.actor(), reason or f"{decision} via CLI")
                    console.print(f"{cand.id}: {st['state']}  ({cand.title})", markup=False)
                except LifecycleError as exc:
                    err_console.print(f"{cand.id}: {exc}", markup=False)
                    code = 2
        raise typer.Exit(code=code)

    if interactive_review:
        ui.review(console, db, res, only=sorted(wanted) or None)
        approved = lifecycle.approved(db, res)
        if approved:
            console.print(f"{len(approved)} approved change(s) are ready. Next: stackparity fix --apply  (validates in an isolated worktree)")
        raise typer.Exit(code=0)

    if apply:
        policy = ui.network_policy(console, res, ["compatibility", "package_manager"], "Validation", online=online, interactive=interactive)
        run, files = ui.execute(console, db, res, run_tests=run_tests, lockfiles=lockfiles, policy=policy, allow_build_code=allow_build_code)
        if run is None:
            raise typer.Exit(code=1 if lifecycle.repo_root_of(res) else 2)
        if run.error or run.validation_status == "failed":
            raise typer.Exit(code=1)
        if export:
            ui.export_patch(console, db, res, export, run)
        if to_working_tree:
            if not ui.apply_to_working_tree(console, db, res, run, *files, interactive=interactive, yes=yes, allow_stale=allow_stale_lockfile):
                raise typer.Exit(code=1)
        else:
            console.print("Your checkout was not modified. Next: stackparity pr (open a pull request), "
                          "stackparity fix --apply --to-working-tree, or --export PATH.")
        raise typer.Exit(code=0)

    rows = [(c, st) for c, st in _candidate_rows(db, res) if not wanted or c.id in wanted]
    if export:
        ui.export_patch(console, db, res, export)
        raise typer.Exit(code=0)
    if json_out:
        print(json.dumps([{**c.to_dict(), "status": st} for c, st in rows], indent=2, default=str))
        raise typer.Exit(code=0)
    if not rows:
        console.print("[green]No remediation candidates for this scan.[/green]")
        raise typer.Exit(code=0)
    console.print(ui.candidates_table(rows))
    for cand, st in rows:
        if cand.diff:
            console.print(f"\n[bold cyan]{cand.id}[/bold cyan] {cand.title}  [dim]{cand.rationale[:160]}[/dim]")
            ui.show_diff(console, cand.diff)
            if len(cand.alternatives) > 1:
                console.print("  alternatives: " + "; ".join(f"{a['key']} ({a['title']})" for a in cand.alternatives), markup=False)
    manual = [c for c, _ in rows if c.manual]
    if manual:
        console.print(f"\n{len(manual)} finding(s) have manual recommendations only (no safe automatic change). See: stackparity fix --interactive")
    console.print("[dim]Dry run: nothing was changed. Review with 'stackparity fix --interactive'.[/dim]")


@app.command()
def pr(
    scan_id: str = typer.Argument("latest", help="Persisted scan ID (default: latest scan of this repository)."),
    base: Optional[str] = typer.Option(None, "--base", help="Base branch for the pull request (default: the repository default)."),
    run_tests: bool = typer.Option(False, "--run-tests", help="Run the project's tests in a network-isolated container (Docker)."),
    lockfiles: bool = typer.Option(True, "--lockfiles/--no-lockfiles", help="Regenerate and verify lockfiles (npm, pnpm, uv) without running package scripts (default: on; a PR whose lockfile does not match its manifest is not published)."),
    online: bool = typer.Option(False, "--online", help="Allow network access after an --offline scan (needed to push and open the PR)."),
    auto: bool = typer.Option(False, "--auto", help="Approve the low-risk verified upgrades (patch/minor, what-if proven) and open one pull request per package."),
    allow_stale_lockfile: bool = typer.Option(False, "--allow-stale-lockfile", help="Publish even though a lockfile could not be regenerated."),
    allow_build_code: bool = typer.Option(False, "--allow-build-code", help="Let Poetry/Pipenv build source distributions while locking (runs package code)."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Authorize pushing the branch and opening the pull request without a prompt."),
    non_interactive: bool = typer.Option(False, "--non-interactive", help="Never prompt; publishing is declined unless --yes."),
) -> None:
    """Open a pull request with the APPROVED changes, validated in an isolated worktree. Never merges.

    Works for local folders and for GitHub-URL scans (StackParity fetches the scanned commit into a checkout it manages). Without
    push access to the repository the branch is pushed to your fork. Without GitHub CLI authentication or an 'origin' remote,
    the validated patch and PR description are exported instead.

    Examples:\n
      stackparity pr --auto                   one PR per low-risk verified upgrade (patch/minor)\n
      stackparity pr                          one PR with every change you approved
    """
    from cli import remediate as ui
    from remediation import checkout, lifecycle

    interactive = ui.is_interactive(non_interactive)
    db = Database(get_settings().db_path)
    res = _load_scan(db, scan_id)
    lifecycle.ensure_schema(db)
    if auto:
        raise typer.Exit(code=_auto_remediate(db, res, online=online, interactive=interactive, lockfiles=lockfiles, run_tests=run_tests, base=base))
    policy = ui.network_policy(console, res, ["git_remote", "pr_publish", "compatibility", "package_manager"], "Publishing a pull request",
                               online=online, interactive=interactive)
    problem = checkout.prepare(res, policy)  # GitHub-URL scan: managed checkout of the scanned commit
    if problem:
        err_console.print(problem, markup=False)
        raise typer.Exit(code=2)
    root = lifecycle.repo_root_of(res)
    if not root or not (root / ".git").exists():
        err_console.print("The scanned directory is not a local Git repository; a pull request cannot be prepared.", markup=False)
        raise typer.Exit(code=2)
    if not lifecycle.approved(db, res):
        console.print("No approved changes. Review them with 'stackparity fix --interactive', approve one with 'stackparity fix --approve ID', "
                      "or let StackParity choose the low-risk ones with 'stackparity pr --auto'.")
        raise typer.Exit(code=1)
    ctx = ui.git_context(root, check_auth=policy.allows("pr_publish"))
    console.print(f"Repository {root}  branch {ctx['branch']}  remote {ctx['remote'] or 'none'}  provider {ctx['provider'] or 'unknown'}  "
                  f"GitHub CLI {'authenticated' if ctx['gh_auth'] else ('installed' if ctx['gh'] else 'not installed')}", markup=False)
    can_publish = ctx["provider"] == "github" and ctx["gh_auth"] and policy.allows("git_remote")

    def publish(run) -> bool:
        ui.preview_publish(console, run, ctx, base)
        if not run.lock_consistent:
            _, allowed = ui.lockfile_review(console, run, interactive, yes, allow_stale_lockfile)
            if not allowed:
                return False
        if run.generated:
            console.print(f"The commit includes {len(run.generated)} regenerated lockfile(s): {', '.join(sorted(run.generated))} (shown in the final diff above).",
                          markup=False)
        return ui.confirm(console, f"Push branch {run.branch} to origin and open a pull request", interactive, yes)

    run, _ = ui.execute(console, db, res, run_tests=run_tests, lockfiles=lockfiles, publish=publish if can_publish else None, base=base,
                        policy=policy, allow_build_code=allow_build_code)
    if run is None:
        raise typer.Exit(code=2)
    if not can_publish or not run.published:
        out = ui.default_patch_path(res)
        if run.diff:
            out.write_text(run.diff, encoding="utf-8", newline="")
            out.with_suffix(".md").write_text(f"# {run.pr_title}\n\n{run.pr_body}\n", encoding="utf-8")
        if not can_publish:
            console.print("[yellow]A pull request could not be opened automatically:[/yellow]")
            for p in ctx["problems"]:
                console.print(f"  - {p}", markup=False)
        elif not run.error and run.validation_status != "failed":
            stale = [e["lockfile"] for e in run.lockfiles if not (e["status"] == "regenerated" and e["consistent"])]
            why = (f"{', '.join(stale)} does not match the changed manifest (pass --lockfiles, or --allow-stale-lockfile to publish anyway)"
                   if not run.lock_consistent else "publication was not confirmed (pass --yes in non-interactive sessions)")
            console.print(f"[yellow]No pull request was opened: {ui.safe(why)}.[/yellow]")
        if run.diff:
            console.print(f"Validated patch: {out}\nPull request description: {out.with_suffix('.md')}\n"
                          f"To publish manually: git switch -c {run.branch} && git apply \"{out}\" && git add -A && git commit -m \"{run.pr_title}\" "
                          f"&& git push -u origin {run.branch} && gh pr create --body-file \"{out.with_suffix('.md')}\"", markup=False, soft_wrap=True)
        raise typer.Exit(code=1)  # nothing was published: never report this as success
    if run.reused_pr:
        console.print(f"[bold green]A pull request for exactly these changes is already open:[/bold green] {run.pr_url}  (nothing was pushed again)")
    else:
        console.print(f"[bold green]Pull request created:[/bold green] {run.pr_url}")
    console.print("It was not merged. Review and merge it on GitHub when you are satisfied.")
    if run.error:
        err_console.print(run.error, markup=False)
        raise typer.Exit(code=1)


@app.command()
def findings(
    scan_id: str = typer.Argument("latest", help="Persisted scan ID (default: latest scan of this repository)."),
    severity: list[str] = typer.Option([], "--severity", "-s", help="Filter by severity: critical, high, medium, low (repeatable or comma separated)."),
    kind: str = typer.Option("all", "--type", "-t", help="all | cve | non-cve"),
    limit: int = typer.Option(200, "--limit", "-n", min=1, help="Maximum rows to display."),
    json_out: bool = typer.Option(False, "--json", help="Print the findings as JSON."),
) -> None:
    """List CVE and non-CVE findings of a scan, highest severity first."""
    from reporting.view import _sev, non_cve_findings
    if kind not in ("all", "cve", "non-cve"):
        raise typer.BadParameter("Choose all, cve or non-cve", param_hint="--type")
    wanted = {x.strip().upper() for s in severity for x in s.split(",") if x.strip()}
    bad = wanted - {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"}
    if bad:
        raise typer.BadParameter(f"Unknown severity: {', '.join(sorted(bad))}", param_hint="--severity")
    db = Database(get_settings().db_path)
    res = _load_scan(db, scan_id)
    rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4, "UNKNOWN": 5}
    rows = []
    if kind in ("all", "cve"):
        for v in res.get("vulnerabilities") or []:
            rows.append({"id": v.get("finding_id"), "type": "CVE", "severity": _sev(v.get("severity")), "advisory": v.get("primary_id"),
                         "where": f"{v.get('package_name')}@{v.get('installed_version')} ({v.get('ecosystem')})",
                         "title": (v.get("summary") or "")[:90], "fix": (v.get("fixed_versions") or [None])[0] or "-"})
    if kind in ("all", "non-cve"):
        for f in non_cve_findings(res):
            rows.append({"id": f["finding_id"], "type": f["category_label"], "severity": f["severity"], "advisory": f.get("rule_id") or "-",
                         "where": (f"{f.get('file')}:{f.get('line')}" if f.get("line") else f.get("file")) if f.get("file") else (f.get("package") or "-"),
                         "title": f["title"][:90], "fix": (f.get("recommendation") or "-")[:60]})
    if wanted:
        rows = [r for r in rows if r["severity"] in wanted]
    rows.sort(key=lambda r: (rank.get(r["severity"], 9), r["type"], str(r["id"])))
    if json_out:
        print(json.dumps({"scan_id": res["repo"]["scan_id"], "total": len(rows), "findings": rows[:limit]}, indent=2, default=str))
        return
    if not rows:
        from reporting.view import coverage
        cov = coverage(res)
        console.print("No findings match." + ("" if cov["complete"] else " Coverage was incomplete, so this is not proof of safety."))
        return
    t = Table(title=f"Findings of scan {res['repo']['scan_id']} ({len(rows)})")
    for col in ("ID", "Type", "Severity", "Advisory/Rule", "Package or location", "Title", "Fix"):
        t.add_column(col, overflow="fold")
    from cli.remediate import _sev as sev_style, safe
    for r in rows[:limit]:
        t.add_row(safe(r["id"]), safe(r["type"]), sev_style(r["severity"]), safe(r["advisory"]), safe(r["where"]), safe(r["title"]), safe(r["fix"]))
    console.print(t)
    if len(rows) > limit:
        console.print(f"[dim]{len(rows) - limit} more; use --limit or --json.[/dim]")
    console.print("[dim]Details: stackparity inspect <ID>[/dim]")


@app.command()
def inspect(
    finding_id: str = typer.Argument(..., help="Finding ID (e.g. VULN-0001, SAST-AST-001), advisory ID (CVE/GHSA) or candidate ID (REM-001, FIX-...)."),
    scan_id: str = typer.Option("latest", "--scan", help="Persisted scan ID (default: latest scan of this repository)."),
    json_out: bool = typer.Option(False, "--json", help="Print as JSON."),
) -> None:
    """Show the evidence, dependency paths and remediation for one finding."""
    from cli import remediate as ui
    from reporting.view import non_cve_findings
    db = Database(get_settings().db_path)
    res = _load_scan(db, scan_id)
    key = finding_id.strip()
    up = key.upper()
    vuln = next((v for v in res.get("vulnerabilities") or [] if up in {str(v.get("finding_id")).upper(), str(v.get("primary_id")).upper(),
                                                                     *[str(a).upper() for a in v.get("aliases") or []]}), None)
    other = next((f for f in non_cve_findings(res) if up in (f["finding_id"].upper(), f["uid"].upper())), None)
    cands = {c.id: (c, st) for c, st in _candidate_rows(db, res)}
    if up in cands:
        cand, st = cands[up]
        if json_out:
            print(json.dumps({**cand.to_dict(), "status": st}, indent=2, default=str))
            return
        ui.show_candidate(console, cand, st, 1, 1)
        ui.show_evidence(console, cand)
        return
    if not vuln and not other:
        err_console.print(f"No finding '{key}' in scan {res['repo']['scan_id']}. List them with: stackparity findings", markup=False)
        raise typer.Exit(code=2)
    fid = (vuln or other)["finding_id"]
    related = [(c, st) for c, st in cands.values() if fid in c.finding_ids]
    if vuln:
        paths = _paths_to(res, vuln.get("package_name"), vuln.get("installed_version"))
        if json_out:
            print(json.dumps({"finding": vuln, "dependency_paths": paths, "remediations": [{**c.to_dict(), "status": st} for c, st in related]}, indent=2, default=str))
            return
        s = ui.safe
        lines = [f"[bold]{s(vuln.get('primary_id'))}[/bold]  {s(fid)}  severity {ui._sev(str(vuln.get('severity') or 'UNKNOWN').upper())}  CVSS {s(vuln.get('cvss_score') or '-')}",
                 s(f"Package: {vuln.get('package_name')} {vuln.get('installed_version')} ({vuln.get('ecosystem')}) in {vuln.get('service_dir') or '.'}"),
                 s(f"Aliases: {', '.join(vuln.get('aliases') or []) or '-'}"),
                 s(f"Fixed in: {', '.join(vuln.get('fixed_versions') or []) or 'no fixed version recorded'}"),
                 s(f"Known exploited (CISA KEV): {'yes' if vuln.get('kev') else 'no / not checked'}   EPSS: {vuln.get('epss') or '-'}"),
                 s(f"Reachability: {(vuln.get('reachability') or {}).get('status') or 'not assessed'}   Verdict: {vuln.get('verdict') or '-'}"),
                 s(f"Summary: {vuln.get('summary') or '-'}")]
        refs = [r for r in vuln.get("references") or [] if isinstance(r, str)][:5]
        if refs:
            lines.append(s("References: " + "  ".join(refs)))
        console.print(Panel("\n".join(lines), title="Finding", border_style="red"))
        console.print("Dependency paths:" if paths else "Dependency paths: none recorded in the graph")
        for p in paths[:10]:
            console.print("  " + " > ".join(p), markup=False)
    else:
        if json_out:
            print(json.dumps({"finding": other, "remediations": [{**c.to_dict(), "status": st} for c, st in related]}, indent=2, default=str))
            return
        s = ui.safe
        console.print(Panel("\n".join([f"[bold]{s(other['title'])}[/bold]  {s(fid)}  {ui._sev(other['severity'])}  confidence {s(other.get('confidence'))}",
                                       s(f"Category: {other['category_label']}   Engine: {other['engine']}   Rule: {other.get('rule_id') or '-'}"),
                                       s(f"Location: {other.get('file')}:{other.get('line')}" if other.get("file") else f"Package: {other.get('package') or '-'}"),
                                       s(f"Classification: {other.get('classification') or '-'}"),
                                       s(f"Description: {other.get('description') or '-'}"),
                                       s(f"Recommendation: {other.get('recommendation') or '-'}")]), title="Finding", border_style="yellow"))
        if other.get("snippet"):
            console.print(Syntax_line(other["snippet"], other.get("file") or ""))
    for c, st in related:
        console.print(f"Remediation {c.id}: {c.title}  ({st['state'].replace('_', ' ')})", markup=False)
        ui.show_diff(console, c.diff)
    if not related:
        console.print("[dim]No remediation candidate addresses this finding.[/dim]")


def Syntax_line(code: str, path: str):
    from rich.syntax import Syntax
    lexer = Syntax.guess_lexer(path, code=code) if path else "text"
    return Syntax(code, lexer, theme="ansi_dark", background_color="default", word_wrap=True)


def _paths_to(res: dict, name: Optional[str], version: Optional[str], limit: int = 25) -> list[list[str]]:
    import networkx as nx
    from graph.graph_exporter import graph_from_json
    gd = res.get("graph") or {}
    if not gd.get("nodes") or not name:
        return []
    g = graph_from_json(gd)
    targets = [n for n, d in g.nodes(data=True) if str(d.get("name", "")).lower() == name.lower() and (version is None or d.get("version") in (version, None))]
    roots = [n for n, d in g.nodes(data=True) if d.get("kind") == "root"] or [n for n in g.nodes if g.in_degree(n) == 0]
    label = lambda n: g.nodes[n].get("label") or str(n)  # noqa: E731
    out: list[list[str]] = []
    for t in targets:
        for r in roots:
            if r == t or not nx.has_path(g, r, t):
                continue
            for p in nx.all_simple_paths(g, r, t, cutoff=12):
                out.append([label(n) for n in p])
                if len(out) >= limit:
                    return out
    return out


@app.command()
def trace(
    package: str = typer.Argument(..., help="Package name, optionally name@version."),
    scan_id: str = typer.Option("latest", "--scan", help="Persisted scan ID (default: latest scan of this repository)."),
    limit: int = typer.Option(25, "--limit", "-n", min=1, help="Maximum number of paths."),
    json_out: bool = typer.Option(False, "--json", help="Print as JSON."),
) -> None:
    """Trace how a package enters the dependency graph and which findings it carries."""
    db = Database(get_settings().db_path)
    res = _load_scan(db, scan_id)
    name, _, version = package.rpartition("@") if "@" in package[1:] else (package, "", "")
    paths = _paths_to(res, name, version or None, limit)
    vulns = [v for v in res.get("vulnerabilities") or [] if str(v.get("package_name", "")).lower() == name.lower()
             and (not version or v.get("installed_version") == version)]
    comps = [c for c in res.get("components") or [] if str(c.get("name", "")).lower() == name.lower()]
    if json_out:
        print(json.dumps({"package": package, "versions": sorted({str(c.get("version")) for c in comps}), "paths": paths,
                          "findings": [{"id": v.get("finding_id"), "advisory": v.get("primary_id"), "severity": v.get("severity")} for v in vulns]}, indent=2))
        return
    if not comps and not paths:
        err_console.print(f"{package} is not in the inventory of scan {res['repo']['scan_id']}.", markup=False)
        raise typer.Exit(code=2)
    console.print(f"[bold]{package}[/bold]: versions {', '.join(sorted({str(c.get('version')) for c in comps})) or '?'}; "
                  f"{len(vulns)} known vulnerabilit{'y' if len(vulns) == 1 else 'ies'}")
    if not paths:
        console.print("No dependency path was recorded (the inventory has no relationship data for it).")
    for p in paths:
        console.print("  " + " > ".join(p), markup=False)
    for v in vulns[:20]:
        console.print(f"  {v.get('finding_id')}  {v.get('primary_id')}  {v.get('severity')}  fixed in {', '.join(v.get('fixed_versions') or []) or '-'}", markup=False)


@app.command("run")
def run_workflow(
    target: str = typer.Argument(".", help="Repository directory (default: current directory)."),
    deep: bool = typer.Option(False, "--deep", help="Deep scan (NVD, CISA KEV, registry checks)."),
    offline: bool = typer.Option(False, "--offline", help="No network access."),
    run_tests: bool = typer.Option(False, "--run-tests", help="Run the project's tests in a network-isolated container during validation."),
    lockfiles: bool = typer.Option(False, "--lockfiles", help="Regenerate npm lockfiles without running scripts."),
    non_interactive: bool = typer.Option(False, "--non-interactive", help="Scan and report only; never prompt or change anything."),
) -> None:
    """Scan a local project, review and apply validated fixes, and optionally open the dashboard."""
    from cli import remediate as ui
    from remediation import lifecycle

    path = Path(target).expanduser().resolve()
    if not path.is_dir():
        err_console.print(f"'{target}' is not a directory.", markup=False)
        raise typer.Exit(code=2)
    interactive = ui.is_interactive(non_interactive)
    console.rule("[bold]Scan[/bold]")
    res = _run_scan(str(path), deep=deep, offline=offline, show_progress=True, live=interactive and err_console.is_terminal)
    _print_environment(res)
    _print_scan_summary(res)
    _print_stages(res)
    db = Database(get_settings().db_path)
    lifecycle.ensure_schema(db)
    scan_id = res["repo"]["scan_id"]
    res = db.load_scan(scan_id) or res

    console.rule("[bold]Remediation[/bold]")
    rows = _candidate_rows(db, res)
    manual = sum(c.manual for c, _ in rows)
    applied = 0
    outcome = "No applicable fixes"
    exit_code = 0
    if rows:
        console.print(ui.candidates_table(rows))
    if not interactive:
        outcome = "Non-interactive run: nothing was reviewed or changed"
    elif len(rows) > manual:
        if res["repo"].get("commit_sha") in (None, "", "unversioned") or res["repo"]["url"] != _repo_url_for(path):
            outcome = "Local application requires scanning a Git repository root with at least one commit"
        elif ui.ask_yes(console, "Review fixes for local application"):
            ui.review(console, db, res)
            outcome = "No approved fixes"
            if lifecycle.approved(db, res):
                run, files = ui.execute(console, db, res, run_tests=run_tests, lockfiles=lockfiles)
                if run is None or run.error or run.validation_status == "failed":
                    outcome = "Validation failed"
                    exit_code = 1
                else:
                    outcome = run.validation_status.replace("_", " ").capitalize()
                    if ui.apply_to_working_tree(console, db, res, run, *files, interactive=True, yes=False):
                        applied = len(run.item_ids)
        else:
            outcome = "Review skipped"

    console.print(f"Scan {scan_id} saved.\n{outcome}.\nApplied {applied} fix(es). {manual} manual recommendation(s).", markup=False)
    if interactive and ui.ask_yes(console, "View insights in the dashboard?"):
        dashboard_code = _launch_dashboard(scan_id=scan_id)
        exit_code = exit_code or dashboard_code
    if exit_code:
        raise typer.Exit(code=exit_code)


@app.command()
def clean(
    workspaces: bool = typer.Option(False, "--workspaces", help="Remove leftover temporary worktrees and clones."),
    keep: Optional[int] = typer.Option(None, "--keep-scans", min=1, help="Keep only the newest N scans of each repository (with their artifacts)."),
    patches: bool = typer.Option(False, "--patches", help="Remove exported patch files."),
    all_: bool = typer.Option(False, "--all", help="Workspaces and patches, and keep 5 scans per repository."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Only list what would be removed."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask for confirmation."),
    non_interactive: bool = typer.Option(False, "--non-interactive", help="Never prompt; removal is declined unless --yes."),
) -> None:
    """Remove StackParity's own temporary data. Never touches your repositories."""
    from cli import remediate as ui
    from core.git_manager import run_git
    s = get_settings()
    if all_:
        workspaces, patches, keep = True, True, keep or 5
    if not (workspaces or patches or keep):
        console.print(f"Data: {s.data_dir}\nWorkspaces: {s.workspace_dir}\nArtifacts: {s.artifacts_dir}\n"
                      "Choose what to remove: --workspaces, --patches, --keep-scans N, or --all (add --dry-run to preview).", markup=False)
        return
    db = Database(s.db_path)
    victims: list[Path] = []
    scans_to_drop: list[tuple[str, int]] = []
    if workspaces and s.workspace_dir.exists():
        victims += [p for p in s.workspace_dir.iterdir()]
    if patches and (s.artifacts_dir / "patches").exists():
        victims += list((s.artifacts_dir / "patches").iterdir())
    if keep:
        repos: dict[str, int] = {}
        for row in db.list_scans(100000):
            repos[row["repo_url"]] = repos.get(row["repo_url"], 0) + 1
        scans_to_drop = [(url, n - keep) for url, n in repos.items() if n > keep]
    total_scans = sum(n for _, n in scans_to_drop)
    console.print(f"Would remove {len(victims)} file(s)/folder(s) and {total_scans} old scan(s).")
    for v in victims[:20]:
        console.print(f"  {v}", markup=False)
    if dry_run or (not victims and not total_scans):
        return
    if not ui.confirm(console, "Remove them", ui.is_interactive(non_interactive), yes):
        raise typer.Exit(code=0)
    for v in victims:
        if v.is_dir():
            shutil.rmtree(v, ignore_errors=True)
        else:
            v.unlink(missing_ok=True)
    removed = 0
    for url, _ in scans_to_drop:
        for sid in db.prune_repo(url, keep):
            removed += 1
            for sub in ("sbom", "scans", "reports", "graphs"):
                for f in (s.artifacts_dir / sub).glob(f"*{sid}*"):
                    f.unlink(missing_ok=True)
    if workspaces:
        for row in db.list_scans(1000):
            path = (row.get("repo_url") or "").removeprefix("local:")
            if path and (Path(path) / ".git").exists():
                run_git(["worktree", "prune"], cwd=Path(path), check=False)
    console.print(f"Removed {len(victims)} item(s) and {removed} scan(s).")


@app.command()
def dashboard(
    scan_id: Optional[str] = typer.Argument(None, help="Optional scan ID to preload (defaults to latest persisted scan)."),
    port: Optional[int] = typer.Option(None, "--port", "-p", help="Localhost port (default: dashboard_port setting, 8501)."),
    no_browser: bool = typer.Option(False, "--no-browser", help="Do not automatically open the browser."),
    legacy: bool = typer.Option(False, "--legacy", help="Launch the legacy Streamlit dashboard instead of React."),
) -> None:
    """Launch the localhost dashboard bound strictly to 127.0.0.1."""
    raise typer.Exit(code=_launch_dashboard(scan_id=scan_id, port=port, open_browser=not no_browser, legacy=legacy))


@app.command()
def sbom(scan_id: str = typer.Argument("latest"), out: Optional[Path] = typer.Option(None, "--out")) -> None:
    """Export the original CycloneDX SBOM from a persisted scan."""
    from sbom.exporters import stored_sbom_path

    settings = get_settings()
    scan = _load_scan(Database(settings.db_path), scan_id)
    try:
        artifact = stored_sbom_path(scan, settings.artifacts_dir)
        if out:
            shutil.copyfile(artifact, out)
        else:
            sys.stdout.buffer.write(artifact.read_bytes())
    except OSError as exc:
        err_console.print(str(exc), markup=False)
        raise typer.Exit(code=2)


@app.command()
def graph(
    scan_id: str = typer.Argument("latest", help="Persisted scan ID (or 'latest')."),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Export complete uncapped dependency graph JSON to file."),
) -> None:
    """Inspect or export the complete, uncapped dependency graph."""
    from graph.graph_exporter import dependency_payload, graph_from_json

    db = Database(get_settings().db_path)
    res = _load_scan(db, scan_id)
    gd = res.get("graph") or {"nodes": [], "edges": [], "relationships": {}}
    g = graph_from_json(gd)
    payload = dependency_payload(g, gd.get("relationships") or {}, {}, {}, {}, {}, cap=None)

    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(gd, indent=2), encoding="utf-8")
        console.print(f"[green]Exported complete graph ({len(payload['nodes'])} nodes, {len(payload['edges'])} edges) to {out}[/green]")
        return

    console.print(Panel.fit(
        f"Scan ID: [cyan]{res['repo']['scan_id']}[/cyan]\n"
        f"Total Nodes: [bold]{len(payload['nodes'])}[/bold] (truncated={payload['truncated']})\n"
        f"Total Edges: [bold]{len(payload['edges'])}[/bold]\n"
        f"Direct Packages: [bold]{payload['directs']}[/bold]",
        title="Dependency Graph Topology",
    ))


def _export_report(result: dict, fmt: str, out: Optional[Path], decisions: Optional[dict] = None) -> None:
    from reporting import json_exporter, report_generator
    from reporting.sarif import to_sarif
    from reporting.vex import to_vex

    builders = {
        "md": lambda: report_generator.generate_markdown(result),
        "html": lambda: report_generator.generate_html(result),
        "json": lambda: json_exporter.dumps(result),
        "sarif": lambda: json_exporter.dumps(to_sarif(result)),
        "vex": lambda: json_exporter.dumps(to_vex(result, decisions)),
    }
    if fmt not in builders:
        err_console.print(f"[red]Unsupported format '{fmt}'. Choose from: md, html, json, sarif, vex.[/red]")
        raise typer.Exit(code=2)
    text = builders[fmt]()
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        console.print(f"[green]Wrote {fmt.upper()} report to {out}[/green]")
    else:
        print(text)


@app.command()
def report(
    scan_id: str = typer.Argument("latest", help="Persisted scan ID (or 'latest')."),
    fmt: str = typer.Option("md", "--format", "-f", help="Report format: md | html | json | sarif | vex."),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Write report to file instead of stdout."),
) -> None:
    """Generate a report from a persisted scan without rescanning."""
    from storage.memory import Memory

    db = Database(get_settings().db_path)
    res = _load_scan(db, scan_id)
    _export_report(res, fmt, out, Memory(db).decisions(res["repo"]["url"]))


@auth_app.command("login")
def auth_login(
    status: bool = typer.Option(False, "--status", help="Check current GitHub CLI and API token status without interactive login."),
) -> None:
    """Authenticate GitHub CLI ('gh') for PR creation and check API token configuration."""
    gh = shutil.which("gh")
    s = get_settings()
    if status or not gh:
        table = Table(title="Authentication & Token Status")
        table.add_column("Integration", style="cyan")
        table.add_column("Status")
        gh_ok = False
        if gh:
            p = subprocess.run([gh, "auth", "status"], capture_output=True, text=True, shell=False)
            gh_ok = p.returncode == 0
        table.add_row("GitHub CLI (gh)", "[green]authenticated[/green]" if gh_ok else ("[yellow]installed, not logged in[/yellow]" if gh else "[red]not installed[/red]"))
        table.add_row("NVD_API_KEY", "[green]configured[/green]" if s.nvd_api_key else "[dim]not set (public rate limit)[/dim]")
        table.add_row("LLM_API_KEY", "[green]configured[/green]" if s.llm_api_key else "[dim]not set (deterministic mode)[/dim]")
        console.print(table)
        return

    proc = subprocess.run([gh, "auth", "login"], shell=False)
    raise typer.Exit(code=proc.returncode)


@app.command()
def doctor(json_out: bool = typer.Option(False, "--json", help="Print the diagnostics as JSON.")) -> None:
    """Check environment health, scanner availability, plugins, configuration and optional extras."""
    from core.capabilities import diagnostics
    s = get_settings()
    info = diagnostics(s)
    broken = _dependency_issues()
    info["core_dependencies"] = broken
    if json_out:
        print(json.dumps(info, indent=2, default=str))
        return

    table = Table(title=f"StackParity Doctor {info['version']} (Python {info['python']}, {info['platform']})")
    table.add_column("Component", style="cyan")
    table.add_column("State")
    table.add_column("Detail")
    table.add_row("Built-in SBOM engine", "[green]OK[/green]", "lockfile and manifest parsing")
    table.add_row("Built-in non-CVE scanners", "[green]OK[/green]", ", ".join(x["name"] for x in info["builtin"]["scanners"]))
    for t in info["tools"]:
        table.add_row(t["label"], "[green]OK[/green]" if t["available"] else "[yellow]not found[/yellow]",
                      t["path"] if t["available"] else f"optional; {t['fallback']}")
    for extra in info["extras"]:
        table.add_row(f"extra: {extra['extra']}", "[green]OK[/green]" if extra["installed"] else "[yellow]not installed[/yellow]",
                      "installed" if extra["installed"] else "missing " + ", ".join(extra["missing"]))
    for plugin in info["plugins"]:
        table.add_row(f"plugin: {plugin['name']}", "[green]OK[/green]" if plugin["status"] == "loaded" else "[red]error[/red]", plugin.get("error", "loaded"))
    table.add_row("NVD API key", "[green]OK[/green]" if info["credentials"]["nvd_api_key"] else "[dim]unset[/dim]", "optional; public rate limit otherwise")
    table.add_row("SQLite database", "[green]OK[/green]" if s.db_path.parent.exists() else "[red]missing[/red]", info["storage"]["database"])
    table.add_row("Core dependencies", "[green]OK[/green]" if not broken else "[red]problem[/red]", "; ".join(broken) or "compatible")
    for problem in info["configuration_problems"]:
        table.add_row("Configuration", "[yellow]warning[/yellow]", problem)
    from stackparity.pathfix import on_path, scripts_dir
    launcher_dir = scripts_dir()
    if not on_path(launcher_dir) and not shutil.which("stackparity"):
        table.add_row("PATH", "[yellow]warning[/yellow]", f"{launcher_dir} is not on PATH; run: python -m stackparity ensure-path")
    console.print(table)


def _dependency_issues() -> list[str]:
    """Installed versions that violate the package metadata (reported, never changed)."""
    from importlib import metadata
    try:
        from packaging.requirements import Requirement
        requirements = metadata.requires("stackparity") or []
    except (ImportError, metadata.PackageNotFoundError):
        return []
    issues = []
    for text in requirements:
        req = Requirement(text)
        if req.marker and not req.marker.evaluate({"extra": ""}):
            continue
        try:
            version = metadata.version(req.name)
            if not req.specifier.contains(version, prereleases=True):
                issues.append(f"{req.name}=={version} violates {req.specifier}")
        except metadata.PackageNotFoundError:
            issues.append(f"{req.name} missing")
    return issues


@app.command()
def history(
    limit: int = typer.Option(20, "--limit", "-n", help="Number of recent scans to display."),
    json_out: bool = typer.Option(False, "--json", help="Output scan history as JSON."),
) -> None:
    """List persisted scans stored in local SQLite."""
    db = Database(get_settings().db_path)
    rows = db.list_scans(limit)
    if json_out:
        console.print_json(json.dumps(rows, default=str))
        return
    if not rows:
        console.print("[dim]No scans recorded yet.[/dim]")
        return
    table = Table(title=f"Scan History (latest {len(rows)})")
    table.add_column("Scan ID", style="cyan")
    table.add_column("Repository")
    table.add_column("Timestamp")
    table.add_column("Status")
    table.add_column("Vulns", justify="right")
    for r in rows:
        summary = r.get("summary") or {}
        confirmed, unconfirmed = summary.get("vulnerabilities_confirmed"), summary.get("vulnerabilities_unknown")
        if summary.get("vulnerability_assessment") == "not_assessed":
            vulns = "not assessed"
        elif confirmed is None:
            vulns = "unrecorded"
        else:
            vulns = str(confirmed + (unconfirmed or 0))
        table.add_row(str(r.get("scan_id")), str(r.get("repo_url") or r.get("repo_name")), str(r.get("scan_timestamp")), str(r.get("status")), vulns)
    console.print(table)


@app.command()
def setup(
    install: Optional[str] = typer.Option(None, "--install", help="Install one optional tool, with authorization."),
    recommended: bool = typer.Option(False, "--recommended", help="Install the external SBOM scanners (syft, trivy), with authorization."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Authorize installation without interactive prompt."),
) -> None:
    """Inspect or install optional external tools from known package managers."""
    from core.capabilities import TOOLS, detect, install_command
    from core.plugins import load_plugins
    load_plugins()
    s = get_settings()

    if not install and not recommended:
        table = Table(title="StackParity Optional Scanner Setup")
        table.add_column("Tool", style="cyan")
        table.add_column("Installed")
        table.add_column("Source")
        for row in detect(s):
            table.add_row(row["key"], f"[green]{row['path']}[/green]" if row["available"] else "[yellow]not installed[/yellow]", TOOLS[row["key"]].source)
        console.print(table)
        console.print("[dim]Run 'stackparity setup --install <tool>' to install an optional tool with explicit authorization.[/dim]")
        return

    installed = {row["key"] for row in detect(s) if row["available"]}
    keys = ["syft", "trivy"] if recommended else [install.lower().strip()]
    for key in keys:
        if key not in TOOLS:
            err_console.print(f"Unknown tool '{key}'. Choose from: {', '.join(TOOLS)}", markup=False)
            raise typer.Exit(code=2)
        if key in installed:
            console.print(f"{key} is already installed.", markup=False)
            continue
        cmd = install_command(key)
        if not cmd or not shutil.which(cmd[0]):
            err_console.print(f"No supported package manager found for {key}; install it manually from {TOOLS[key].source}.", markup=False, soft_wrap=True)
            if recommended:
                continue
            raise typer.Exit(code=2)
        if not yes and not typer.confirm(f"Authorize running '{' '.join(cmd)}' from {TOOLS[key].source}?"):
            console.print(f"Skipped {key} (authorization declined).", markup=False)
            continue
        proc = subprocess.run(cmd, shell=False)
        if proc.returncode and not recommended:
            raise typer.Exit(code=proc.returncode)


@app.command()
def init(
    target: Path = typer.Argument(Path("."), help="Repository directory to initialize."),
    force: bool = typer.Option(False, "--force", help="Overwrite existing config files."),
) -> None:
    """Initialize starter stackparity.toml and CI workflow files in a repository."""
    target = target.resolve()
    cfg = target / "stackparity.toml"
    wf = target / ".github" / "workflows" / "stackparity.yml"

    created: list[str] = []
    if not cfg.exists() or force:
        cfg.write_text(
            "# StackParity local configuration\n"
            "# Select this trusted file explicitly with STACKPARITY_CONFIG.\n"
            "http_timeout_s = 25\n",
            encoding="utf-8",
        )
        created.append(str(cfg))
    if not wf.exists() or force:
        wf.parent.mkdir(parents=True, exist_ok=True)
        wf.write_text(
            "name: StackParity Security Gate\n"
            "on: [pull_request]\n"
            "jobs:\n"
            "  stackparity:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - uses: actions/setup-python@v5\n"
            "        with:\n          python-version: '3.11'\n"
            "      - run: pip install stackparity\n"
            "      - run: stackparity scan . --policy default --format sarif --out stackparity.sarif\n",
            encoding="utf-8",
        )
        created.append(str(wf))
    if created:
        console.print("[green]Initialized:[/green]\n" + "\n".join(f"  - {c}" for c in created))
    else:
        console.print("[yellow]Config files already exist (use --force to overwrite).[/yellow]")


if __name__ == "__main__":
    app()
