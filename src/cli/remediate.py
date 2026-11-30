"""Terminal remediation review, isolated application and pull-request publication.

Every function here is a thin interface over ``remediation.lifecycle`` and ``remediation.worktree_pr``; the dashboard calls the
same services, so a decision made in one interface is the decision the other one shows.
"""
from __future__ import annotations

import getpass
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Prompt
from rich.syntax import Syntax
from rich.table import Table

from remediation import lifecycle
from remediation.lifecycle import Candidate, LifecycleError

SEV_STYLE = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan"}
STATE_STYLE = {"approved": "green", "rejected": "red", "skipped": "dim", "pending_review": "yellow", "proposed": "white",
               "validation_passed": "green", "validation_failed": "red", "applied_in_isolation": "cyan", "ready_for_pr": "green",
               "pr_created": "bold green"}
PAGE_LINES = 60


_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def safe(value) -> str:
    """Repository content is untrusted: never let it inject Rich markup or terminal control sequences (ESC, CSI, OSC...)."""
    return escape(_CONTROL.sub("", str(value if value is not None else "")))


def actor() -> str:
    try:
        return getpass.getuser()
    except (OSError, KeyError, ImportError):
        return "local-user"


def is_interactive(non_interactive: bool = False) -> bool:
    if non_interactive or os.environ.get("CI") or os.environ.get("STACKPARITY_NON_INTERACTIVE"):
        return False
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


def confirm(console: Console, question: str, interactive: bool, yes: bool) -> bool:
    """Explicit authorization: --yes, or an interactive answer. Non-interactive runs never assume consent."""
    if yes:
        console.print(f"[dim]{question} authorized by --yes[/dim]")
        return True
    if not interactive:
        console.print(f"[yellow]{question} not authorized: this is a non-interactive session (pass --yes to authorize).[/yellow]")
        return False
    return Prompt.ask(f"{question} [y/N]", choices=["y", "n"], default="n", show_choices=False, console=console) == "y"


# ---------------------------------------------------------------------------------------------------------------- rendering
def _sev(sev: str) -> str:
    return f"[{SEV_STYLE.get(sev, 'white')}]{sev}[/]"


def _state(st: dict) -> str:
    label = st["state"].replace("_", " ")
    if st.get("stale"):
        label += " (approval invalidated)"
    return f"[{STATE_STYLE.get(st['state'], 'white')}]{label}[/]"


def candidates_table(rows: list[tuple[Candidate, dict]], title: str = "Remediation candidates") -> Table:
    t = Table(title=title, show_lines=False)
    t.add_column("ID", style="cyan", no_wrap=True)
    t.add_column("Severity")
    t.add_column("Type")
    t.add_column("Change")
    t.add_column("Location")
    t.add_column("State")
    for cand, st in rows:
        where = ", ".join(f"{x['path']}" + (f":{x['line']}" if x.get("line") else "") for x in cand.targets) or "-"
        kind = "manual" if cand.manual else ("dependency" if cand.kind == "dependency" else "code")
        t.add_row(safe(cand.id), _sev(cand.severity), kind, safe(cand.title), safe(where), _state(st))
    return t


def show_diff(console: Console, diff: str, full: bool = False) -> None:
    if not diff:
        console.print("[dim]No automatic change: this is a manual recommendation.[/dim]")
        return
    lines = diff.splitlines()
    if full and len(lines) > PAGE_LINES and console.is_terminal:
        with console.pager(styles=False):
            console.print(diff, markup=False, highlight=False)
        return
    shown = diff if full or len(lines) <= PAGE_LINES else "\n".join(lines[:PAGE_LINES]) + f"\n... {len(lines) - PAGE_LINES} more line(s): press d for the full diff"
    console.print(Syntax(shown, "diff", theme="ansi_dark", word_wrap=True, background_color="default"))


def show_evidence(console: Console, cand: Candidate) -> None:
    t = Table(title=f"Evidence for {cand.id}")
    if cand.kind == "dependency":
        for col in ("Advisory", "Package", "Installed", "Fixed in", "Severity", "Reachability", "Summary"):
            t.add_column(col)
        for e in cand.evidence:
            t.add_row(safe(e.get("id")) + (" (KEV)" if e.get("kev") else ""), safe(e.get("package")), safe(e.get("installed")), safe(e.get("fixed") or "-"),
                      _sev(str(e.get("severity") or "UNKNOWN").upper()), safe(e.get("reachability") or "-"), safe(e.get("summary") or ""))
    else:
        for col in ("Rule", "Engine", "Location", "Snippet", "Classification"):
            t.add_column(col)
        for e in cand.evidence:
            t.add_row(safe(e.get("id")), safe(e.get("engine")), safe(f"{e.get('file')}:{e.get('line')}"), safe((e.get("snippet") or "").strip()[:160]), safe(e.get("classification") or ""))
    console.print(t)


def show_candidate(console: Console, cand: Candidate, st: dict, index: int, total: int) -> None:
    head = [f"[bold]{safe(cand.title)}[/bold]",
            f"ID [cyan]{safe(cand.id)}[/cyan]   Severity {_sev(cand.severity)}   Confidence {safe(cand.confidence)}   State {_state(st)}",
            f"Findings: {safe(', '.join(cand.finding_ids[:12]))}" + (" ..." if len(cand.finding_ids) > 12 else "")]
    for x in cand.targets:
        head.append(f"Affected: {safe(x['path'])}" + (f" line {x['line']}" if x.get("line") else ""))
    if cand.kind == "dependency" and cand.changes:
        for ch in cand.changes[:6]:
            head.append(safe(f"Current {ch['package']} {ch.get('from') or '?'}  ->  proposed {ch['to']} ({ch.get('kind', 'bump')})"))
    elif cand.line_text:
        head.append(f"Current line: {safe(cand.line_text.strip()[:200])}")
    if cand.evidence:
        e = cand.evidence[0]
        head.append("Evidence: " + safe(f"{e.get('id')} in {e.get('package')} {e.get('installed')}" if cand.kind == "dependency"
                                        else f"{e.get('id')} ({e.get('engine')}): {(e.get('snippet') or '').strip()[:120]}")
                    + (f" (+{len(cand.evidence) - 1} more, press e)" if len(cand.evidence) > 1 else ""))
    head.append(f"Why: {safe(cand.rationale)}")
    if cand.compatibility:
        head.append(f"Compatibility risk: {safe(cand.compatibility)}")
    validation = (st.get("detail") or {}).get("validation")
    head.append(f"Validation: {safe(validation.get('status'))} (tests {safe(validation.get('tests'))})" if validation
                else "Validation: not run yet (runs in an isolated worktree after approval)")
    if cand.lock_note:
        head.append(f"Lockfile: {safe(cand.lock_note)}")
    if cand.alternatives:
        head.append("Alternatives: " + "; ".join(safe(f"[{i + 1}] {a['title']}") + (" (selected)" if a["key"] == cand.choice else "")
                                                 for i, a in enumerate(cand.alternatives)))
    if cand.manual:
        head.append(f"[yellow]Manual recommendation:[/yellow] {safe(cand.recommendation)}")
    if cand.stale_reason:
        head.append(f"[yellow]{safe(cand.stale_reason)}[/yellow]")
    if st.get("stale"):
        head.append(f"[yellow]{safe(st['reason'])}[/yellow]")
    console.print(Panel("\n".join(head), title=f"Remediation {index}/{total}", border_style="blue", expand=True))
    show_diff(console, cand.diff)


# ---------------------------------------------------------------------------------------------------------------- review
def review(console: Console, db, scan: dict, only: Optional[list[str]] = None) -> dict:
    """Interactive review session. Every decision is recorded individually as it is made."""
    def load() -> list[Candidate]:
        cs = lifecycle.candidates(scan, lifecycle.choices_of(db, scan["repo"]["scan_id"]))
        return [c for c in cs if not only or c.id in only]

    cands = load()
    if not cands:
        console.print("[green]No remediation candidates for this scan.[/green]")
        return {"approved": 0, "rejected": 0, "skipped": 0}
    tally = {"approved": 0, "rejected": 0, "skipped": 0}
    console.print(f"[bold]{len(cands)}[/bold] candidate(s). Nothing is changed in your repository during review.")
    i = 0
    shown = None
    while i < len(cands):
        cand = cands[i]
        st = lifecycle.status(db, scan, cand)
        if st["state"] == "pr_created":
            i += 1
            continue
        if shown != (cand.id, cand.choice):  # redraw only when the candidate (or its selected fix) changes
            show_candidate(console, cand, st, i + 1, len(cands))
            shown = (cand.id, cand.choice)
        options = (["s", "r", "e", "l", "x", "q"] if cand.manual else ["a", "r", "s", "d", "e", "o", "l", "g", "x", "q"])
        legend = ("[s]kip  [r]eject  [e]vidence  [l]ist  e[x]port  [q]uit" if cand.manual else
                  "[a]pprove  [r]eject  [s]kip  [d]iff  [e]vidence  [o]ther fix  [l]ist  [g]roup approve  e[x]port  [q]uit")
        choice = Prompt.ask(legend, choices=options, show_choices=False, console=console)
        try:
            if choice == "a":
                reason = Prompt.ask("Reason (optional)", default="Reviewed the diff and evidence", console=console)
                lifecycle.decide(db, scan, cand, "approved", actor(), reason)
                tally["approved"] += 1
                console.print(f"[green]{cand.id} approved.[/green] Only this change is approved.")
                i += 1
            elif choice == "r":
                reason = Prompt.ask("Reason", default="Rejected after review", console=console)
                lifecycle.decide(db, scan, cand, "rejected", actor(), reason)
                tally["rejected"] += 1
                i += 1
            elif choice == "s":
                lifecycle.decide(db, scan, cand, "skipped", actor(), "Skipped; review later")
                tally["skipped"] += 1
                i += 1
            elif choice == "d":
                show_diff(console, cand.diff, full=True)
            elif choice == "e":
                show_evidence(console, cand)
            elif choice == "o":
                if len(cand.alternatives) < 2 or not any(a.get("patch") for a in cand.alternatives):
                    console.print("[yellow]No alternative automatic fix exists for this candidate.[/yellow]")
                    for a in cand.alternatives:
                        console.print(f"  - {a['title']}", markup=False)
                    continue
                n = Prompt.ask("Alternative number", choices=[str(k + 1) for k in range(len(cand.alternatives))], console=console)
                alt = cand.alternatives[int(n) - 1]
                cands[i] = lifecycle._rechoose(scan, cand, alt["key"])
                lifecycle.transition(db, scan, cands[i], "pending_review", actor(), f"Selected alternative {alt['key']}")
            elif choice == "l":
                console.print(candidates_table([(c, lifecycle.status(db, scan, c)) for c in cands]))
            elif choice == "g":
                ids = [x.strip().upper() for x in Prompt.ask("IDs to approve (comma separated)", console=console).split(",") if x.strip()]
                group = [c for c in cands if c.id in ids and not c.manual]
                missing = set(ids) - {c.id for c in group}
                if missing:
                    console.print(f"[yellow]Not approvable or unknown: {', '.join(sorted(missing))}[/yellow]")
                if group:
                    for c in group:
                        console.print(f"[bold]{c.id}[/bold] {c.title}")
                        show_diff(console, c.diff)
                    if Prompt.ask(f"Approve exactly these {len(group)} change(s)? [y/N]", choices=["y", "n"], default="n", show_choices=False, console=console) == "y":
                        for c in group:
                            lifecycle.decide(db, scan, c, "approved", actor(), "Approved as part of a reviewed group")
                            tally["approved"] += 1
            elif choice == "x":
                path = Prompt.ask("Export the approved changes as a patch file to", default=str(default_patch_path(scan)), console=console)
                export_patch(console, db, scan, Path(path))
            elif choice == "q":
                console.print("[yellow]Review cancelled. Decisions already recorded are kept; nothing else changed.[/yellow]")
                break
        except LifecycleError as exc:
            console.print(f"[red]{safe(exc)}[/red]")
            cands = load()
    console.print(f"Session: {tally['approved']} approved, {tally['rejected']} rejected, {tally['skipped']} skipped.")
    return tally


# ---------------------------------------------------------------------------------------------------------------- apply / export
def default_patch_path(scan: dict) -> Path:
    from config.settings import get_settings
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    d = get_settings().artifacts_dir / "patches"
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{scan['repo']['scan_id']}-{stamp}.patch"


def export_patch(console: Console, db, scan: dict, out: Path, run=None) -> Optional[Path]:
    root = lifecycle.repo_root_of(scan)
    approved = lifecycle.approved(db, scan)
    if not approved or not root:
        console.print("[yellow]No approved, applicable change to export.[/yellow]")
        return None
    diff = run.diff if run is not None and run.diff else lifecycle.combined_diff(*lifecycle.materialize(root, approved))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(diff, encoding="utf-8", newline="")
    console.print(f"[green]Wrote {len(approved)} approved change(s) to {out}[/green]  Apply later with: git apply \"{out}\"")
    return out


def apply_to_working_tree(console: Console, scan: dict, files: dict[str, str], originals: dict[str, str]) -> bool:
    """Write the validated contents into the user's checkout, only if every affected file is still exactly as reviewed."""
    root = lifecycle.repo_root_of(scan)
    for rel, text in originals.items():
        if lifecycle.read_file(root, rel) != text:
            console.print(f"[red]{rel} changed since the review; nothing was written. Rescan and review again.[/red]")
            return False
    for rel, text in files.items():
        lifecycle.safe_target(root, rel).write_bytes(text.encode("utf-8"))
    console.print(f"[green]Applied the approved changes to {len(files)} file(s) in {root}.[/green] They are uncommitted; review with git diff.")
    return True


def execute(console: Console, db, scan: dict, *, run_tests: bool, lockfiles: bool, publish: Optional[Callable] = None, base: Optional[str] = None):
    """Validate the approved changes in an isolated worktree (shared service) and print the actual results."""
    approved = lifecycle.approved(db, scan)
    if approved:
        console.print(f"Validating {len(approved)} approved change(s) in an isolated Git worktree: {', '.join(c.id for c in approved)}")
    with console.status("Applying in a temporary worktree, checking compatibility and rescanning...") if console.is_terminal and publish is None else _null():
        run, files, error = lifecycle.validate_approved(db, scan, actor(), run_tests=run_tests, lockfiles=lockfiles, publish=publish, base=base)
    if error:
        console.print(f"[yellow]{safe(error)}[/yellow]")
        if "approve" in error:
            console.print("Review with 'stackparity fix --interactive', or approve one with 'stackparity fix --approve ID'.")
        return None, None
    show_run(console, run)
    return run, files


class _null:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def show_run(console: Console, run) -> None:
    r = run.rescan or {}
    fixed = "not measured" if r.get("fixed_cve") is None else f"{r.get('fixed_cve')}/{r.get('targeted_cve')}"
    color = {"validated": "green", "failed": "red"}.get(run.validation_status, "yellow")
    lines = [f"Changes: {safe(', '.join(run.item_ids))}", f"Files: {safe(', '.join(run.files_changed) or 'none')}",
             f"Tests: {safe(run.tests_status)} ({safe(run.tests_detail)})",
             f"Rescan: advisories fixed {fixed}; new high/critical {r.get('new_high_critical', 'not measured')}; "
             f"non-CVE fixed {r.get('fixed_non_cve', 'n/a')}/{r.get('targeted_non_cve', 0)}; new non-CVE {r.get('new_non_cve', 'n/a')}"]
    if r.get("error"):
        lines.append(f"Rescan error: {safe(r['error'])}")
    for e in run.lockfiles:
        lines.append(f"Lockfile {safe(', '.join(e['lockfiles']))}: {safe(e['status'].replace('_', ' '))}")
    for w in run.compat_warnings[:8]:
        lines.append(f"Compatibility: {safe(w)}")
    lines.append(f"Validation status: [{color}]{run.validation_status}[/{color}]"
                 + ("  (tests did not run, so this is not a full validation)" if run.validation_status == "partially_validated_no_tests" else ""))
    if run.error:
        lines.append(f"[red]{safe(run.error)}[/red]")
    console.print(Panel("\n".join(lines), title="Isolated validation (temporary worktree, your checkout untouched)", border_style=color))
    if run.diff:
        console.print("[bold]Final diff[/bold]")
        show_diff(console, run.diff)


# ---------------------------------------------------------------------------------------------------------------- git / PR
def git_context(root: Path) -> dict:
    from core.git_manager import run_git
    from remediation.worktree_pr import gh_executable
    gh = gh_executable()
    ctx = {"branch": None, "remote": None, "provider": None, "gh": bool(gh), "gh_auth": False, "problems": []}
    ctx["branch"] = run_git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=root, check=False).stdout.strip() or None
    remote = run_git(["config", "--get", "remote.origin.url"], cwd=root, check=False)  # as configured (before insteadOf rewriting)
    ctx["remote"] = remote.stdout.strip() if remote.returncode == 0 else None
    if ctx["remote"]:
        ctx["provider"] = "github" if "github.com" in ctx["remote"] else "other"
    else:
        ctx["problems"].append("No 'origin' remote is configured.")
    if ctx["provider"] == "other":
        ctx["problems"].append("Pull requests can only be opened automatically on GitHub; other providers get a patch export.")
    if not ctx["gh"]:
        ctx["problems"].append("GitHub CLI (gh) is not installed: https://cli.github.com")
    elif ctx["provider"] == "github":
        p = subprocess.run([gh, "auth", "status", "--hostname", "github.com"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, shell=False)
        ctx["gh_auth"] = p.returncode == 0
        if not ctx["gh_auth"]:
            ctx["problems"].append("GitHub CLI is not authenticated: run 'gh auth login'.")
    return ctx


def preview_publish(console: Console, run, ctx: dict, base: Optional[str]) -> None:
    body = run.pr_body if len(run.pr_body) < 4000 else run.pr_body[:4000] + "\n..."
    console.print(Panel(safe(f"Branch: {run.branch}\nCommit: {(run.commit_sha or '')[:12]}  {run.commit_message.splitlines()[0]}\n"
                             f"Remote: {ctx.get('remote')}\nBase: {base or 'repository default'}\nTitle: {run.pr_title}"),
                        title="Pull request preview", border_style="magenta"))
    console.print(body, markup=False, highlight=False)
