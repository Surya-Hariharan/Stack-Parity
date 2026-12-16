"""High-speed local Starlette + Uvicorn backend for the StackParity React dashboard.

Serves the compiled Vite/React SPA from src/stackparity/web_dist/ and provides
REST + WebSocket endpoints backed directly by the local SQLite database.
"""
from __future__ import annotations

import asyncio
import getpass
import hmac
import json
import os
import re
import secrets
import threading
from concurrent.futures import CancelledError
import sys
from pathlib import Path
from typing import Any

_PKG_PARENT = str(Path(__file__).resolve().parent.parent)
if _PKG_PARENT not in sys.path:
    sys.path.insert(0, _PKG_PARENT)
import stackparity  # noqa: E402,F401  (an installed wheel puts the engine modules on sys.path here)

from starlette.applications import Starlette  # noqa: E402
from starlette.middleware.trustedhost import TrustedHostMiddleware  # noqa: E402
from starlette.responses import Response  # noqa: E402
from starlette.routing import Mount, Route, WebSocketRoute  # noqa: E402
from starlette.staticfiles import StaticFiles  # noqa: E402
from starlette.websockets import WebSocket, WebSocketDisconnect  # noqa: E402

from config.settings import get_settings  # noqa: E402
from reporting import json_exporter, report_generator  # noqa: E402
from reporting.sarif import to_sarif  # noqa: E402
from reporting.view import dashboard_view  # noqa: E402
from reporting.vex import to_vex  # noqa: E402
from storage.database import Database  # noqa: E402
from stackparity import __version__  # noqa: E402
from storage.memory import Memory  # noqa: E402

WEB_DIST_DIR = Path(__file__).resolve().parent / "web_dist"
# Writes need this per-launch token. The page receives it in a meta tag; other sites cannot read it (same-origin policy) and
# DNS rebinding is refused by the Host check, so only this dashboard's own page can change state.
SESSION_TOKEN = os.environ.get("STACKPARITY_DASHBOARD_TOKEN") or secrets.token_urlsafe(24)


def _json_resp(payload: Any, status_code: int = 200) -> Response:
    return Response(
        content=json.dumps(payload, default=str),
        status_code=status_code,
        media_type="application/json",
    )


def _local_user() -> str:
    try:
        return getpass.getuser()
    except (OSError, KeyError, ImportError):
        return "local-user"


def _db() -> Database:
    return Database(get_settings().db_path)


def _list_scans(limit: int = 25) -> list[dict[str, Any]]:
    return _db().list_scans(limit)


def _db_mtime_ns(p: Path) -> int:
    wal = Path(f"{p}-wal")
    times = [0]
    for file in (p, wal):
        try:
            times.append(file.stat().st_mtime_ns)
        except FileNotFoundError:
            continue
    return max(times)


async def api_job(request):
    state = request.app.state
    if request.method == "GET":
        return _json_resp(state.job)
    body = await _write_body(request)
    if isinstance(body, Response):
        return body
    busy = state.job.get("status") in ("running", "cancelling")
    if request.method == "DELETE":
        if not busy:
            return _json_resp({"error": "No active scan"}, 409)
        state.cancel.set()
        state.job = {**state.job, "status": "cancelling"}
        return _json_resp(state.job, 202)
    if busy:
        return _json_resp({"error": "A scan is already running"}, 409)
    target = body.get("target")
    offline = body.get("offline", False)
    deep = body.get("deep", False)
    if not isinstance(target, str) or not target.strip() or not isinstance(offline, bool) or not isinstance(deep, bool):
        return _json_resp({"error": "A local directory and boolean offline and deep modes are required"}, 400)
    path = Path(target).expanduser()
    if path.as_posix().startswith("//") or not path.is_dir():
        return _json_resp({"error": "Local directory unavailable"}, 400)
    from core.scan_orchestrator import ScanOptions, run_scan
    loop = asyncio.get_running_loop()
    state.cancel = threading.Event()
    state.job = {"status": "running", "target": str(path), "progress": 0.0}
    def progress(event):
        if state.job.get("status") in ("running", "cancelling"):
            state.job = {**state.job, "step": event["step"], "agent": event.get("agent"), "message": event["message"], "progress": event["progress"]}
    async def execute():
        try:
            options = ScanOptions.for_profile(str(path.resolve()), deep=deep, offline=offline, cancelled=state.cancel.is_set)
            result = await asyncio.to_thread(run_scan, options, on_event=lambda e: loop.call_soon_threadsafe(progress, e))
            state.job = {"status": result["status"], "scan_id": result["repo"]["scan_id"]}
        except (CancelledError, asyncio.CancelledError):
            state.job = {"status": "cancelled"}
        except Exception as exc:
            state.job = {"status": "failed", "error": str(exc)[:300]}
    state.task = asyncio.create_task(execute())
    return _json_resp(state.job, 202)


async def api_health(request) -> Response:  # type: ignore[no-untyped-def]
    return _json_resp({"status": "ok", "version": __version__})


async def api_diagnostics(request) -> Response:  # type: ignore[no-untyped-def]
    from core.capabilities import diagnostics
    return _json_resp(await asyncio.to_thread(diagnostics, get_settings()))


def api_list_scans(request) -> Response:  # type: ignore[no-untyped-def]
    try:
        limit = int(request.query_params.get("limit", "25"))
        offset = int(request.query_params.get("offset", "0"))
        if not 1 <= limit <= 1000 or not 0 <= offset <= 2**31-1:
            raise ValueError
    except ValueError:
        return _json_resp({"error": "limit must be between 1 and 1000"}, 400)
    return _json_resp({"scans": _db().list_scans(limit, offset)})



def api_get_scan(request) -> Response:  # type: ignore[no-untyped-def]
    scan_id = request.path_params["scan_id"]
    db = _db()
    if scan_id == "latest":
        recent = db.list_scans(limit=1)
        if not recent:
            return _json_resp({"error": "No scans found"}, status_code=404)
        scan_id = recent[0]["scan_id"]
    data = db.load_scan(scan_id)
    if not data:
        return _json_resp({"error": f"Scan {scan_id} not found"}, status_code=404)

    data["remediation_runs"] = db.remediation_runs(scan_id)
    try:
        from remediation import lifecycle
        data["remediation_lifecycle"] = lifecycle.overview(db, data)
    except Exception as exc:  # the scan is still readable; say why the review list is missing
        data["remediation_lifecycle"] = []
        data.setdefault("limitations", []).append(f"Remediation review state unavailable: {type(exc).__name__}")
    # Enrich with persisted approval decisions
    try:
        mem = Memory(db)
        repo_url = (data.get("repo") or {}).get("url") or ""
        if repo_url:
            data["approvals"] = mem.approvals(repo_url)
    except Exception:
        data.setdefault("limitations", []).append("Approval history is unavailable.")
    try:
        data["view"] = dashboard_view(data)
    except (KeyError, TypeError, AttributeError) as exc:
        return _json_resp({"error": f"Stored scan {scan_id} cannot be read ({type(exc).__name__}). Scan the project again."}, 422)
    return _json_resp(data)


async def _write_body(request):
    if request.headers.get("origin") not in (None, str(request.base_url).rstrip("/")):
        return _json_resp({"error": "Cross-origin write denied"}, 403)
    if not hmac.compare_digest(request.headers.get("x-stackparity-token", ""), SESSION_TOKEN):
        return _json_resp({"error": "Missing or invalid dashboard session token; reload the page opened by 'stackparity dashboard'"}, 403)
    if request.headers.get("content-type", "").split(";")[0] != "application/json":
        return _json_resp({"error": "JSON required"}, 415)
    try:
        payload = bytearray()
        async for chunk in request.stream():
            if len(payload) + len(chunk) > 16384:
                return _json_resp({"error": "Request too large"}, 413)
            payload.extend(chunk)
        body = json.loads(payload)
    except ValueError:
        return _json_resp({"error": "Invalid JSON"}, 400)
    if not isinstance(body, dict) or any(isinstance(v, str) and len(v) > 4096 for v in body.values()):
        return _json_resp({"error": "Invalid decision fields"}, 400)
    return body


async def api_pr_preview(request):
    scan = _db().load_scan(request.path_params["scan_id"])
    items = ((scan or {}).get("remediation") or {}).get("items") or []
    item = next((r for r in items if r.get("id") == request.path_params["item_id"]), None)
    if not item:
        return _json_resp({"error": "Proposal unavailable"}, 404)
    from remediation.pr_template_engine import render_pull_request
    title, body, _ = render_pull_request(item, scan["repo"], impact=item.get("reachability_impact"))
    return Response(f"# {title}\n\n{body}", media_type="text/markdown",
                    headers={"Content-Disposition": 'attachment; filename="pull-request.md"'})


async def api_remediation_decision(request) -> Response:  # type: ignore[no-untyped-def]
    """Record a review decision through the same lifecycle service the CLI uses."""
    from remediation import lifecycle
    body = await _write_body(request)
    if isinstance(body, Response):
        return body
    if any(not isinstance(v, (str, type(None))) for v in body.values()):
        return _json_resp({"error": "Expected text fields"}, 400)
    decision = {"needs_review": "pending_review"}.get((body.get("decision") or "").strip().lower(), (body.get("decision") or "").strip().lower())
    if decision not in lifecycle.DECISIONS:
        return _json_resp({"error": f"Decision must be one of: {', '.join(lifecycle.DECISIONS)}"}, 400)
    db = _db()
    data = db.load_scan(request.path_params["scan_id"])
    if not data:
        return _json_resp({"error": "Scan not found"}, 404)
    item_id = request.path_params["item_id"]
    if decision == "approved":
        from remediation import checkout
        problem = await asyncio.to_thread(checkout.prepare, data)
        if problem:
            return _json_resp({"error": problem}, 409)
    cand = next((c for c in lifecycle.candidates(data, lifecycle.choices_of(db, data["repo"]["scan_id"])) if c.id == item_id), None)
    if not cand:
        return _json_resp({"error": f"Candidate {item_id} not found"}, 404)
    try:
        status = await asyncio.to_thread(lifecycle.decide, db, data, cand, decision, _local_user(),
                                         (body.get("reason") or f"{decision} via dashboard").strip()[:1000], body.get("choice"))
    except lifecycle.LifecycleError as exc:
        return _json_resp({"error": str(exc)}, 409)
    return _json_resp({"status": "ok", "item_id": item_id, "state": status})


def _run_payload(run, applied: list[str] | None = None) -> dict:
    import hashlib
    return {"validation_status": run.validation_status, "tests": run.tests_status, "tests_detail": run.tests_detail,
            "rescan": run.rescan, "lockfiles": run.lockfiles, "lock_consistent": run.lock_consistent, "generated": sorted(run.generated),
            "policy": run.policy, "diff": run.diff, "diff_sha256": hashlib.sha256(run.diff.encode()).hexdigest() if run.diff else None,
            "files": run.files_changed, "branch": run.branch if run.published else None, "pr_url": run.pr_url,
            "reused_pr": run.reused_pr, "applied": applied, "error": run.error}


async def api_remediation_execute(request) -> Response:  # type: ignore[no-untyped-def]
    """Approved changes through the shared lifecycle: ``validate`` in an isolated worktree, ``publish`` a pull request, or
    ``apply`` them to the working tree. Same rules as the CLI: the scan's execution policy applies (network only with
    ``allow_network``), publication and application each need their own confirmation, and ``apply`` writes only the
    validated diff the page displayed (``expected_diff_sha256``)."""
    from core import netpolicy
    from remediation import lifecycle
    body = await _write_body(request)
    if isinstance(body, Response):
        return body
    action = request.path_params["action"]
    if action not in ("validate", "publish", "apply", "auto_publish"):
        return _json_resp({"error": "Unknown action"}, 404)
    flags = {k: body.get(k) is True for k in ("run_tests", "lockfiles", "allow_network", "include_lockfiles", "allow_stale_lockfile")}
    db = _db()
    data = db.load_scan(request.path_params["scan_id"])
    if not data:
        return _json_resp({"error": "Scan not found"}, 404)
    policy = netpolicy.for_scan(data)
    if policy.offline and flags["allow_network"]:
        policy = policy.authorize(["compatibility", "package_manager", "git_remote", "pr_publish"], f"{_local_user()} (dashboard)")
    from remediation import checkout
    problem = await asyncio.to_thread(checkout.prepare, data, policy)  # GitHub-URL scan: managed checkout of the scanned commit
    if problem:
        return _json_resp({"error": problem}, 409)
    if action == "auto_publish":
        if body.get("confirm") != "auto_publish":
            return _json_resp({"error": "Automatic pull requests need explicit confirmation"}, 400)
        if not policy.allows("git_remote") or not policy.allows("pr_publish"):
            return _json_resp({"error": f"This scan ran offline ({policy.origin}). Publishing needs network access: confirm it with allow_network."}, 409)
        from cli.remediate import git_context
        ctx = await asyncio.to_thread(git_context, lifecycle.repo_root_of(data))
        if not (ctx.get("provider") == "github" and ctx.get("gh_auth")):
            return _json_resp({"error": "Pull requests cannot be opened from here: " + " ".join(ctx.get("problems") or [])}, 409)
        from remediation import auto_pr
        out = await asyncio.to_thread(auto_pr.run_auto_pr, db, data, f"{_local_user()} (dashboard)", policy=policy,
                                      lockfiles=True, run_tests=flags["run_tests"])
        return _json_resp(out, 409 if out.get("error") else 200)
    publish = None
    if action == "publish":
        if body.get("confirm") != "publish":
            return _json_resp({"error": "Publishing needs explicit confirmation"}, 400)
        if not policy.allows("git_remote") or not policy.allows("pr_publish"):
            return _json_resp({"error": f"This scan ran offline ({policy.origin}). Publishing needs network access: confirm it with allow_network."}, 409)
        from cli.remediate import git_context
        root = lifecycle.repo_root_of(data)
        ctx = await asyncio.to_thread(git_context, root) if root else {"problems": ["Repository not available locally"]}
        if not (ctx.get("provider") == "github" and ctx.get("gh_auth")):
            return _json_resp({"error": "A pull request cannot be opened from here: " + " ".join(ctx.get("problems") or []) +
                               " Use 'stackparity pr' for a patch export."}, 409)

        def publish(run) -> bool:  # the user confirmed this exact action in the dashboard; stale lockfiles need their own consent
            return run.lock_consistent or flags["allow_stale_lockfile"]
    if action == "apply":
        if body.get("confirm") != "apply":
            return _json_resp({"error": "Applying to the working tree needs explicit confirmation"}, 400)
        if not isinstance(body.get("expected_diff_sha256"), str):
            return _json_resp({"error": "Validate first and send the expected_diff_sha256 of the diff you reviewed"}, 400)
    run, files, error = await asyncio.to_thread(lifecycle.validate_approved, db, data, _local_user(), run_tests=flags["run_tests"],
                                                lockfiles=flags["lockfiles"], publish=publish, policy=policy)
    if error:
        return _json_resp({"error": error}, 409)
    if action == "publish" and not run.published and not run.error:
        run.error = "Not published: a lockfile does not match its manifest (send allow_stale_lockfile to accept that)."
    if action != "apply":
        return _json_resp(_run_payload(run))
    payload = _run_payload(run)
    if payload["diff_sha256"] != body["expected_diff_sha256"]:
        return _json_resp({**payload, "error": "The validated diff differs from the one you reviewed; review the new diff and apply again."}, 409)
    try:
        written = await asyncio.to_thread(lifecycle.apply_to_working_tree, db, data, run, *files, _local_user(),
                                          include_generated=flags["include_lockfiles"], allow_inconsistent_lockfile=flags["allow_stale_lockfile"])
    except lifecycle.LifecycleError as exc:
        return _json_resp({**payload, "error": str(exc)}, 409)
    return _json_resp(_run_payload(run, written))


def api_export_scan(request) -> Response:  # type: ignore[no-untyped-def]
    scan_id = request.path_params["scan_id"]
    kind = request.path_params["kind"].lower()
    db = _db()
    data = db.load_scan(scan_id)
    if not data:
        return _json_resp({"error": "Scan not found"}, status_code=404)
    name = (data.get("repo") or {}).get("name") or "stackparity"

    name = re.sub(r"[^a-zA-Z0-9_.-]", "_", name)[:100]
    if kind == "sbom":
        from sbom.exporters import stored_sbom_path
        try:
            sbom_path = stored_sbom_path(data, get_settings().artifacts_dir)
            return Response(
                content=Path(sbom_path).read_bytes(),
                media_type="application/json",
                headers={"Content-Disposition": f'attachment; filename="{name}-sbom.cdx.json"'},
            )
        except OSError:
            return _json_resp({"error": "SBOM file not available"}, status_code=404)

    extras = {}
    if kind in ("vex", "markdown", "html"):
        try:
            mem = Memory(db)
            url = (data.get("repo") or {}).get("url") or ""
            extras = {"decisions": mem.decisions(url)}
            if kind != "vex":
                extras.update(approvals=mem.approvals(url), audit=mem.audit_log(url, 30))
        except Exception:
            extras = {}

    if kind == "sarif":
        return Response(
            content=json_exporter.dumps(to_sarif(data)),
            media_type="application/sarif+json",
            headers={"Content-Disposition": f'attachment; filename="{name}.sarif"'},
        )
    if kind == "vex":
        return Response(
            content=json_exporter.dumps(to_vex(data, extras.get("decisions"))),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{name}.vex.json"'},
        )
    if kind == "vulnerabilities":
        return Response(
            content=json_exporter.dumps(json_exporter.vulnerability_export(data)),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{name}-vulnerabilities.json"'},
        )
    if kind == "consolidated":
        return Response(
            content=json_exporter.dumps(json_exporter.consolidated_export(data)),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{name}-consolidated.json"'},
        )
    if kind == "markdown":
        return Response(
            content=report_generator.generate_markdown(data, extras),
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="{name}-report.md"'},
        )
    if kind == "html":
        return Response(
            content=report_generator.generate_html(data, extras),
            media_type="text/html",
            headers={"Content-Disposition": f'attachment; filename="{name}-report.html"'},
        )
    return _json_resp({"error": f"Unknown export kind: {kind}"}, status_code=400)


async def ws_sync(websocket: WebSocket) -> None:
    """Push live SQLite DB updates to connected React clients."""
    if websocket.headers.get("origin") != f"http://{websocket.headers.get('host')}":
        await websocket.close(code=1008)
        return
    await websocket.accept()
    db_path = get_settings().db_path
    last_mtime = _db_mtime_ns(db_path)
    try:
        recent = await asyncio.to_thread(_list_scans, 25)
        await websocket.send_text(json.dumps({
            "type": "connected",
            "latest_scan_id": recent[0]["scan_id"] if recent else None,
            "scans": recent,
        }))
        while True:
            try:
                message = await asyncio.wait_for(websocket.receive(), timeout=1.0)
                if message["type"] == "websocket.disconnect":
                    break
            except asyncio.TimeoutError:
                pass
            cur_mtime = _db_mtime_ns(db_path)
            if cur_mtime != last_mtime:
                last_mtime = cur_mtime
                scans = await asyncio.to_thread(_list_scans, 25)
                await websocket.send_text(json.dumps({
                    "type": "db_updated",
                    "latest_scan_id": scans[0]["scan_id"] if scans else None,
                    "scans": scans,
                }))
    except WebSocketDisconnect:
        return


async def spa_fallback(request) -> Any:  # type: ignore[no-untyped-def]
    index_file = WEB_DIST_DIR / "index.html"
    if index_file.exists():
        html = index_file.read_text(encoding="utf-8").replace(
            "<head>", f'<head><meta name="stackparity-token" content="{SESSION_TOKEN}">', 1)
        return Response(html, media_type="text/html", headers={"Cache-Control": "no-store"})
    return _json_resp(
        {"message": "StackParity API is running. Build frontend/ into src/stackparity/web_dist/ to serve the UI."}
    )


async def api_unknown(request) -> Response:  # type: ignore[no-untyped-def]
    return _json_resp({"error": "Unknown API endpoint"}, 404)


_SECURITY_HEADERS = [
    (b"referrer-policy", b"no-referrer"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"content-security-policy", b"default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; "
                                 b"connect-src 'self' ws://127.0.0.1:* ws://localhost:*; worker-src 'self' blob:; "
                                 b"frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"),
]


class SecurityHeaders:
    """Pure ASGI middleware: no referrer (the session token never appears in URLs, and links leak nothing), no framing,
    no MIME sniffing, a same-origin content policy, and no caching of API responses."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        is_api = scope.get("path", "").startswith("/api/")

        async def wrapped(message):
            if message["type"] == "http.response.start":
                headers = [(k, v) for k, v in message.get("headers", []) if k.lower() not in {h for h, _ in _SECURITY_HEADERS}]
                headers += _SECURITY_HEADERS
                if is_api and not any(k.lower() == b"cache-control" for k, _ in headers):
                    headers.append((b"cache-control", b"no-store"))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, wrapped)


def _watch_parent() -> None:
    """Exit when the ``stackparity dashboard`` process that started this server is gone, however it ended (Ctrl+C, a closed
    terminal, a kill), so the server never outlives its launcher and keeps the port. Active only when the launcher set
    STACKPARITY_PARENT_PID."""
    raw = os.environ.get("STACKPARITY_PARENT_PID", "")
    if not raw.isdigit():
        return
    pid = int(raw)
    if os.name == "nt":
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE: holding the handle also pins the PID
        if not handle:
            os._exit(0)

        def wait() -> None:
            kernel32.WaitForSingleObject(handle, 0xFFFFFFFF)
            os._exit(0)
    else:
        import time
        original = os.getppid()

        def wait() -> None:
            while True:
                if os.getppid() != original:
                    os._exit(0)
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    os._exit(0)
                except PermissionError:
                    pass
                time.sleep(1)
    threading.Thread(target=wait, name="stackparity-parent-watchdog", daemon=True).start()


def create_app() -> Starlette:
    routes: list[Any] = [
        Route("/api/job", api_job, methods=["GET", "POST", "DELETE"]),
        Route("/api/health", api_health),
        Route("/api/diagnostics", api_diagnostics),
        Route("/api/scans", api_list_scans),
        Route("/api/scans/{scan_id}", api_get_scan),
        Route("/api/scans/{scan_id}/remediation/{item_id}/preview", api_pr_preview),
        Route("/api/scans/{scan_id}/remediation/{item_id}", api_remediation_decision, methods=["POST"]),
        Route("/api/scans/{scan_id}/remediation-actions/{action}", api_remediation_execute, methods=["POST"]),
        Route("/api/scans/{scan_id}/export/{kind}", api_export_scan),
        WebSocketRoute("/ws/sync", ws_sync),
        Route("/api/{path:path}", api_unknown),
    ]
    assets_dir = WEB_DIST_DIR / "assets"
    if assets_dir.exists():
        routes.append(Mount("/assets", app=StaticFiles(directory=str(assets_dir)), name="assets"))
    routes.append(Route("/{path:path}", spa_fallback))
    routes.append(Route("/", spa_fallback))

    app = Starlette(debug=False, routes=routes)
    app.state.job = {"status": "idle"}
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])
    app.add_middleware(SecurityHeaders)
    return app


app = create_app()
_watch_parent()
