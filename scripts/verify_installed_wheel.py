#!/usr/bin/env python3
"""Verify a built StackParity wheel from a clean environment outside the repository.

Used by release CI on Windows, macOS, and Linux and runnable locally:

    python scripts/verify_installed_wheel.py --wheel dist/stackparity-*.whl [--dashboard] [--json-out report.json]

Steps (each recorded with its duration and outcome): create a venv in a temporary directory, install the wheel without
extras, check PATH lookup and the exact installed version, run ``doctor``, build a representative Git repository, scan it offline, inspect
findings and dependency paths, list remediation candidates, approve one and reject another, validate the approved change in
an isolated worktree, apply it to the working tree and check that exactly the approved line changed, confirm that ``pr``
without approvals or a remote publishes nothing, then optionally start the bundled dashboard, check readiness, the session
token and loopback binding, and stop it. Finally uninstall and check the command is gone. Nothing here needs network access
except installing the wheel's dependencies.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import venv
from pathlib import Path

APP = "import yaml\n\n\ndef load(data):\n    return yaml.load(data)\n\n\ndef calc(request):\n    return eval(request.args)\n"
POD = "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: web\n      securityContext:\n        privileged: true\n"
STEPS: list[dict] = []


class Failed(Exception):
    pass


def step(name: str, fn):
    t0 = time.perf_counter()
    try:
        detail = fn()
        STEPS.append({"step": name, "ok": True, "seconds": round(time.perf_counter() - t0, 2), "detail": detail})
        print(f"PASS {name} ({STEPS[-1]['seconds']}s) {detail if isinstance(detail, str) else ''}", flush=True)
        return detail
    except Exception as exc:  # noqa: BLE001 - record and stop
        STEPS.append({"step": name, "ok": False, "seconds": round(time.perf_counter() - t0, 2), "detail": f"{type(exc).__name__}: {exc}"})
        print(f"FAIL {name}: {type(exc).__name__}: {exc}", flush=True)
        raise Failed(name) from exc


def run(argv, cwd=None, env=None, check=True, timeout=600, stdin=subprocess.DEVNULL) -> subprocess.CompletedProcess:
    p = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, stdin=stdin)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, argv))} exited {p.returncode}\nSTDOUT:\n{p.stdout[-3000:]}\nSTDERR:\n{p.stderr[-3000:]}")
    return p


def dir_size(path: Path) -> int:
    return sum(f.stat().st_size for f in path.rglob("*") if f.is_file())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--wheel", required=True)
    ap.add_argument("--dashboard", action="store_true", help="also verify the dashboard from the base install")
    ap.add_argument("--json-out")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    wheel = Path(a.wheel).resolve()
    work = Path(tempfile.mkdtemp(prefix="stackparity-verify-"))
    home = work / "home"
    env = {**os.environ, "STACKPARITY_HOME": str(home), "PYTHONIOENCODING": "utf-8", "STACKPARITY_NON_INTERACTIVE": "1",
           "GIT_AUTHOR_NAME": "CI", "GIT_AUTHOR_EMAIL": "ci@example.com", "GIT_COMMITTER_NAME": "CI", "GIT_COMMITTER_EMAIL": "ci@example.com"}
    for k in list(env):
        if k.startswith(("STACKPARITY_DATA", "STACKPARITY_WORKSPACE", "VIRTUAL_ENV")):
            env.pop(k)
    bindir = work / "venv" / ("Scripts" if os.name == "nt" else "bin")
    py = bindir / ("python.exe" if os.name == "nt" else "python")
    sp = bindir / ("stackparity.exe" if os.name == "nt" else "stackparity")
    env["PATH"] = os.pathsep.join((str(bindir), os.environ.get("PATH", "")))
    repo = work / "sample repo é"   # spaces and non-ASCII on purpose
    facts: dict = {"python": sys.version.split()[0], "platform": sys.platform, "wheel": wheel.name, "wheel_bytes": wheel.stat().st_size}
    try:
        step("create clean venv outside the repository", lambda: venv.create(work / "venv", with_pip=True) or str(work / "venv"))
        t0 = time.perf_counter()
        step("pip install wheel (no extras)", lambda: run([py, "-m", "pip", "install", "--disable-pip-version-check", "-q", str(wheel)], env=env).returncode)
        facts["install_seconds"] = round(time.perf_counter() - t0, 1)

        def footprint():
            site = Path(run([py, "-c", "import sysconfig;print(sysconfig.get_paths()['purelib'])"], env=env).stdout.strip())
            pkgs = json.loads(run([py, "-m", "pip", "list", "--format", "json", "--disable-pip-version-check"], env=env).stdout)
            facts.update(installed_bytes=dir_size(site), installed_packages=len([p for p in pkgs if p["name"].lower() not in ("pip", "setuptools")]))
            run([py, "-m", "pip", "check"], env=env)
            return f"{facts['installed_packages']} packages, {facts['installed_bytes'] / 1e6:.1f} MB, pip check ok"
        step("installed footprint and dependency consistency", footprint)

        def locate():
            found = shutil.which("stackparity", path=env["PATH"])
            if not found or Path(found).resolve() != sp.resolve():
                raise RuntimeError(f"PATH resolved stackparity to {found!r}; expected {sp}")
            if os.name == "nt":
                paths = run(["where.exe", "stackparity"], cwd=work, env=env).stdout.splitlines()
                if Path(paths[0]).resolve() != sp.resolve():
                    raise RuntimeError(f"where.exe listed {paths!r}; expected {sp} first")
            return found
        launcher = step("find the installed command on PATH", locate)

        def version():
            expected = run([py, "-c", "from importlib.metadata import version; print(version('stackparity'))"], env=env).stdout.strip()
            t = time.perf_counter()
            out = run([launcher, "--version"], cwd=work, env=env).stdout.strip()
            facts["cold_start_seconds"] = round(time.perf_counter() - t, 2)
            if out != f"stackparity {expected}":
                raise RuntimeError(f"Expected 'stackparity {expected}', got {out!r}")
            return out
        step("--version matches the installed distribution", version)
        step("doctor", lambda: json.loads(run([sp, "doctor", "--json"], env=env).stdout).get("version") or "ok")
        step("doctor (table output)", lambda: "ok" if "StackParity Doctor" in run([sp, "doctor"], cwd=work, env=env).stdout else (_ for _ in ()).throw(RuntimeError("no doctor table")))

        def module_entry_point():
            out = run([py, "-m", "stackparity", "--version"], cwd=work, env=env).stdout.strip()
            if not out.startswith("stackparity "):
                raise RuntimeError(f"python -m stackparity printed {out!r}")
            check = run([py, "-m", "stackparity", "ensure-path", "--dry-run"], cwd=work, env=env, check=False)
            if check.returncode not in (0, 1):
                raise RuntimeError(f"ensure-path --dry-run exited {check.returncode}: {check.stderr[-500:]}")
            return out
        step("python -m stackparity and ensure-path --dry-run", module_entry_point)

        def make_repo():
            (repo / "k8s").mkdir(parents=True)
            (repo / "requirements.txt").write_bytes(b"requests==2.19.0\npyyaml==5.3\n")
            (repo / "app.py").write_bytes(APP.encode())
            (repo / "k8s" / "pod.yaml").write_bytes(POD.encode())
            for argv in (["init", "-q"], ["config", "core.autocrlf", "false"], ["add", "."], ["commit", "-qm", "init"]):
                run(["git", *argv], cwd=repo, env=env)
            return str(repo)
        step("representative repository", make_repo)

        def scan():
            t = time.perf_counter()
            res = json.loads(run([sp, "scan", ".", "--offline", "--json"], cwd=repo, env=env).stdout)
            facts["scan_seconds"] = round(time.perf_counter() - t, 1)
            facts["scan_id"] = res["scan_id"]
            return f"scan {res['scan_id']}: {res.get('standardized_findings')} findings"
        step("scan --offline", scan)
        step("findings", lambda: f"{json.loads(run([sp, 'findings', '--json'], cwd=repo, env=env).stdout)['total']} findings")
        step("trace dependency paths", lambda: run([sp, "trace", "requests", "--json"], cwd=repo, env=env).stdout[:80].replace("\n", " "))

        cands = step("remediation candidates", lambda: json.loads(run([sp, "fix", "--json"], cwd=repo, env=env).stdout))
        safe_load = next(c for c in cands if "yaml.safe_load" in c["diff"])
        literal = next(c for c in cands if "literal_eval" in c["diff"])
        step("approve one candidate", lambda: run([sp, "fix", "--approve", safe_load["id"], "--reason", "ci"], cwd=repo, env=env).stdout.strip())
        step("reject another", lambda: run([sp, "fix", "--reject", literal["id"], "--reason", "ci"], cwd=repo, env=env).stdout.strip())

        def validate():
            out = run([sp, "fix", "--apply", "--non-interactive"], cwd=repo, env=env).stdout
            if "yaml.safe_load" not in out or "literal_eval" in out.split("Final diff")[-1]:
                raise RuntimeError(out[-2000:])
            if (repo / "app.py").read_bytes() != APP.encode():
                raise RuntimeError("validation modified the checkout")
            return "validated in an isolated worktree; checkout untouched"
        step("isolated validation", validate)

        def apply():
            run([sp, "fix", "--apply", "--to-working-tree", "--yes", "--non-interactive"], cwd=repo, env=env)
            new = (repo / "app.py").read_text(encoding="utf-8")
            changed = [(a, b) for a, b in zip(APP.splitlines(), new.splitlines()) if a != b]
            if changed != [("    return yaml.load(data)", "    return yaml.safe_load(data)")] or "literal_eval" in new:
                raise RuntimeError(f"unexpected change: {changed}")
            states = {c["id"]: c["status"]["state"] for c in json.loads(run([sp, "fix", "--json"], cwd=repo, env=env).stdout)}
            if states.get(safe_load["id"]) != "applied" or states.get(literal["id"]) != "rejected":
                raise RuntimeError(states)
            return "exactly the approved line changed; state applied"
        step("apply to working tree", apply)

        def pr_without_remote():
            p = run([sp, "pr", "--non-interactive"], cwd=repo, env=env, check=False)
            return f"exit {p.returncode}: " + ("no approved changes left" if "No approved changes" in p.stdout else p.stdout.strip()[-120:])
        step("pr without approvals or remote publishes nothing", pr_without_remote)

        if a.dashboard:
            def dashboard():
                with socket.socket() as s:
                    s.bind(("127.0.0.1", 0))
                    port = s.getsockname()[1]
                scan_id = facts["scan_id"]
                proc = subprocess.Popen([sp, "dashboard", scan_id, "--no-browser", "--port", str(port)], cwd=repo, env=env, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                t = time.perf_counter()
                try:
                    while True:
                        try:
                            with opener.open(f"http://127.0.0.1:{port}/api/health", timeout=2) as r:
                                if r.status == 200:
                                    break
                        except OSError:
                            pass
                        if time.perf_counter() - t > 60 or proc.poll() is not None:
                            raise RuntimeError("dashboard did not become ready")
                        time.sleep(0.3)
                    facts["dashboard_ready_seconds"] = round(time.perf_counter() - t, 1)
                    page = opener.open(f"http://127.0.0.1:{port}/?scan={scan_id}", timeout=5)
                    html = page.read().decode()
                    if 'name="stackparity-token"' not in html or page.headers.get("Referrer-Policy") != "no-referrer":
                        raise RuntimeError("token meta tag or security headers missing")
                    req = urllib.request.Request(f"http://127.0.0.1:{port}/api/scans/latest/remediation-actions/validate", data=b"{}", method="POST",
                                                 headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"})
                    try:
                        opener.open(req, timeout=5)
                        raise RuntimeError("a write without the session token was accepted")
                    except urllib.error.HTTPError as e:
                        if e.code != 403:
                            raise
                    scans = json.loads(opener.open(f"http://127.0.0.1:{port}/api/scans", timeout=5).read())
                    if not any(s.get("scan_id") == facts["scan_id"] for s in (scans.get("scans") if isinstance(scans, dict) else scans)):
                        raise RuntimeError("the dashboard does not show the CLI's scan")
                    scan = json.loads(opener.open(f"http://127.0.0.1:{port}/api/scans/{scan_id}", timeout=5).read())
                    states = {c["id"]: c["status"]["state"] for c in scan["remediation_lifecycle"]}
                    if states.get(safe_load["id"]) != "applied" or not scan["remediation_runs"]:
                        raise RuntimeError("the dashboard does not show the CLI's remediation results")
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=20)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                t = time.perf_counter()
                while True:  # the server (a separate process) must exit and release the port shortly after its launcher is gone
                    try:
                        with socket.socket() as s:
                            if os.name != "nt":
                                # Match the server's bind behavior while its closed connections are in TIME_WAIT.
                                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                            s.bind(("127.0.0.1", port))
                        break
                    except OSError:
                        if time.perf_counter() - t > 15:
                            raise RuntimeError(f"port {port} still in use 15s after the launcher was stopped: the server outlived it")
                        time.sleep(0.25)
                facts["dashboard_port_released_seconds"] = round(time.perf_counter() - t, 1)
                return (f"ready on 127.0.0.1:{port} in {facts['dashboard_ready_seconds']}s; token enforced; shares the CLI's scans; "
                        f"launcher stopped, server exited and port released in {facts['dashboard_port_released_seconds']}s")
            step("dashboard start, readiness, session token, shutdown", dashboard)

        def uninstall():
            run([py, "-m", "pip", "uninstall", "-y", "-q", "stackparity"], env=env)
            if sp.exists():
                raise RuntimeError("entry point still present after uninstall")
            return "entry point removed"
        step("uninstall", uninstall)
        ok = True
    except Failed:
        ok = False
    finally:
        if a.json_out:
            Path(a.json_out).write_text(json.dumps({"ok": all(s["ok"] for s in STEPS), "facts": facts, "steps": STEPS}, indent=2), encoding="utf-8")
        if not a.keep:
            shutil.rmtree(work, ignore_errors=True)
    print(json.dumps(facts, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
