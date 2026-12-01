#!/usr/bin/env python3
"""Drive the installed ``stackparity`` CLI through a real pseudo-terminal (not scripted function calls).

Windows: ConPTY via ``pywinpty``. Linux/macOS: a POSIX PTY via ``pexpect``. Usage:

    python scripts/pty_review.py --stackparity /path/to/venv/bin/stackparity [--cols 50] [--json-out report.json]

Checks: interactive approve / reject / skip / full diff / evidence / group approval in a narrow terminal; repository text
carrying terminal escape sequences (an OSC window-title injection and a screen clear) never reaches the terminal raw; Unicode
paths; Ctrl+C ends the session with exit code 130 and keeps recorded decisions; end of input (Ctrl+D / Ctrl+Z) is a refusal,
not a crash; the next session resumes with the undecided candidates; redirected output carries no ANSI codes; and
``--interactive --non-interactive`` is refused.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]|\r")
EVIL = "\x1b]0;pwned-title\x07\x1b[2J"
APP = ("import yaml\n\n\ndef load(data):\n    return yaml.load(data)  # " + EVIL + " ünïcode\n\n\n"
       "def calc(request):\n    return eval(request.args)\n\n\ndef calc2(request):\n    return eval(request.form)\n")
RESULTS: list[dict] = []


class Term:
    """Minimal expect-style wrapper over a real PTY."""

    def __init__(self, argv: list[str], cwd: Path, env: dict, cols: int, rows: int = 40):
        import queue
        import threading
        self.raw = ""
        self.consumed = 0
        self.q: "queue.Queue[str]" = queue.Queue()
        if os.name == "nt":
            import winpty
            self.p = winpty.PtyProcess.spawn(argv, cwd=str(cwd), env=env, dimensions=(rows, cols))
        else:
            import pexpect
            self.p = pexpect.spawn(argv[0], argv[1:], cwd=str(cwd), env=env, dimensions=(rows, cols), encoding="utf-8", codec_errors="replace")

        def pump() -> None:  # PTY reads block; a thread keeps expect() able to time out
            while True:
                try:
                    chunk = self.p.read(4096) if os.name == "nt" else self.p.read_nonblocking(4096, timeout=None)
                except Exception:  # noqa: BLE001 - EOF: the process ended
                    return
                if chunk:
                    self.q.put(chunk)
        threading.Thread(target=pump, daemon=True).start()

    def _read(self) -> str:
        import queue
        try:
            out = self.q.get(timeout=0.1)
        except queue.Empty:
            return ""
        while not self.q.empty():
            out += self.q.get_nowait()
        return out

    def text(self) -> str:
        return ANSI.sub("", self.raw)

    def expect(self, pattern: str, timeout: float = 60) -> str:
        rx = re.compile(pattern)
        end = time.time() + timeout
        while time.time() < end:
            match = rx.search(self.text(), self.consumed)
            if match:
                self.consumed = match.end()
                return match.group(0)
            chunk = self._read()
            if chunk:
                self.raw += chunk
            else:
                if not self.alive():
                    break
                time.sleep(0.05)
        raise TimeoutError(f"did not see /{pattern}/; last output:\n{self.text()[-1500:]}")

    def send(self, s: str) -> None:
        self.p.write(s)

    def alive(self) -> bool:
        return self.p.isalive()

    def wait(self, timeout: float = 60) -> int:
        end = time.time() + timeout
        while self.alive() and time.time() < end:
            chunk = self._read()
            if chunk:
                self.raw += chunk
            else:
                time.sleep(0.05)
        if self.alive():
            raise TimeoutError("process did not exit")
        while True:
            chunk = self._read()
            if not chunk:
                break
            self.raw += chunk
        return self.p.exitstatus if os.name == "nt" else (self.p.wait() if self.p.exitstatus is None else self.p.exitstatus)


def check(name: str, fn) -> None:
    t0 = time.perf_counter()
    try:
        detail = fn()
        RESULTS.append({"check": name, "ok": True, "seconds": round(time.perf_counter() - t0, 1), "detail": detail})
        print(f"PASS {name}: {detail}", flush=True)
    except Exception as exc:  # noqa: BLE001
        RESULTS.append({"check": name, "ok": False, "seconds": round(time.perf_counter() - t0, 1), "detail": f"{type(exc).__name__}: {exc}"})
        print(f"FAIL {name}: {type(exc).__name__}: {str(exc)[:1500]}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stackparity", required=True)
    ap.add_argument("--cols", type=int, default=50)
    ap.add_argument("--json-out")
    a = ap.parse_args()
    sp = a.stackparity
    work = Path(tempfile.mkdtemp(prefix="stackparity-pty-"))
    repo = work / "répertoire with a rather long directory name for wrapping" / "service-ünïcode"
    env = {**os.environ, "STACKPARITY_HOME": str(work / "home"), "PYTHONIOENCODING": "utf-8", "TERM": os.environ.get("TERM", "xterm-256color"),
           "GIT_AUTHOR_NAME": "CI", "GIT_AUTHOR_EMAIL": "ci@example.com", "GIT_COMMITTER_NAME": "CI", "GIT_COMMITTER_EMAIL": "ci@example.com"}
    for k in ("CI", "STACKPARITY_NON_INTERACTIVE"):
        env.pop(k, None)   # these force non-interactive mode; a real terminal session must not have them
    (repo / "k8s").mkdir(parents=True)
    (repo / "app.py").write_bytes(APP.encode())
    (repo / "requirements.txt").write_bytes(b"pyyaml==5.3\n")
    (repo / "k8s" / "pod.yaml").write_bytes(b"apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: web\n      securityContext:\n        privileged: true\n")
    for argv in (["init", "-q"], ["config", "core.autocrlf", "false"], ["add", "."], ["commit", "-qm", "init"]):
        subprocess.run(["git", *argv], cwd=repo, env=env, check=True, capture_output=True)
    scan = subprocess.run([sp, "scan", ".", "--offline", "--json"], cwd=repo, env=env, capture_output=True, text=True, encoding="utf-8", stdin=subprocess.DEVNULL)
    print("scan", scan.returncode, scan.stdout[:120].replace("\n", " "))
    cands = json.loads(subprocess.run([sp, "fix", "--json"], cwd=repo, env=env, capture_output=True, text=True, encoding="utf-8").stdout)
    fixable = [c for c in cands if not c["manual"]]
    print("candidates", [(c["id"], c["title"][:40]) for c in fixable])

    def states():
        return {c["id"]: c["status"]["state"] for c in json.loads(subprocess.run([sp, "fix", "--json"], cwd=repo, env=env, capture_output=True,
                                                                                   text=True, encoding="utf-8").stdout)}

    def session_one():
        t = Term([sp, "fix", "-i"], repo, env, a.cols)
        t.expect(r"\[a\]pprove", 90)
        t.send("d\r")                      # full diff
        t.expect(r"\+\+\+ b/", 30)
        t.expect(r"\[a\]pprove", 30)
        t.send("e\r")                      # evidence
        t.expect(r"(?i)evidence", 30)
        t.expect(r"\[a\]pprove", 30)
        t.send("a\r")
        t.expect(r"Reason", 30)
        t.send("reviewed in a real terminal\r")
        t.expect(r"approved\.", 30)
        t.expect(r"\[a\]pprove", 30)
        t.send("r\r")
        t.expect(r"Reason", 30)
        t.send("\r")
        t.expect(r"\[a\]pprove", 30)
        t.send("s\r")
        t.expect(r"\[a\]pprove|Session:", 30)
        t.send("\x03")                     # Ctrl+C at the next prompt
        code = t.wait(30)
        raw = t.raw
        if "\x1b]0;pwned-title" in raw or "\x1b[2J" in raw.split("Current line")[-1][:2000]:
            raise AssertionError("an escape sequence from repository content reached the terminal")
        if "Interrupted" not in t.text():
            raise AssertionError("no interruption message")
        if code != 130:
            raise AssertionError(f"exit code {code}, expected 130")
        st = states()
        decided = sorted(v for v in st.values() if v in ("approved", "rejected", "skipped"))
        if decided != ["approved", "rejected", "skipped"]:
            raise AssertionError(f"decisions not kept: {st}")
        return f"{a.cols} columns: diff, evidence, approve, reject, skip, Ctrl+C -> exit 130; decisions kept; escape sequences neutralized"
    check("interactive review in a real PTY", session_one)

    def session_eof():
        t = Term([sp, "fix", "-i"], repo, env, a.cols)
        t.expect(r"already decided and kept", 90)  # resumes with the undecided candidates only
        t.expect(r"\[a\]pprove|\[s\]kip", 30)
        t.send("\x1a\r" if os.name == "nt" else "\x04")   # end of input
        code = t.wait(30)
        if "End of input" not in t.text() or code != 0:
            raise AssertionError(f"exit {code}: {t.text()[-400:]}")
        return f"resumed with undecided only; end of input ended the session cleanly (exit {code})"
    check("resume and end of input", session_eof)

    def group():
        undecided = [c for c, s in states().items() if s in ("proposed", "pending_review") and c in {x["id"] for x in fixable}]
        if not undecided:
            return "no undecided candidate left to group-approve"
        t = Term([sp, "fix", "-i"], repo, env, max(a.cols, 80))
        t.expect(r"\[g\]roup", 90)
        t.send("g\r")
        t.expect(r"IDs to approve", 30)
        t.send(",".join(undecided) + "\r")
        t.expect(r"Approve exactly these", 30)
        t.send("y\r")
        t.expect(r"\[a\]pprove|\[s\]kip|Session:", 30)
        t.send("q\r")
        t.wait(30)
        if any(states()[c] != "approved" for c in undecided):
            raise AssertionError(states())
        return f"group-approved {', '.join(undecided)} after showing each diff"
    check("group approval", group)

    def redirected():
        out = subprocess.run([sp, "fix"], cwd=repo, env=env, capture_output=True, text=True, encoding="utf-8")
        if "\x1b[" in out.stdout or "\x1b]" in out.stdout:
            raise AssertionError("ANSI codes in redirected output")
        refused = subprocess.run([sp, "fix", "-i", "--non-interactive"], cwd=repo, env=env, capture_output=True, text=True, encoding="utf-8")
        if refused.returncode != 2:
            raise AssertionError(f"--interactive --non-interactive exited {refused.returncode}")
        return "redirected output has no ANSI codes; --interactive with --non-interactive is refused (exit 2)"
    check("redirected and non-interactive output", redirected)

    if a.json_out:
        Path(a.json_out).write_text(json.dumps({"platform": sys.platform, "cols": a.cols, "results": RESULTS}, indent=2), encoding="utf-8")
    return 0 if all(r["ok"] for r in RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
