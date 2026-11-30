"""Deterministic, line-level source and configuration fixes for non-CVE findings.

Each rule matches the exact line a scanner reported and rewrites only that line (plus, where a rule says so, one import). A
rule that cannot express a safe change produces nothing, and the finding keeps its manual recommendation. Nothing here writes
to disk: callers receive edits and decide, after human approval, where to apply them.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Optional


@dataclass(frozen=True)
class Rule:
    key: str
    applies_to: Callable[[str], bool]           # file path -> bool
    pattern: re.Pattern
    replace: Callable[[re.Match], str]
    title: str
    rationale: str
    risk: str                                   # compatibility risk, stated to the reviewer
    confidence: str
    add_import: Optional[str] = None            # Python import line the replacement needs
    finding_words: tuple = ()                   # words in a finding title that tie a line-less finding to this rule


def _py(path: str) -> bool:
    return path.endswith(".py")


def _yaml(path: str) -> bool:
    return path.endswith((".yml", ".yaml"))


RULES: list[Rule] = [
    Rule("py-yaml-safe-load", _py, re.compile(r"\byaml\.load\((?![^)]*Loader\s*=)"), lambda m: "yaml.safe_load(",
         "Use yaml.safe_load instead of yaml.load",
         "yaml.load without a safe Loader can construct arbitrary Python objects from untrusted YAML.",
         "safe_load only builds plain types (dict, list, str, numbers); code that relies on custom tags will stop working.", "high"),
    Rule("py-flask-debug-off", _py, re.compile(r"(\bdebug\s*=\s*)True\b"), lambda m: m.group(1) + "False",
         "Disable debug mode",
         "Debug mode exposes an interactive debugger that allows code execution when reachable.",
         "Development-only behaviour (auto-reload, debugger) is turned off.", "high"),
    Rule("py-requests-verify-on", _py, re.compile(r"(\bverify\s*=\s*)False\b"), lambda m: m.group(1) + "True",
         "Re-enable TLS certificate verification",
         "verify=False disables certificate checks and allows man-in-the-middle attacks.",
         "Requests to hosts with self-signed or invalid certificates will fail until a CA bundle is configured.", "high"),
    Rule("py-subprocess-shell-off", _py, re.compile(r"(\bshell\s*=\s*)True\b"), lambda m: m.group(1) + "False",
         "Run the subprocess without a shell",
         "shell=True passes the command through the shell, so untrusted input can inject commands.",
         "A command given as one string must become an argument list, or the call will fail; review the call site.", "medium"),
    Rule("py-eval-literal", _py, re.compile(r"(?<![\w.])eval\("), lambda m: "ast.literal_eval(",
         "Replace eval() with ast.literal_eval()",
         "eval() executes arbitrary expressions; ast.literal_eval only accepts Python literals.",
         "Breaking if the code evaluates anything other than literals (names, calls, arithmetic).", "medium",
         add_import="import ast"),
    Rule("k8s-privileged-off", _yaml, re.compile(r"(\bprivileged\s*:\s*)true\b", re.I), lambda m: m.group(1) + "false",
         "Run the container unprivileged",
         "A privileged container has full access to the host's devices and kernel capabilities.",
         "Workloads that genuinely need host devices will fail; grant individual capabilities instead.", "high",
         finding_words=("privileged",)),
    Rule("k8s-no-privilege-escalation", _yaml, re.compile(r"(\ballowPrivilegeEscalation\s*:\s*)true\b", re.I), lambda m: m.group(1) + "false",
         "Forbid privilege escalation",
         "allowPrivilegeEscalation lets a process gain more privileges than its parent (setuid binaries).",
         "Processes that rely on setuid binaries will fail.", "high",
         finding_words=("privilege escalation",)),
    Rule("k8s-host-namespaces-off", _yaml, re.compile(r"(\bhost(?:Network|PID|IPC)\s*:\s*)true\b"), lambda m: m.group(1) + "false",
         "Stop sharing host namespaces",
         "Sharing the host network, PID or IPC namespace breaks container isolation.",
         "Workloads that bind host ports or inspect host processes will behave differently.", "medium",
         finding_words=("host network", "hostnetwork", "host namespace", "hostpid", "hostipc")),
]


def _replace_line(line: str, rule: Rule) -> Optional[str]:
    new, n = rule.pattern.subn(rule.replace, line, count=1)
    return new if n and new != line else None


def _with_import(text: str, line_index: int, import_line: str) -> tuple[list[str], int]:
    """Insert ``import_line`` after the module docstring/imports unless present. Returns new lines and the shift applied."""
    lines = text.splitlines(keepends=True)
    if any(l.strip() == import_line for l in lines):
        return lines, 0
    at = 0
    for i, l in enumerate(lines):
        s = l.strip()
        if s.startswith(("import ", "from ")) or s.startswith("#!") or s.startswith("# -*-"):
            at = i + 1
        elif s and at:
            break
    newline = "\r\n" if lines and lines[0].endswith("\r\n") else "\n"
    lines.insert(at, import_line + newline)
    return lines, 1 if at <= line_index else 0


def propose(path: str, text: str, line_no: int, only: Optional[str] = None) -> list[tuple[Rule, str]]:
    """Fixes (rule, new file text) for line ``line_no`` (1-based) of ``text``. ``only`` restricts to one rule key."""
    lines = text.splitlines(keepends=True)
    if not 1 <= line_no <= len(lines):
        return []
    out = []
    for rule in RULES:
        if (only and rule.key != only) or not rule.applies_to(path):
            continue
        new_line = _replace_line(lines[line_no - 1], rule)
        if new_line is None:
            continue
        new_lines = list(lines)
        new_lines[line_no - 1] = new_line
        if rule.add_import:
            new_lines, _ = _with_import("".join(new_lines), line_no - 1, rule.add_import)
        out.append((rule, "".join(new_lines)))
    return out


def locate(path: str, text: str, finding_title: str) -> Optional[int]:
    """Line of a finding reported without one: the single line matched by a rule tied to the finding's title, else None."""
    title = (finding_title or "").lower()
    rules = [r for r in RULES if r.applies_to(path) and r.finding_words and any(w in title for w in r.finding_words)]
    hits = [i + 1 for i, line in enumerate(text.splitlines()) for r in rules if r.pattern.search(line)]
    return hits[0] if len(hits) == 1 else None


def rule(key: str) -> Optional[Rule]:
    return next((r for r in RULES if r.key == key), None)
