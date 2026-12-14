"""Layer 2 Non-CVE Scanner: SAST, taint analysis and framework rules.

Uses ``semgrep`` when installed (online scans), and always runs
built-in Python AST taint analysis + multi-language framework security rules.
"""
from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from core.repository_inspector import safe_read_text, walk_repo
from core.safe_env import scrubbed_env
from non_cve.base import ScanContext, register_scanner

_TAINT_SOURCES_PY = {"request", "req", "args", "form", "json", "params", "query", "headers", "cookies", "environ", "argv", "input"}
_SINKS_PY = {
    "eval": ("SAST-PY-001", "Arbitrary code execution via eval()", "CRITICAL"),
    "exec": ("SAST-PY-002", "Arbitrary code execution via exec()", "CRITICAL"),
    "system": ("SAST-PY-003", "OS command execution via os.system()", "HIGH"),
    "popen": ("SAST-PY-004", "OS command execution via os.popen()", "HIGH"),
    "pickle.loads": ("SAST-PY-005", "Unsafe deserialization via pickle/marshal loads()", "HIGH"),
    "marshal.loads": ("SAST-PY-005", "Unsafe deserialization via pickle/marshal loads()", "HIGH"),
}

_FRAMEWORK_REGEX_RULES: list[tuple[tuple[str, ...], re.Pattern[str], str, str, str, str]] = [
    ((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"),
     re.compile(r"child_process\.(?:exec|execSync)\s*\(\s*[^'\"\n]*(\$\{|\+)"),
     "SAST-JS-001", "Command injection in child_process.exec with interpolated input", "CRITICAL",
     "Use execFile/spawn with an argument array instead of shell string interpolation."),
    ((".js", ".jsx", ".ts", ".tsx"),
     re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:"),
     "SAST-REACT-001", "Potential XSS via dangerouslySetInnerHTML", "HIGH",
     "Sanitize HTML with DOMPurify or render structured JSX instead."),
    ((".js", ".ts"),
     re.compile(r"cors\s*\(\s*\{[^}]*origin\s*:\s*['\"]\*['\"][^}]*credentials\s*:\s*true", re.S),
     "SAST-EXP-001", "Insecure CORS wildcard origin with credentials enabled", "HIGH",
     "Restrict CORS origin to an explicit allow-list."),
    ((".java", ".kt"),
     re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ObjectInputStream\s*\("),
     "SAST-JAVA-001", "Dangerous command execution or unsafe Java deserialization", "HIGH",
     "Use ProcessBuilder with fixed arguments or safe serialization formats (JSON)."),
    ((".go",),
     re.compile(r"exec\.Command\s*\(\s*\"(?:sh|bash)\"\s*,\s*\"-c\""),
     "SAST-GO-001", "Shell invocation via exec.Command('sh', '-c', ...)", "HIGH",
     "Invoke the target binary directly with exec.Command(bin, arg1, arg2)."),
]


_JS_EXTS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
_JS_VENDOR_DIRS = {"vendor", "vendors", "bower_components", "dist", "lib-cov", "coverage"}
_JS_SOURCE = re.compile(r"\breq(?:uest)?\.(?:body|query|params|cookies|headers)\b")
_JS_IDENT = r"[A-Za-z_$][\w$]*"
_JS_ASSIGN = re.compile(rf"(?:\b(?:const|let|var)\s+)?\b({_JS_IDENT})\s*=(?![=>])\s*([^;\n]+)")
_JS_DESTRUCT = re.compile(r"\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*([^;\n]+)")

# (pattern, rule_id, title, severity, remediation, needs_taint). Group 1 of a tainted rule is the argument text checked
# for request data; untainted rules flag the construct itself.
_JS_RULES: list[tuple[re.Pattern[str], str, str, str, str, bool]] = [
    (re.compile(r"(?<![\w$.])(?:eval|Function|setTimeout|setInterval|vm\.runIn(?:New|This)?Context)\s*\(([^)]*)\)"),
     "SAST-JS-002", "Code injection: request data evaluated as code", "CRITICAL",
     "Never evaluate request data; parse it explicitly (Number(), parseInt(), JSON.parse()) and validate the result.", True),
    (re.compile(r"['\"]?\$where['\"]?\s*:\s*(`[^`]*\$\{[^`]*`|['\"][^'\"]*['\"]\s*\+[^,}\n]*)"),
     "SAST-JS-003", "NoSQL injection: MongoDB $where built from interpolated values", "HIGH",
     "Replace $where with query operators ({stocks: {$gt: n}}) on validated, type-converted values.", False),
    (re.compile(r"\bres\.redirect\s*\(([^)]*)\)"),
     "SAST-JS-004", "Open redirect: response redirects to a request-controlled URL", "MEDIUM",
     "Redirect only to relative paths or to an allow-list of known destinations.", True),
    (re.compile(r"(?<![\w$.])(?:needle|axios|got|superagent|request|https?)(?:\.(?:get|post|put|patch|delete|head|request))?\s*\(([^,)]*)"
                r"|(?<![\w$.])fetch\s*\(([^,)]*)"),
     "SAST-JS-005", "Server-side request forgery: outbound request to a request-controlled URL", "HIGH",
     "Do not build outbound URLs from request data; map user input to an allow-list of hosts.", True),
    (re.compile(r"\b(?:autoescape\s*:\s*false|noEscape\s*:\s*true)\b"),
     "SAST-JS-006", "Cross-site scripting: template auto-escaping is disabled", "HIGH",
     "Keep template auto-escaping enabled and mark only vetted values as safe.", False),
]


def _is_vendored_js(rel_path: str, text: str) -> bool:
    """Third-party or minified bundles are not application code: skip them to avoid flooding results."""
    parts = rel_path.lower().split("/")
    if ".min." in parts[-1] or any(p in _JS_VENDOR_DIRS for p in parts[:-1]):
        return True
    lines = text.count("\n") + 1
    return len(text) / lines > 400


def _strip_js_comments(text: str, blank_strings: bool = False) -> str:
    """Blank out // and /* */ comments (keeping newlines and offsets) so commented-out code never matches.

    With ``blank_strings`` the contents of '...' and "..." literals are blanked too, so code quoted in a string is not
    mistaken for a call (template literals are kept: interpolation is what some rules look for)."""
    out = list(text)
    i, n, quote = 0, len(text), None
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\":
                if blank_strings and quote != "`":
                    out[i:i + 2] = [c if c == "\n" else " " for c in text[i:i + 2]]
                i += 2
                continue
            if ch == quote or (ch == "\n" and quote != "`"):
                quote = None
            elif blank_strings and quote != "`":
                out[i] = " "
            i += 1
            continue
        if ch in "'\"`":
            quote = ch
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out[i:j] = " " * (j - i)
            i = j
            continue
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out[i:j] = [c if c == "\n" else " " for c in text[i:j]]
            i = j
            continue
        i += 1
    return "".join(out)


def _scan_js(rel_path: str, text: str, offset: int = 0) -> list[dict[str, Any]]:
    """Request-anchored JS/TS rules: direct `req.*` use, or a variable assigned from it (two hops, file scope)."""
    if _is_vendored_js(rel_path, text):
        return []
    code = _strip_js_comments(text)
    bare = _strip_js_comments(text, blank_strings=True)
    tainted: set[str] = set()
    for _ in range(2):
        for m in _JS_ASSIGN.finditer(bare):
            rhs = m.group(2)
            if _JS_SOURCE.search(rhs) or any(re.search(rf"(?<![\w$.]){re.escape(v)}\b", rhs) for v in tainted):
                tainted.add(m.group(1))
        for m in _JS_DESTRUCT.finditer(bare):
            if _JS_SOURCE.search(m.group(2)):
                tainted.update(p.split(":")[-1].split("=")[0].strip() for p in m.group(1).split(",") if p.strip())
    tainted.discard("")
    var_pat = re.compile(r"(?<![\w$.])(?:" + "|".join(map(re.escape, sorted(tainted))) + r")\b") if tainted else None
    lines = text.splitlines()
    findings: list[dict[str, Any]] = []
    for pat, rule_id, title, sev, rem, needs_taint in _JS_RULES:
        for m in pat.finditer(bare if needs_taint else code):
            confidence = "MEDIUM"
            if needs_taint:
                arg = next((g for g in m.groups() if g is not None), "")
                if _JS_SOURCE.search(arg):
                    confidence = "HIGH"
                elif not (var_pat and var_pat.search(arg)):
                    continue
            ln = code.count("\n", 0, m.start()) + 1
            findings.append({
                "finding_id": f"SAST-JS-{offset + len(findings) + 1:03d}",
                "rule_id": rule_id,
                "title": title,
                "description": f"Rule {rule_id} matched in {rel_path}:{ln}" + (" (request data reaches the sink)." if needs_taint else "."),
                "classification": "HEURISTIC_FLAG",
                "severity": sev,
                "confidence": confidence,
                "file_path": rel_path,
                "line": ln,
                "snippet": (lines[ln - 1].strip() if 1 <= ln <= len(lines) else m.group(0).strip())[:200],
                "evidence_kind": "taint" if needs_taint else "ast",
                "remediation_text": rem,
            })
    return findings


def _qualified_name(node: ast.AST | None, imports: dict[str, str]) -> str:
    suffix = []
    while isinstance(node, ast.Attribute):
        suffix.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    return ".".join([imports.get(node.id, node.id), *reversed(suffix)])


def _scan_python_ast(rel_path: str, text: str, offset: int = 0) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return findings

    tainted_vars: set[str] = set()
    lines = text.splitlines()
    nodes = list(ast.walk(tree))
    imports: dict[str, str] = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for name in node.names:
                root = name.name.split(".")[0]
                imports[name.asname or root] = name.name if name.asname else root
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for name in node.names:
                imports[name.asname or name.name] = f"{node.module}.{name.name}"

    def framework(node: ast.AST, rule_id: str, title: str, severity: str, remediation: str) -> None:
        ln = node.lineno
        findings.append({
            "finding_id": f"SAST-FW-{offset + len(findings) + 1:03d}", "rule_id": rule_id, "title": title,
            "description": f"Framework security rule {rule_id} matched in {rel_path}:{ln}.",
            "classification": "HEURISTIC_FLAG", "severity": severity, "confidence": "MEDIUM",
            "file_path": rel_path, "line": ln, "snippet": lines[ln - 1].strip()[:200],
            "evidence_kind": "ast", "remediation_text": remediation,
        })

    def _is_tainted(node: ast.AST) -> bool:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and (sub.id in tainted_vars or sub.id in _TAINT_SOURCES_PY):
                return True
            if isinstance(sub, ast.Attribute) and sub.attr in _TAINT_SOURCES_PY:
                return True
        return False

    for node in nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Constant) and node.value.value is True:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(target, ast.Name) and target.id == "DEBUG" for target in targets):
                framework(node, "SAST-PY-010", "Web framework debug mode enabled", "MEDIUM",
                          "Disable DEBUG mode in production configurations.")
        if isinstance(node, ast.Assign) and _is_tainted(node.value):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    tainted_vars.add(t.id)
        if isinstance(node, ast.Call):
            qualified = _qualified_name(node.func, imports)
            fn_name = node.func.attr if isinstance(node.func, ast.Attribute) else qualified.rpartition(".")[2]
            sink = _SINKS_PY.get(qualified) or _SINKS_PY.get(fn_name)
            if sink and node.args and _is_tainted(node.args[0]):
                rule_id, title, sev = sink
                ln = getattr(node, "lineno", 1)
                snip = lines[ln - 1].strip() if 1 <= ln <= len(lines) else ""
                findings.append({
                    "finding_id": f"SAST-AST-{offset + len(findings) + 1:03d}",
                    "rule_id": rule_id,
                    "title": f"Tainted input reaches {title}",
                    "description": f"Untrusted source flows into '{fn_name}()' in {rel_path}:{ln}.",
                    "classification": "HEURISTIC_FLAG",
                    "severity": sev,
                    "confidence": "HIGH",
                    "file_path": rel_path,
                    "line": ln,
                    "snippet": snip[:200],
                    "evidence_kind": "taint",
                    "remediation_text": f"Validate/sanitize untrusted input or avoid '{fn_name}()'.",
                })
            keywords = {kw.arg: kw.value for kw in node.keywords}
            if qualified == "yaml.load":
                loader = keywords.get("Loader", node.args[1] if len(node.args) > 1 else None)
                if _qualified_name(loader, imports) not in {"yaml.SafeLoader", "yaml.CSafeLoader", "yaml.loader.SafeLoader"}:
                    framework(node, "SAST-PY-011", "Unsafe yaml.load() without SafeLoader", "HIGH",
                              "Use yaml.safe_load() or Loader=yaml.SafeLoader.")
            if _qualified_name(node.func, {}) == "app.run":
                debug = keywords.get("debug")
                if isinstance(debug, ast.Constant) and debug.value is True:
                    framework(node, "SAST-PY-010", "Web framework debug mode enabled", "MEDIUM",
                              "Disable DEBUG mode in production configurations.")
            # subprocess(..., shell=True)
            if fn_name in ("run", "Popen", "call", "check_output"):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        ln = getattr(node, "lineno", 1)
                        snip = lines[ln - 1].strip() if 1 <= ln <= len(lines) else ""
                        findings.append({
                            "finding_id": f"SAST-SUB-{offset + len(findings) + 1:03d}",
                            "rule_id": "SAST-PY-006",
                            "title": "Subprocess invoked with shell=True",
                            "description": f"shell=True enables command injection if any argument is user-controlled ({rel_path}:{ln}).",
                            "classification": "CONFIGURATION_RISK",
                            "severity": "HIGH",
                            "confidence": "HIGH",
                            "file_path": rel_path,
                            "line": ln,
                            "snippet": snip[:200],
                            "evidence_kind": "ast",
                            "remediation_text": "Pass an argument list with shell=False.",
                        })
    return findings


def _run_optional_semgrep(repo_dir: Path) -> tuple[list[dict[str, Any]], str | None]:
    exe = shutil.which("semgrep")
    if not exe:
        return [], "Semgrep CLI not installed; using built-in AST/taint and framework rules."
    try:
        proc = subprocess.run(
            [exe, "--json", "--quiet", "--no-git-ignore", "--config", "auto", str(repo_dir)],
            capture_output=True,
            text=True,
            timeout=45,
            env=scrubbed_env(),
            shell=False,
        )
        if not proc.stdout.strip():
            return [], f"Semgrep produced no JSON (exit {proc.returncode})."
        data = json.loads(proc.stdout)
        out: list[dict[str, Any]] = []
        for r in data.get("results") or []:
            extra = r.get("extra") or {}
            sev = str(extra.get("severity") or "WARNING").upper()
            sev_map = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
            out.append({
                "finding_id": f"SEMGREP-{len(out) + 1:03d}",
                "rule_id": str(r.get("check_id") or "semgrep"),
                "title": str(extra.get("message") or r.get("check_id") or "Semgrep finding")[:160],
                "description": str(extra.get("message") or ""),
                "classification": "HEURISTIC_FLAG",
                "severity": sev_map.get(sev, "MEDIUM"),
                "confidence": "HIGH",
                "file_path": str(r.get("path") or ""),
                "line": (r.get("start") or {}).get("line"),
                "snippet": str(extra.get("lines") or "")[:200],
                "evidence_kind": "ast",
                "remediation_text": "Review Semgrep rule guidance and remediate the vulnerable sink.",
            })
        issue = f"Semgrep reported errors (exit {proc.returncode})." if proc.returncode or data.get("errors") else None
        return out, issue
    except Exception as exc:
        return [], f"Semgrep execution skipped ({type(exc).__name__}); using built-in AST/taint rules."


class SastTaintScanner:
    name = "sast_taint"
    category = "sast"

    def applicable(self, ctx: ScanContext) -> bool:
        if ctx.inspection is None or getattr(ctx.inspection, "truncated", False):
            return True
        languages = set(ctx.inspection.languages)
        return bool(languages & {"Python", "JavaScript", "TypeScript", "Java", "Kotlin", "Go"}
                    or (languages and shutil.which("semgrep") and not getattr(ctx.http_client, "offline", False)))

    def scan(self, ctx: ScanContext) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        limitations: list[str] = []

        if getattr(ctx.http_client, "offline", False):
            sg_findings, sg_lim = [], "Semgrep remote rules disabled in offline mode."
        else:
            sg_findings, sg_lim = _run_optional_semgrep(ctx.repo_dir)
        findings.extend(sg_findings)
        if sg_lim:
            limitations.append(sg_lim)

        files_scanned = 0
        for rel_path, size in walk_repo(ctx.repo_dir):
            if size > 512 * 1024:
                continue
            ext = Path(rel_path).suffix.lower()
            if ext not in (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".go"):
                continue
            text = safe_read_text(ctx.repo_dir, rel_path, max_bytes=512 * 1024)
            if not text:
                continue
            files_scanned += 1
            if ext == ".py":
                findings.extend(_scan_python_ast(rel_path, text, offset=len(findings)))
            elif ext in _JS_EXTS:
                findings.extend(_scan_js(rel_path, text, offset=len(findings)))
            for exts, pat, rule_id, title, sev, rem in _FRAMEWORK_REGEX_RULES:
                if ext not in exts:
                    continue
                for m in pat.finditer(text):
                    ln = text.count("\n", 0, m.start()) + 1
                    findings.append({
                        "finding_id": f"SAST-FW-{len(findings) + 1:03d}",
                        "rule_id": rule_id,
                        "title": title,
                        "description": f"Framework security rule {rule_id} matched in {rel_path}:{ln}.",
                        "classification": "HEURISTIC_FLAG",
                        "severity": sev,
                        "confidence": "MEDIUM",
                        "file_path": rel_path,
                        "line": ln,
                        "snippet": m.group(0).strip()[:200],
                        "evidence_kind": "ast",
                        "remediation_text": rem,
                    })

        return {
            "findings": findings,
            "limitations": limitations,
            "meta": {"status": "ok", "files_scanned": files_scanned, "semgrep": sg_lim is None, "findings": len(findings)},
        }


register_scanner(SastTaintScanner())
