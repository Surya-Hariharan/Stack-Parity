"""Syntax-aware source and configuration fixes for non-CVE findings.

A rule inspects the parsed file, not the raw text: Python rules look for one specific ``ast.Call`` on the reported line
(respecting import aliases and shadowed names), Kubernetes rules look for a real mapping key in the YAML node tree in the
right context (``securityContext``, pod spec). The edit replaces exactly the node's source span on that one line (plus, where
a rule says so, one import), and the result must parse again. A rule that cannot establish its applicability conditions
produces nothing, and the finding keeps its manual recommendation: comments, strings, multi-line calls, templated YAML,
ambiguous lines and unparseable files are never guessed at.

Rules are registered with ``register()``; the lifecycle calls only ``propose`` and ``locate``, so adding a rule never changes
the central workflow. Nothing here writes to disk.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Callable, Optional


@dataclass(frozen=True)
class Edit:
    """One replacement on one line, in character columns of that line."""
    start: int
    end: int
    text: str


@dataclass(frozen=True)
class Rule:
    key: str
    applies_to: Callable[[str], bool]                       # file path -> bool
    find: Callable[["FileContext", int], list[Edit]]        # edits for the qualifying node(s) on a 1-based line
    title: str
    rationale: str                                          # why the finding matters
    risk: str                                               # potential behavioural change, stated to the reviewer
    confidence: str
    applicability: str                                      # conditions the rule verified before proposing the change
    validation: str                                         # what to check after applying it
    add_import: Optional[str] = None                        # Python import line the replacement needs
    finding_words: tuple = ()                               # words in a finding title that tie a line-less finding to this rule
    language: str = "python"


@dataclass
class FileContext:
    path: str
    text: str
    lines: list[str] = field(default_factory=list)
    _py: object = None
    _yaml: object = None
    _calls: Optional[dict] = None
    _entries: Optional[list] = None

    def __post_init__(self) -> None:
        self.lines = self.text.splitlines(keepends=True)

    def calls_by_line(self) -> dict[int, list[ast.Call]]:
        """Single-line calls indexed by line (built once per file)."""
        if self._calls is None:
            self._calls = {}
            tree = self.python()
            for n in ast.walk(tree) if tree else ():
                if isinstance(n, ast.Call) and getattr(n, "end_lineno", None) == n.lineno:
                    self._calls.setdefault(n.lineno, []).append(n)
        return self._calls

    def yaml_entries(self) -> list:
        if self._entries is None:
            self._entries = [e for doc in self.yaml_nodes() or [] for e in _walk_yaml(doc)]
        return self._entries

    def python(self) -> Optional[ast.Module]:
        if self._py is None:
            try:
                self._py = ast.parse(self.text)
            except (SyntaxError, ValueError):
                self._py = False
        return self._py or None

    def yaml_nodes(self) -> Optional[list]:
        if self._yaml is None:
            try:
                import yaml
                self._yaml = list(yaml.compose_all(self.text, Loader=yaml.SafeLoader))
            except Exception:  # noqa: BLE001 - templated or invalid YAML: no automatic change
                self._yaml = False
        return self._yaml or None


_REGISTRY: list[Rule] = []


def register(rule: Rule) -> Rule:
    if any(r.key == rule.key for r in _REGISTRY):
        raise ValueError(f"A code-fix rule named {rule.key!r} is already registered")
    _REGISTRY.append(rule)
    return rule


def rules() -> list[Rule]:
    return list(_REGISTRY)


# ---------------------------------------------------------------------------------------------------------------- python helpers
def _py(path: str) -> bool:
    return path.endswith(".py")


def _yaml_path(path: str) -> bool:
    return path.endswith((".yml", ".yaml"))


def _col(line: str, byte_col: int) -> int:
    """ast column offsets are UTF-8 byte offsets; convert to a character index of ``line``."""
    return len(line.encode("utf-8")[:byte_col].decode("utf-8", errors="ignore"))


def _module_aliases(tree: ast.Module, module: str) -> set[str]:
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.asname or a.name for a in node.names if a.name == module}
    return names


def _bound_names(tree: ast.Module) -> set[str]:
    """Names assigned, defined or imported anywhere in the module (a shadowed builtin is not the builtin)."""
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(node.name)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            out.add(node.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            out |= {(a.asname or a.name).split(".")[0] for a in node.names}
        elif isinstance(node, ast.arg):
            out.add(node.arg)
    return out


def _calls_on(ctx: FileContext, line_no: int) -> list[ast.Call]:
    """Calls that start and end on ``line_no`` (multi-line calls are not rewritten line by line)."""
    return ctx.calls_by_line().get(line_no, [])


def _span(ctx: FileContext, node: ast.AST, text: str) -> Edit:
    line = ctx.lines[node.lineno - 1]
    return Edit(_col(line, node.col_offset), _col(line, node.end_col_offset), text)


def _kw(call: ast.Call, name: str) -> Optional[ast.keyword]:
    return next((k for k in call.keywords if k.arg == name), None)


def _find_yaml_load(ctx: FileContext, line_no: int) -> list[Edit]:
    tree = ctx.python()
    aliases = _module_aliases(tree, "yaml") if tree else set()
    out = []
    for c in _calls_on(ctx, line_no):
        f = c.func
        if (isinstance(f, ast.Attribute) and f.attr == "load" and isinstance(f.value, ast.Name) and f.value.id in aliases
                and len(c.args) == 1 and not c.keywords):  # a Loader (positional or keyword) means the caller chose one: leave it
            out.append(_span(ctx, f, f"{f.value.id}.safe_load"))
    return out


def _find_flask_debug(ctx: FileContext, line_no: int) -> list[Edit]:
    out = []
    for c in _calls_on(ctx, line_no):
        k = _kw(c, "debug")
        if (isinstance(c.func, ast.Attribute) and c.func.attr == "run" and k is not None
                and isinstance(k.value, ast.Constant) and k.value.value is True):
            out.append(_span(ctx, k.value, "False"))
    return out


_HTTP_CALLS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "send", "Client", "AsyncClient", "Session", "stream"}


def _find_verify_off(ctx: FileContext, line_no: int) -> list[Edit]:
    out = []
    for c in _calls_on(ctx, line_no):
        k = _kw(c, "verify")
        name = c.func.attr if isinstance(c.func, ast.Attribute) else c.func.id if isinstance(c.func, ast.Name) else ""
        if k is not None and name in _HTTP_CALLS and isinstance(k.value, ast.Constant) and k.value.value is False:
            out.append(_span(ctx, k.value, "True"))
    return out


_SUBPROCESS = {"run", "call", "check_call", "check_output", "Popen"}


def _find_shell_off(ctx: FileContext, line_no: int) -> list[Edit]:
    tree = ctx.python()
    aliases = _module_aliases(tree, "subprocess") if tree else set()
    out = []
    for c in _calls_on(ctx, line_no):
        f, k = c.func, _kw(c, "shell")
        if (isinstance(f, ast.Attribute) and f.attr in _SUBPROCESS and isinstance(f.value, ast.Name) and f.value.id in aliases
                and k is not None and isinstance(k.value, ast.Constant) and k.value.value is True
                and c.args and isinstance(c.args[0], (ast.List, ast.Tuple))):  # a string command would need shlex parsing: manual
            out.append(_span(ctx, k.value, "False"))
    return out


def _find_eval(ctx: FileContext, line_no: int) -> list[Edit]:
    tree = ctx.python()
    if tree is None:
        return []
    bound = _bound_names(tree)
    if "eval" in bound or ("ast" in bound and not _module_aliases(tree, "ast") >= {"ast"}):
        return []  # eval is not the builtin here, or the name ast means something else
    out = []
    for c in _calls_on(ctx, line_no):
        if isinstance(c.func, ast.Name) and c.func.id == "eval" and len(c.args) == 1 and not c.keywords:
            out.append(_span(ctx, c.func, "ast.literal_eval"))
    return out


# ---------------------------------------------------------------------------------------------------------------- yaml helpers
def _walk_yaml(node, ancestors: tuple = ()):
    """Yield (key node, value node, ancestor key names, sibling key names) for every mapping entry."""
    import yaml
    if isinstance(node, yaml.MappingNode):
        siblings = {k.value for k, _ in node.value if isinstance(k, yaml.ScalarNode)}
        for k, v in node.value:
            name = k.value if isinstance(k, yaml.ScalarNode) else None
            yield k, v, ancestors, siblings
            yield from _walk_yaml(v, ancestors + ((name,) if name else ()))
    elif isinstance(node, yaml.SequenceNode):
        for item in node.value:
            yield from _walk_yaml(item, ancestors)


def _yaml_bool_true(v) -> bool:
    import yaml
    return isinstance(v, yaml.ScalarNode) and v.tag == "tag:yaml.org,2002:bool" and v.value.lower() == "true"


def _yaml_finder(keys: tuple[str, ...], context: Callable[[tuple, set], bool]) -> Callable[[FileContext, int], list[Edit]]:
    def find(ctx: FileContext, line_no: int) -> list[Edit]:
        return [Edit(v.start_mark.column, v.end_mark.column, "false") for k, v, anc, sib in ctx.yaml_entries()
                if getattr(k, "value", None) in keys and _yaml_bool_true(v) and v.start_mark.line == line_no - 1
                and v.end_mark.line == line_no - 1 and context(anc, sib)]
    return find


_in_security_context = lambda anc, sib: "securityContext" in anc  # noqa: E731
_in_pod_spec = lambda anc, sib: "containers" in sib  # noqa: E731


# ---------------------------------------------------------------------------------------------------------------- rules
register(Rule("py-yaml-safe-load", _py, _find_yaml_load,
              "Use yaml.safe_load instead of yaml.load",
              "yaml.load without a safe Loader can construct arbitrary Python objects from untrusted YAML.",
              "safe_load only builds plain types (dict, list, str, numbers); code that relies on custom tags or Python object tags stops working.",
              "high",
              "A call <yaml module or alias>.load(<one argument>) with no Loader, on one line of a file that parses.",
              "Run the code paths that load YAML; check no document uses custom or !!python tags."))
register(Rule("py-flask-debug-off", _py, _find_flask_debug,
              "Disable debug mode",
              "Debug mode exposes an interactive debugger that allows code execution when reachable.",
              "Development-only behaviour (auto-reload, the in-browser debugger) is turned off.",
              "high",
              "A .run(..., debug=True) call with the literal True, on one line.",
              "Start the application; use FLASK_DEBUG or a development-only entry point if you need the debugger locally."))
register(Rule("py-requests-verify-on", _py, _find_verify_off,
              "Re-enable TLS certificate verification",
              "verify=False disables certificate checks and allows man-in-the-middle attacks.",
              "Requests to hosts with self-signed or invalid certificates fail until a CA bundle is configured (verify='/path/ca.pem').",
              "high",
              "An HTTP client call (get/post/.../request/Client/Session) with the keyword verify=False, on one line.",
              "Exercise the calls against every environment they reach (internal hosts often use private CAs)."))
register(Rule("py-subprocess-shell-off", _py, _find_shell_off,
              "Run the subprocess without a shell",
              "shell=True passes the command through the shell, so untrusted input can inject commands.",
              "With a list command and shell=True, POSIX shells ran only the first element; shell=False runs the full argument list. "
              "Shell features (pipes, globbing, variables) stop working.",
              "medium",
              "A subprocess.<run|call|check_call|check_output|Popen>(<list or tuple>, ..., shell=True) call on one line. String commands are left for manual review.",
              "Run the code path; check the command did not rely on shell syntax."))
register(Rule("py-eval-literal", _py, _find_eval,
              "Replace eval() with ast.literal_eval()",
              "eval() executes arbitrary expressions; ast.literal_eval only accepts Python literals.",
              "Breaking if the code evaluates anything other than literals (names, calls, arithmetic, comprehensions).",
              "medium",
              "A call to the builtin eval (not shadowed in the module) with exactly one argument, on one line; the name ast is free or is the ast module.",
              "Feed the call every input shape it receives in practice; non-literal input now raises ValueError.",
              add_import="import ast"))
register(Rule("k8s-privileged-off", _yaml_path, _yaml_finder(("privileged",), _in_security_context),
              "Run the container unprivileged",
              "A privileged container has full access to the host's devices and kernel capabilities.",
              "Workloads that genuinely need host devices fail; grant the individual capabilities they need instead.",
              "high",
              "A privileged: true mapping entry (YAML boolean) inside a securityContext, in a file that parses as YAML.",
              "Deploy to a test cluster and check the workload starts and works.",
              finding_words=("privileged",), language="yaml"))
register(Rule("k8s-no-privilege-escalation", _yaml_path, _yaml_finder(("allowPrivilegeEscalation",), _in_security_context),
              "Forbid privilege escalation",
              "allowPrivilegeEscalation lets a process gain more privileges than its parent (setuid binaries).",
              "Processes that rely on setuid binaries fail.",
              "high",
              "An allowPrivilegeEscalation: true entry (YAML boolean) inside a securityContext.",
              "Deploy to a test cluster and check the workload starts and works.",
              finding_words=("privilege escalation",), language="yaml"))
register(Rule("k8s-host-namespaces-off", _yaml_path, _yaml_finder(("hostNetwork", "hostPID", "hostIPC"), _in_pod_spec),
              "Stop sharing host namespaces",
              "Sharing the host network, PID or IPC namespace breaks container isolation.",
              "Workloads that bind host ports or inspect host processes behave differently.",
              "medium",
              "A hostNetwork/hostPID/hostIPC: true entry (YAML boolean) in a pod spec (a mapping that also has containers).",
              "Deploy to a test cluster; check networking and any host-process inspection.",
              finding_words=("host network", "hostnetwork", "host namespace", "hostpid", "hostipc"), language="yaml"))

RULES = _REGISTRY  # backwards-compatible name


# ---------------------------------------------------------------------------------------------------------------- engine
def _with_import(lines: list[str], import_line: str) -> list[str]:
    """Insert ``import_line`` after the module docstring and leading imports unless an identical line exists."""
    if any(l.strip() == import_line for l in lines):
        return lines
    at = 0
    for i, l in enumerate(lines):
        s = l.strip()
        if s.startswith(("import ", "from ")) or s.startswith("#!") or s.startswith("# -*-"):
            at = i + 1
        elif s and at:
            break
    newline = "\r\n" if lines and lines[0].endswith("\r\n") else "\n"
    return lines[:at] + [import_line + newline] + lines[at:]


def _reparses(rule: Rule, path: str, text: str) -> bool:
    ctx = FileContext(path, text)
    return (ctx.python() is not None) if rule.language == "python" else (ctx.yaml_nodes() is not None)


def propose(path: str, text: str, line_no: int, only: Optional[str] = None) -> list[tuple[Rule, str]]:
    """Fixes (rule, new file text) for line ``line_no`` (1-based) of ``text``. ``only`` restricts to one rule key.

    A rule contributes only when exactly one qualifying node is on that line (two calls on one line are ambiguous)."""
    ctx = FileContext(path, text)
    if not 1 <= line_no <= len(ctx.lines):
        return []
    out = []
    for rule in _REGISTRY:
        if (only and rule.key != only) or not rule.applies_to(path):
            continue
        edits = rule.find(ctx, line_no)
        if len(edits) != 1:
            continue
        e = edits[0]
        line = ctx.lines[line_no - 1]
        new_line = line[:e.start] + e.text + line[e.end:]
        if new_line == line:
            continue
        new_lines = list(ctx.lines)
        new_lines[line_no - 1] = new_line
        if rule.add_import:
            new_lines = _with_import(new_lines, rule.add_import)
        new_text = "".join(new_lines)
        if _reparses(rule, path, new_text):
            out.append((rule, new_text))
    return out


def locate(path: str, text: str, finding_title: str) -> Optional[int]:
    """Line of a finding reported without one: the single line a rule tied to the finding's title applies to, else None."""
    title = (finding_title or "").lower()
    candidates = [r for r in _REGISTRY if r.applies_to(path) and r.finding_words and any(w in title for w in r.finding_words)]
    if not candidates:
        return None
    ctx = FileContext(path, text)
    lines_with_nodes = set(ctx.calls_by_line()) if any(r.language == "python" for r in candidates) else set()
    lines_with_nodes |= {v.start_mark.line + 1 for _, v, _, _ in ctx.yaml_entries()} if any(r.language == "yaml" for r in candidates) else set()
    hits = sorted({n for n in lines_with_nodes for r in candidates if r.find(ctx, n)})
    return hits[0] if len(hits) == 1 else None


def rule(key: str) -> Optional[Rule]:
    return next((r for r in _REGISTRY if r.key == key), None)
