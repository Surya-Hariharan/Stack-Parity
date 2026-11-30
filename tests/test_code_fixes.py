"""Syntax-aware code fixes: valid, invalid, ambiguous and adversarial inputs. A rule proposes a change only when it can
establish its applicability conditions; otherwise the finding keeps its manual recommendation."""
import ast

import pytest

from remediation import code_fixes
from remediation.code_fixes import Edit, Rule, locate, propose, register


def keys(path, text, line):
    return [r.key for r, _ in propose(path, text, line)]


def fixed(path, text, line, key):
    (rule, new), = [x for x in propose(path, text, line) if x[0].key == key]
    return new


# ---------------------------------------------------------------------------------------------------------------- valid
@pytest.mark.parametrize("src,line,key,expect", [
    ("import yaml\nx = yaml.load(data)\n", 2, "py-yaml-safe-load", "x = yaml.safe_load(data)"),
    ("import yaml as y\nx = y.load(data)\n", 2, "py-yaml-safe-load", "x = y.safe_load(data)"),
    ("app.run(host='0.0.0.0', debug=True)\n", 1, "py-flask-debug-off", "app.run(host='0.0.0.0', debug=False)"),
    ("import requests\nr = requests.get(u, verify=False, timeout=5)\n", 2, "py-requests-verify-on", "r = requests.get(u, verify=True, timeout=5)"),
    ("import httpx\nc = httpx.Client(verify=False)\n", 2, "py-requests-verify-on", "c = httpx.Client(verify=True)"),
    ("import subprocess\nsubprocess.run(['ls', '-l'], shell=True)\n", 2, "py-subprocess-shell-off", "subprocess.run(['ls', '-l'], shell=False)"),
    ("v = eval(s)\n", 1, "py-eval-literal", "v = ast.literal_eval(s)"),
    ("t = 'naïve ünïcode'; v = eval(s)\n", 1, "py-eval-literal", "t = 'naïve ünïcode'; v = ast.literal_eval(s)"),  # byte vs char columns
])
def test_valid_python_fixes_change_exactly_the_node(src, line, key, expect):
    new = fixed("a.py", src, line, key)
    assert expect in new.splitlines()
    assert [l for l in new.splitlines() if l != "import ast"] == [expect if i == line - 1 else l for i, l in enumerate(src.splitlines())]
    ast.parse(new)


def test_eval_fix_adds_one_import_and_keeps_crlf():
    src = "import os\r\n\r\nv = eval(s)\r\n"
    new = fixed("a.py", src, 3, "py-eval-literal")
    assert new == "import os\r\nimport ast\r\n\r\nv = ast.literal_eval(s)\r\n"
    already = fixed("a.py", "import ast\nv = eval(s)\n", 2, "py-eval-literal")
    assert already.count("import ast") == 1


K8S = """apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      hostNetwork: true   # needed?
      containers:
        - name: web
          securityContext:
            privileged: true
            allowPrivilegeEscalation: True
"""


def test_valid_kubernetes_fixes_use_the_yaml_tree():
    assert fixed("d.yaml", K8S, 10, "k8s-privileged-off").splitlines()[9] == "            privileged: false"
    assert fixed("d.yaml", K8S, 11, "k8s-no-privilege-escalation").splitlines()[10] == "            allowPrivilegeEscalation: false"
    assert fixed("d.yaml", K8S, 6, "k8s-host-namespaces-off").splitlines()[5] == "      hostNetwork: false   # needed?"
    assert locate("d.yaml", K8S, "Privileged container 'web'") == 10


# ---------------------------------------------------------------------------------------------------------------- invalid
@pytest.mark.parametrize("path,src,line", [
    ("a.py", "import yaml\nx = yaml.load(data, Loader=yaml.SafeLoader)\n", 2),
    ("a.py", "import yaml\nx = yaml.load(data, yaml.FullLoader)\n", 2),        # positional Loader: safe_load(data, Loader) would raise
    ("a.py", "x = yaml.load(data)\n", 1),                                       # yaml is not imported: not the yaml module
    ("a.py", "import json as yaml\nx = yaml.load(f)\n", 2),                     # the alias is not the yaml module
    ("a.py", "import subprocess\nsubprocess.run('ls -l | wc', shell=True)\n", 2),  # string command needs shell parsing: manual
    ("a.py", "def eval(x):\n    return x\nv = eval(s)\n", 3),                  # shadowed builtin
    ("a.py", "ast = 3\nv = eval(s)\n", 2),                                      # the name ast is taken
    ("a.py", "v = eval(s, {}, {})\n", 1),                                       # globals/locals: not a literal evaluation
    ("a.py", "config(debug=True)\n", 1),                                        # not a .run() call
    ("a.py", "client.fetch(url, verify=False)\n", 1),                           # not a known HTTP client method
    ("d.yaml", "spec:\n  privileged: true\n", 2),                               # not inside a securityContext
    ("d.yaml", "securityContext:\n  privileged: 'true'\n", 2),                  # a string, not a boolean
    ("d.yaml", "securityContext:\n  privileged: {{ .Values.priv }}\n", 2),      # Helm template: not YAML
])
def test_inapplicable_code_is_left_for_manual_review(path, src, line):
    assert propose(path, src, line) == []


# ---------------------------------------------------------------------------------------------------------------- ambiguous
def test_ambiguous_lines_and_multiline_calls_are_not_guessed():
    assert keys("a.py", "a, b = eval(x), eval(y)\n", 1) == []                    # two calls on one line
    assert keys("a.py", "import yaml\nx = yaml.load(\n    data\n)\n", 2) == []   # multi-line call
    assert locate("d.yaml", K8S + "---\n" + K8S, "Privileged container") is None   # two candidates in the file
    assert propose("a.py", "v = eval(s)\n", 5) == []                            # line out of range


# ---------------------------------------------------------------------------------------------------------------- adversarial
@pytest.mark.parametrize("src", [
    "# x = yaml.load(data)\nimport yaml\n",
    "s = 'yaml.load(data)'\nimport yaml\n",
    's = """\nv = eval(s)\n"""\n',
    "x = 1  # debug=True verify=False shell=True eval(x)\n",
    "def f(:\n    return eval(x)\n",                                            # does not parse: nothing is proposed
    "v = eval(s)\x00\n",
])
def test_comments_strings_and_broken_files_are_never_rewritten(src):
    for n in range(1, src.count("\n") + 2):
        assert propose("a.py", src, n) == []


def test_yaml_comment_and_string_lookalikes_are_ignored():
    src = "securityContext:\n  # privileged: true\n  note: \"privileged: true\"\n  runAsNonRoot: true\n"
    assert all(propose("d.yaml", src, n) == [] for n in range(1, 6))


def test_large_file_locate_is_fast():
    import time
    body = "".join(f"x{i} = {i}\n" for i in range(20000)) + "import yaml\ny = yaml.load(d)\n"
    t0 = time.perf_counter()
    assert propose("big.py", body, 20002)
    assert time.perf_counter() - t0 < 5


# ---------------------------------------------------------------------------------------------------------------- extension
def test_new_rules_register_without_touching_the_workflow():
    def find(ctx, line_no):
        line = ctx.lines[line_no - 1]
        i = line.find("md5(")
        return [Edit(i, i + 3, "sha256")] if i >= 0 and ctx.python() is not None else []
    rule = Rule("test-md5-sha256", lambda p: p.endswith(".py"), find, "Use SHA-256", "MD5 is broken", "digests change", "low",
                "an md5( call", "update stored digests")
    register(rule)
    try:
        assert [k for k in keys("a.py", "import hashlib\nh = hashlib.md5(b)\n", 2)] == ["test-md5-sha256"]
        with pytest.raises(ValueError):
            register(rule)
    finally:
        code_fixes._REGISTRY.remove(rule)


def test_every_rule_documents_its_contract():
    for r in code_fixes.rules():
        assert r.title and r.rationale and r.risk and r.applicability and r.validation and r.confidence in ("high", "medium", "low"), r.key
