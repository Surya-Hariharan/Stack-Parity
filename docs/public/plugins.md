# Scanners and plugins

StackParity includes a built-in inventory engine and static rules. Optional tools and installed plugins extend what a scan can assess.

## External scanners

| Tool | Used for | Without it |
| --- | --- | --- |
| Syft | SBOM generation | Trivy, then the built-in engine |
| Trivy | SBOM generation, optional image analysis (`CONTAINER_SCAN_ENABLED=1`) | Built-in engine; images are not scanned |
| Semgrep | Extra static analysis in online scans (it fetches rules) | Built-in AST and pattern rules |
| Git | History, remote clones, worktree validation | Folder scans without history |
| GitHub CLI | Pull requests | Patches can still be exported |
| Docker | Running project tests during validation | Tests reported unavailable |

Every attempt and failure is recorded in the scan result.

## Writing a plugin

A plugin is a Python package installed in the same environment as StackParity:

```toml
[project.entry-points."stackparity.plugins"]
my_plugin = "my_package:register"
```

```python
from ecosystems.registry import Ecosystem, register as register_ecosystem
from non_cve import register_scanner
from sbom.lockfile_analyzer import register_parser


class LicenceScanner:
    name = "licence-check"
    category = "licensing"

    def applicable(self, ctx):          # optional
        return True

    def scan(self, ctx):
        return {"findings": [], "limitations": [], "meta": {}}


def register():
    register_scanner(LicenceScanner())
    # a new ecosystem: declare its files, then how to read them
    register_ecosystem(Ecosystem("Example", "Example", "package", lockfiles=("example.lock",), osv=False))
    register_parser("example.lock", parse_example_lock)   # (text, path, service_dir) -> list[LockDependency]
```

| Hook | Adds |
| --- | --- |
| `non_cve.register_scanner` | An analysis technique. Findings with a new category appear in reports and the dashboard. |
| `ecosystems.registry.register` | File detection, support level, and optionally a `patcher` |
| `sbom.lockfile_analyzer.register_parser` | Dependency extraction for a file name |
| `core.capabilities.register_tool` | A tool shown by `doctor`, `setup` and diagnostics |
| `pipeline_analysis.ci_adapters.registry` | CI system adapters |

A plugin that fails to load, or a scanner that raises, is reported in the result and does not stop the scan. Plugins run with your user's permissions: install only ones you trust.

The engine wires in Syft, Trivy, advisory sources, and pipeline stages directly. See the [engineering guide](../engineering/README.md) for their entry points.
