"""Capability-based lockfile adapters used after an approved manifest change.

An adapter knows one package manager: how to detect it next to a manifest, the command that regenerates its lockfile without
running package code, the command that checks the lockfile is consistent with the manifest, and what to tell the user when
neither can be done safely. ``run_isolated`` calls them inside the temporary worktree only, with a scrubbed environment
(no credentials), lifecycle scripts disabled, the active execution policy's network switches, and a timeout. A failed or
skipped regeneration never leaves a half-written lockfile behind: the worktree is discarded, and the result says the
manifest and lockfile disagree so the change is not applied or published silently.

``verified`` is True only for adapters whose regenerate-and-verify workflow is exercised by the test suite
(``tests/test_lockfile_adapters.py``). The others are prepared but report a manual recommendation instead of running.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from core import netpolicy
from core.safe_env import scrubbed_env

TIMEOUT = 300


@dataclass(frozen=True)
class Adapter:
    name: str
    ecosystem: str
    manifests: tuple[str, ...]
    lockfiles: tuple[str, ...]
    tool: str
    verified: bool                                   # regenerate + verify exercised by the test suite
    executes_package_code: bool = False              # the tool may build source distributions / run build scripts to resolve
    regenerate: Optional[Callable[[Path, dict, bool], list[str]]] = None   # (manifest_dir, change, offline) -> argv
    verify: Optional[Callable[[Path], list[str]]] = None                   # argv that exits non-zero when lockfile != manifest
    manual: str = ""                                 # command to run by hand (shown when not automated)
    offline_capable: bool = False                    # regeneration can work from the local package cache
    detect_extra: Optional[Callable[[Path], bool]] = None

    @property
    def capabilities(self) -> dict:
        return {"ecosystem_detection": True, "package_manager_detection": True, "manifest_editing": True,
                "compatibility_analysis": self.ecosystem in ("npm", "PyPI"), "lockfile_regeneration": self.regenerate is not None,
                "resolution_validation": self.verify is not None, "security_rescan": True, "rollback": True,
                "verified": self.verified, "executes_package_code": self.executes_package_code}

    def detect(self, mdir: Path) -> Optional[str]:
        if not any((mdir / m).is_file() for m in self.manifests):
            return None
        lock = next((n for n in self.lockfiles if (mdir / n).is_file()), None)
        if lock and (self.detect_extra is None or self.detect_extra(mdir)):
            return lock
        return None


def _pkg(change: dict) -> str:
    return str(change.get("package") or "")


def _yarn_berry(mdir: Path) -> bool:
    if (mdir / ".yarnrc.yml").is_file():
        return True
    try:
        pm = json.loads((mdir / "package.json").read_text(encoding="utf-8")).get("packageManager") or ""
    except (OSError, ValueError):
        return False
    return pm.startswith("yarn@") and not pm.startswith("yarn@1.")


def _pip_tools(mdir: Path) -> bool:
    try:
        head = (mdir / "requirements.txt").read_text(encoding="utf-8", errors="replace")[:600]
    except OSError:
        return False
    return (mdir / "requirements.in").is_file() and "pip-compile" in head


ADAPTERS: tuple[Adapter, ...] = (
    Adapter("npm", "npm", ("package.json",), ("package-lock.json", "npm-shrinkwrap.json"), "npm", verified=True, offline_capable=True,
            regenerate=lambda d, c, off: ["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"] + (["--offline"] if off else []),
            verify=lambda d: ["npm", "ls", "--package-lock-only", "--all", "--depth=0"],
            manual="npm install --package-lock-only --ignore-scripts"),
    Adapter("pnpm", "npm", ("package.json",), ("pnpm-lock.yaml",), "pnpm", verified=True, offline_capable=True,
            regenerate=lambda d, c, off: ["pnpm", "install", "--lockfile-only", "--ignore-scripts"] + (["--offline"] if off else []),
            verify=lambda d: ["pnpm", "install", "--frozen-lockfile", "--lockfile-only", "--ignore-scripts", "--offline"],
            manual="pnpm install --lockfile-only --ignore-scripts"),
    Adapter("yarn-berry", "npm", ("package.json",), ("yarn.lock",), "yarn", verified=False, detect_extra=_yarn_berry,
            regenerate=lambda d, c, off: ["yarn", "install", "--mode=update-lockfile"],
            verify=lambda d: ["yarn", "install", "--immutable", "--mode=skip-build"],
            manual="yarn install --mode=update-lockfile"),
    Adapter("yarn-classic", "npm", ("package.json",), ("yarn.lock",), "yarn", verified=False, detect_extra=lambda d: not _yarn_berry(d),
            manual="yarn install --ignore-scripts (Yarn 1 has no lockfile-only mode; run it in a disposable checkout)"),
    Adapter("uv", "PyPI", ("pyproject.toml",), ("uv.lock",), "uv", verified=True, offline_capable=True,
            regenerate=lambda d, c, off: ["uv", "lock", "--no-build", "--upgrade-package", _pkg(c)] + (["--offline"] if off else []),
            verify=lambda d: ["uv", "lock", "--check", "--offline"],
            manual="uv lock --upgrade-package <package>"),
    Adapter("poetry", "PyPI", ("pyproject.toml",), ("poetry.lock",), "poetry", verified=False, executes_package_code=True,
            regenerate=lambda d, c, off: ["poetry", "lock", "--no-interaction"],
            verify=lambda d: ["poetry", "check", "--lock", "--no-interaction"],
            manual="poetry lock"),
    Adapter("pipenv", "PyPI", ("Pipfile",), ("Pipfile.lock",), "pipenv", verified=False, executes_package_code=True,
            regenerate=lambda d, c, off: ["pipenv", "lock"],
            verify=lambda d: ["pipenv", "verify"],
            manual="pipenv lock"),
    Adapter("pip-tools", "PyPI", ("requirements.in",), ("requirements.txt",), "pip-compile", verified=False, detect_extra=_pip_tools,
            regenerate=lambda d, c, off: ["pip-compile", "--quiet", "--no-upgrade", "--upgrade-package", f"{_pkg(c)}=={c.get('to')}",
                                          "--pip-args", "--only-binary=:all:", "--output-file", "requirements.txt", "requirements.in"],
            manual="pip-compile --upgrade-package <package>==<version> requirements.in"),
    # prepared, not automated: each would need its own isolation review and tests before StackParity runs it
    Adapter("cargo", "crates.io", ("Cargo.toml",), ("Cargo.lock",), "cargo", verified=False, manual="cargo update -p <package> --precise <version>"),
    Adapter("go", "Go", ("go.mod",), ("go.sum",), "go", verified=False, manual="go mod tidy"),
    Adapter("maven", "Maven", ("pom.xml",), (), "mvn", verified=False, manual="mvn -q dependency:resolve (Maven has no lockfile; re-run your build)"),
    Adapter("gradle", "Maven", ("build.gradle", "build.gradle.kts"), ("gradle.lockfile",), "gradle", verified=False,
            manual="gradle dependencies --write-locks (runs the build scripts: only in a trusted checkout)"),
    Adapter("composer", "Packagist", ("composer.json",), ("composer.lock",), "composer", verified=False,
            manual="composer update <package> --no-scripts --no-plugins"),
    Adapter("nuget", "NuGet", ("packages.config",), ("packages.lock.json",), "dotnet", verified=False,
            manual="dotnet restore --force-evaluate (evaluates MSBuild: only in a trusted checkout)"),
    Adapter("bundler", "RubyGems", ("Gemfile",), ("Gemfile.lock",), "bundle", verified=False, manual="bundle lock --update <package>"),
)


def detect(mdir: Path, ecosystem: str = "") -> list[tuple[Adapter, str]]:
    """Adapters (with the lockfile found) for the package manager(s) used next to a manifest."""
    found = []
    for a in ADAPTERS:
        if ecosystem and a.ecosystem != ecosystem:
            continue
        lock = a.detect(mdir)
        if lock:
            found.append((a, lock))
    return found


def matrix() -> list[dict]:
    """Supported-ecosystem matrix for documentation and ``stackparity doctor``."""
    return [{"adapter": a.name, "ecosystem": a.ecosystem, "lockfiles": list(a.lockfiles), "tool": a.tool,
             "installed": bool(shutil.which(a.tool)), **a.capabilities,
             "automation": ("automated" if a.regenerate and a.verified and not a.executes_package_code
                            else "opt-in (may run package build code)" if a.regenerate and a.executes_package_code
                            else "automated, not yet verified" if a.regenerate else "manual recommendation")}
            for a in ADAPTERS]


def _run(argv: list[str], cwd: Path, exe: str) -> tuple[int, str]:
    try:
        p = subprocess.run([exe, *argv[1:]], cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=TIMEOUT, shell=False, env=scrubbed_env({"CI": "1"}, operation="package_manager"))
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {TIMEOUT}s"
    except OSError as exc:
        return 127, str(exc)
    return p.returncode, ((p.stderr or "") + (p.stdout or "")).strip()[-600:]


def regenerate(wt_root: Path, manifest_rel: str, ecosystem: str, change: dict, *, enabled: bool, allow_build_code: bool = False) -> list[dict]:
    """Regenerate and verify every lockfile that belongs to ``manifest_rel`` inside the worktree ``wt_root``.

    Returns one entry per lockfile: {lockfile, adapter, status, detail, command, consistent}. ``status`` is one of
    regenerated | failed | unavailable | skipped | manual; ``consistent`` is True only when the verify command passed.
    """
    mdir = (wt_root / manifest_rel).parent
    prefix = "" if mdir == wt_root else mdir.relative_to(wt_root).as_posix() + "/"
    pol = netpolicy.current()
    offline = not pol.allows("package_manager")
    out = []
    for a, lock in detect(mdir, ecosystem):
        e = {"lockfile": prefix + lock, "adapter": a.name, "status": "skipped", "detail": "", "consistent": False,
             "command": a.manual.replace("<package>", _pkg(change)).replace("<version>", str(change.get("to") or ""))}
        exe = shutil.which(a.tool)
        if a.executes_package_code and not allow_build_code:
            e.update(status="manual", detail=f"{a.name} may build source distributions (running package code) while locking; it would run only with "
                                               f"explicit authorization (--allow-build-code). Run `{e['command']}` yourself in a trusted environment.")
        elif a.regenerate is None or not a.verified:
            e.update(status="manual", detail=f"Automatic {a.name} lockfile regeneration is not supported yet. Run `{e['command']}` and review the result.")
        elif not enabled:
            e.update(status="skipped", detail=f"Lockfile regeneration was not requested (--lockfiles). Until `{e['command']}` runs, {lock} does not match the manifest.")
        elif not exe:
            e.update(status="unavailable", detail=f"{a.tool} is not installed. Run `{e['command']}`.")
        elif offline and not a.offline_capable:
            e.update(status="unavailable", detail=f"{a.name} needs registry access and the execution policy is offline ({pol.origin}).")
        else:
            code, log = _run(a.regenerate(mdir, change, offline), mdir, exe)
            if code != 0:
                e.update(status="failed", detail=(("offline, from the local package cache: " if offline else "") + log)[-500:])
            else:
                e.update(status="regenerated", detail=("from the local package cache (offline)" if offline else "regenerated") + f" with `{' '.join(a.regenerate(mdir, change, offline))}`")
                if a.verify:
                    vcode, vlog = _run(a.verify(mdir), mdir, exe)
                    e["consistent"] = vcode == 0
                    e["detail"] += "; lockfile verified against the manifest" if vcode == 0 else f"; verification failed: {vlog[-300:]}"
                else:
                    e["consistent"] = True
        out.append(e)
    return out
