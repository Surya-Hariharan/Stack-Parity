"""Ecosystem plugin registry: what the Guardian can do for each ecosystem, declared in one place.

A capability that is not declared is simply not offered for that ecosystem (and the UI says so) - nothing is silently assumed.
Adding an ecosystem = one ``register(Ecosystem(...))`` call plus the capability modules it points to. Existing parsers/clients are wrapped,
not duplicated: ``parser_files`` are resolved against ``sbom.lockfile_analyzer.PARSERS`` and ``registry`` against ``sbom.fusion.registries``.
"""
from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Callable, Optional


@dataclass
class Ecosystem:
    key: str  # OSV ecosystem name (npm, PyPI, Maven, Go, crates.io, Packagist, NuGet, RubyGems) or pseudo ecosystem (Docker, GitHub Actions, ...)
    label: str
    kind: str  # package | container | pipeline
    purl_type: Optional[str] = None
    manifests: tuple[str, ...] = ()  # file names / suffixes that declare dependencies
    lockfiles: tuple[str, ...] = ()  # files that pin exact versions
    source_globs: tuple[str, ...] = ()  # application source files (for reachability)
    registry: bool = False  # metadata/digest client available (sbom.fusion.registries)
    resolver: bool = False  # transitive resolution for manifest-only services (deps.dev)
    osv: bool = True  # advisories available from OSV
    # plugin hook: (manifest_path, text, name, to_version, kind) -> new manifest text, or None when it cannot patch
    patcher: Optional[Callable] = None
    notes: str = ""


ECOSYSTEMS: dict[str, Ecosystem] = {}


def register(e: Ecosystem) -> Ecosystem:
    ECOSYSTEMS[e.key] = e
    return e


def get(key: Optional[str]) -> Optional[Ecosystem]:
    return ECOSYSTEMS.get(key or "")


def packages() -> list[Ecosystem]:
    return [e for e in ECOSYSTEMS.values() if e.kind == "package"]


def classify_manifest(name: str) -> Optional[tuple[str, str]]:
    """Match registered lockfiles before manifests, including package project suffixes."""
    for ecosystem in packages():
        for kind, patterns in (("lockfile", ecosystem.lockfiles), ("manifest", ecosystem.manifests)):
            if any((name.lower().endswith(p) if p.startswith(".") else fnmatchcase(name, p)) for p in patterns):
                return kind, ecosystem.key
    return None


def _parses(patterns: tuple[str, ...]) -> bool:
    """True when a parser really exists for at least one of the declared file patterns."""
    from sbom.lockfile_analyzer import manifest_parser_for, parser_for
    for p in patterns:
        name = f"x{p}" if p.startswith(".") else p.replace("*", "")
        if parser_for(name) or manifest_parser_for(name):
            return True
    return False


def support_level(files: list[str]) -> str:
    """How completely the built-in engine handles the dependency files found for one ecosystem."""
    from sbom.lockfile_analyzer import manifest_parser_for, parser_for
    if not files:
        return "unknown"
    locked = [f for f in files if parser_for(f)]
    declared = [f for f in files if not parser_for(f) and manifest_parser_for(f)]
    if locked and len(locked) + len(declared) == len(files):
        return "supported"
    if locked or declared:
        return "partial"
    return "detected-but-unsupported"


def technology_support(inspection) -> list[dict]:
    """One row per detected ecosystem, plus one per programming language no detected ecosystem accounts for."""
    from config.constants import EXTENSION_LANGUAGES, MARKUP_LANGUAGES
    rows, covered = [], set()
    for key in inspection.ecosystems:
        e = ECOSYSTEMS.get(key)
        files = sorted({m.name for m in inspection.manifests if m.ecosystem == key})
        covered.update(e.source_globs if e else ())
        rows.append({"name": e.label if e else key, "type": "ecosystem", "key": key, "support": support_level(files), "evidence": files})
    for language, stats in inspection.languages.items():
        if language in MARKUP_LANGUAGES or language in ("Shell", "PowerShell"):
            continue
        if not any(ext in covered for ext, lang in EXTENSION_LANGUAGES.items() if lang == language):
            rows.append({"name": language, "type": "language", "key": language, "support": "unknown",
                         "evidence": [f"{stats.get('files', 0)} source file(s), no recognised dependency manifest"]})
    return rows


def capability_matrix() -> list[dict]:
    """Rows for docs/UI: which capability exists for which ecosystem (computed from the implementing modules)."""
    from reachability.scanners import LANG_ECO
    from remediation.patchers import PATCHABLE
    reachable = set(LANG_ECO.values())
    rows = []
    for e in ECOSYSTEMS.values():
        rows.append({"ecosystem": e.label, "kind": e.kind, "lockfile parsing": _parses(e.lockfiles), "manifest parsing": _parses(e.manifests), "registry metadata": e.registry,
                     "transitive resolution": e.resolver, "OSV advisories": e.osv, "reachability": e.key in reachable, "patch generation": e.patcher is not None or e.key in PATCHABLE,
                     "pipeline rules": e.kind in ("container", "pipeline")})
    return rows


register(Ecosystem("npm", "Node.js / npm", "package", "npm", ("package.json",), ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"),
                   (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"), registry=True, resolver=True))
register(Ecosystem("PyPI", "Python / PyPI", "package", "pypi", ("pyproject.toml", "setup.py", "Pipfile", "requirements*.txt"), ("poetry.lock", "uv.lock", "Pipfile.lock", "requirements*.txt"),
                   (".py",), registry=True, resolver=True))
register(Ecosystem("Maven", "Java / Maven & Gradle", "package", "maven", ("pom.xml", "build.gradle", "build.gradle.kts"), ("gradle.lockfile",), (".java", ".kt", ".scala"), registry=True, resolver=True))
register(Ecosystem("Go", "Go modules", "package", "golang", ("go.mod",), ("go.sum",), (".go",), registry=True))
register(Ecosystem("crates.io", "Rust / Cargo", "package", "cargo", ("Cargo.toml",), ("Cargo.lock",), (".rs",), registry=True, resolver=True))
register(Ecosystem("Packagist", "PHP / Composer", "package", "composer", ("composer.json",), ("composer.lock",), (".php",), registry=True))
register(Ecosystem("NuGet", ".NET / NuGet", "package", "nuget", (".csproj", ".fsproj", ".vbproj"), ("packages.lock.json",), (".cs", ".fs", ".vb"), registry=True, resolver=True))
register(Ecosystem("RubyGems", "Ruby / Bundler", "package", "gem", ("Gemfile",), ("Gemfile.lock",), (".rb",), registry=True, notes="inventory via Syft/Trivy"))
register(Ecosystem("Docker", "Docker / OCI images", "container", "docker", ("Dockerfile", "*.dockerfile", "docker-compose*.yml", "compose*.yml"), (), (), registry=False, osv=False,
                   notes="base-image hygiene rules; images are SBOM components"))
register(Ecosystem("GitHub Actions", "GitHub Actions", "pipeline", "github", (".github/workflows/*.yml", ".github/workflows/*.yaml"), (), (), registry=False, osv=True,
                   notes="workflow rules; actions are SBOM components, advisories via OSV 'GitHub Actions'"))
register(Ecosystem("CI (generic)", "GitLab CI / Jenkins / CircleCI / Azure Pipelines", "pipeline", None, (".gitlab-ci.yml", "Jenkinsfile", ".circleci/config.yml", "azure-pipelines.yml"), (), (), osv=False,
                   notes="generic script-level rules"))

# Detected only: reported to the user as "detected-but-unsupported" by the built-in engine (Syft/Trivy may cover them).
for _key, _label, _manifests, _lockfiles, _sources in (
    ("Pub", "Dart / Pub", ("pubspec.yaml",), ("pubspec.lock",), (".dart",)),
    ("Hex", "Elixir / Hex", ("mix.exs",), ("mix.lock",), (".ex", ".exs")),
    ("SwiftURL", "Swift Package Manager", ("Package.swift",), ("Package.resolved",), (".swift",)),
    ("CocoaPods", "CocoaPods", ("Podfile",), ("Podfile.lock",), (".swift", ".m")),
    ("ConanCenter", "C and C++ (Conan / vcpkg)", ("conanfile.txt", "conanfile.py", "vcpkg.json"), ("conan.lock",), (".c", ".h", ".cpp", ".cc", ".hpp")),
    ("Conda", "Conda", ("environment.yml", "environment.yaml"), ("conda-lock.yml",), ()),
    ("Hackage", "Haskell", ("stack.yaml", ".cabal"), ("stack.yaml.lock",), (".hs",)),
):
    register(Ecosystem(_key, _label, "package", None, _manifests, _lockfiles, _sources, osv=False, notes="detected only; no built-in parser"))
