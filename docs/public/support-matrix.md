# Supported ecosystems

Use this matrix to check which ecosystems and files StackParity can analyze. **Manifests** means the engine can parse at least one declaration format for that ecosystem. Run `stackparity doctor --json` to see the ecosystem registry in your installation.

## Feature support

| Technology | Lockfiles | Manifests | Transitive resolution | OSV | Import reachability | Patches | Static rules |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Node.js / npm | yes | yes | yes | yes | yes | yes | - |
| Python / PyPI | yes | yes | yes | yes | yes | yes | - |
| Java / Maven & Gradle | yes | yes | yes | yes | yes | yes | - |
| Go modules | yes | yes | - | yes | yes | yes | - |
| Rust / Cargo | yes | yes | yes | yes | yes | yes | - |
| PHP / Composer | yes | yes | - | yes | yes | yes | - |
| .NET / NuGet | yes | yes | yes | yes | yes | yes | - |
| Ruby / Bundler | - | - | - | yes | yes | - | - |
| Docker / OCI images | - | - | - | - | - | - | yes |
| GitHub Actions | - | - | - | yes | - | - | yes |
| GitLab CI / Jenkins / CircleCI / Azure Pipelines | - | - | - | - | - | - | yes |
| Dart / Pub | - | - | - | - | - | - | - |
| Elixir / Hex | - | - | - | - | - | - | - |
| Swift Package Manager | - | - | - | - | - | - | - |
| CocoaPods | - | - | - | - | - | - | - |
| C and C++ (Conan / vcpkg) | - | - | - | - | - | - | - |
| Conda | - | - | - | - | - | - | - |
| Haskell | - | - | - | - | - | - | - |

## Support levels in a scan

| Level | Meaning |
| --- | --- |
| `supported` | Every dependency file found is a lockfile or format the built-in engine parses. |
| `partial` | Some files are parsed, or only declarations without a lockfile. Version ranges stay unresolved. |
| `detected-but-unsupported` | Recognised, but the built-in engine cannot read it. An installed Syft or Trivy may. |
| `unknown` | Source code in a language with no recognised dependency manifest. |

## Parsed files

- npm: `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`; `package.json` when there is no lockfile.
- Python: `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`; `pyproject.toml` when there is no lockfile. `setup.py` and `Pipfile` alone are not parsed.
- Java: `pom.xml`, `build.gradle(.kts)`, `gradle.lockfile`. Profiles and build-time resolution can change the real result.
- Go: `go.mod`, `go.sum`. Rust: `Cargo.lock`; `Cargo.toml` otherwise. PHP: `composer.lock`; `composer.json` otherwise. .NET: `packages.lock.json`, project files.

Framework names are detected from declared dependencies and configuration files. Detection gives context; it does not imply framework-specific analysis. SAST rules cover Python (AST taint analysis), JavaScript/TypeScript web flaws where request data reaches a sink (code evaluation, open redirect, server-side request forgery) plus MongoDB `$where` interpolation and disabled template escaping, and a small set of Java/Kotlin and Go patterns, plus Semgrep when installed. Vendored and minified JavaScript is skipped.
