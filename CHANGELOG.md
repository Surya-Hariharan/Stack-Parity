# Changelog

Release history for StackParity. For installation and usage, see the [README](README.md).

## [1.0.2](https://github.com/Surya-Hariharan/Stack-Parity/releases/tag/v1.0.2) (2026-12-14)

### Fixed

- The 1.0.1 wheel omitted `stackparity/__main__.py` and `stackparity/pathfix.py`, so `python -m stackparity` and `ensure-path` did not work and `stackparity doctor` failed with `ModuleNotFoundError`. Both files are now packaged, and installed-wheel verification runs `doctor` (table output), `python -m stackparity` and `ensure-path --dry-run`. Use 1.0.2 instead of 1.0.1.

## [1.0.1](https://github.com/Surya-Hariharan/Stack-Parity/releases/tag/v1.0.1) (2026-12-14)

### Fixed

- `stackparity` is no longer unreachable after `pip install` when the script folder is not on PATH. `python -m stackparity` now works as an equivalent entry point, `python -m stackparity ensure-path` adds the folder to the user PATH, and `stackparity doctor` reports the problem with the fix.

### Documentation

- Added a documentation index and moved the codebase guides to [Engineering](docs/engineering/README.md).
- Updated the architecture, dashboard API, configuration, contribution, and security guides to match the current implementation.

## [1.0.0](https://github.com/Surya-Hariharan/Stack-Parity/releases/tag/v1.0.0) (2026-12-01)

First stable release. StackParity combines local supply-chain scanning, approval-gated remediation, and a bundled localhost dashboard.

### Added

- One guided CLI workflow to scan a project, review proposed changes, validate approved fixes in a temporary Git worktree, and optionally open the saved results in the browser.
- Dependency discovery from supported manifests and lockfiles, dependency path tracing, OSV advisory matching, and CycloneDX SBOM export.
- Built-in checks for selected source, container, infrastructure, and CI risks, with evidence and remediation diffs where supported.
- Offline scanning with explicit advisory coverage, plus optional deeper online advisory and registry checks.
- A bundled dashboard for reviewing real scan records, dependency graphs, findings, approvals, and available exports.
- Non-interactive policy gates and SARIF exports for CI.
