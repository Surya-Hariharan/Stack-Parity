# CLI, packaging, and storage

The Python distribution contains the terminal interface, scan engine, localhost server, and compiled React assets. Users can install it into an isolated tool environment with Python 3.11 or later.

## CLI and dashboard startup

The [entry point](../../src/stackparity/cli.py) serves `--version` without loading the command tree. Other commands load the [Typer application](../../src/cli/main.py). The dashboard command starts the [Starlette server](../../src/stackparity/web_server.py), which serves the bundled frontend and exposes loopback-only APIs. The [legacy Streamlit dashboard](../../src/stackparity/dashboard_app.py) is available through the `legacy-dashboard` extra.

## Package and release flow

1. Build the React app from `frontend/`. The frontend build writes the assets to `src/stackparity/web_dist`.
2. Build wheel and source distribution through Hatchling as configured in [`pyproject.toml`](../../pyproject.toml). The wheel includes the engine under `stackparity/_engine`, the entry point, policy files, and the compiled dashboard. The source distribution carries the built assets needed for wheel builds.
3. Use [installed-wheel verification](../../scripts/verify_installed_wheel.py) to exercise the CLI and dashboard from outside the checkout. The [release workflow](../../.github/workflows/release.yml) also runs engine and Chromium checks and verifies installs across Windows, macOS, and Linux. Manual dispatch runs verification. A matching version tag can publish through the `pypi` environment with Trusted Publishing.

## Configuration and persistence

| Component | Responsibility |
| --- | --- |
| [Settings](../../src/config/settings.py) and [configuration loader](../../src/config/loader.py) | Resolve the application home, supported environment variables, application TOML settings, and defaults. See [Configuration](../public/configuration.md) for precedence. |
| [Database](../../src/storage/database.py) | Stores scans, normalized dependency graph records, and shared lifecycle data in SQLite. |
| [Cache](../../src/storage/cache.py) and [finding memory](../../src/storage/memory.py) | Cache network responses and retain finding history, approvals, and audit events. |
| [Pipeline](../../src/orchestration/pipeline.py) | Uses a separate SQLite checkpointer for pipeline execution. |
| [Local application](../../src/remediation/apply_local.py) | Stores checkout backup data under the application home. |

Set `STACKPARITY_HOME` to a temporary directory for verification. Treat scan data, exports, backups, and workspaces as sensitive. See [Security](../../SECURITY.md) for data-handling guidance.
