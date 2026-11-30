# Contributing

Use the full development workspace for backend changes. Keep the public Git allowlist intact. The engine, scan artifacts, local configuration, credentials and private test fixtures stay outside the public repository.

Build the React dashboard with `npm --prefix frontend ci` and `npm --prefix frontend run build`. Run `python -m pytest -q` in the full workspace. Set `STACKPARITY_HOME` to a temporary directory for integration tests. Build wheels after compiling the frontend and verify an installation from outside the checkout.

Use registered ecosystem patterns for discovery and report unsupported or partial evidence. Add support through the [plugin hooks](docs/public/plugins.md) rather than changing the orchestrator. Scanner plugins return findings, limitations and execution metadata.

Derived figures belong in `src/reporting/view.py`, not in a client. Bump `SCANNER_VERSION` when analysis output changes. Add a regression test when changing a result contract shared by the CLI and dashboard. Tests use a temporary application home (`tests/conftest.py`).
