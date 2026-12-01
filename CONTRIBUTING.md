# Contributing to StackParity

Start with the [engineering guide](docs/engineering/README.md) to find the command, engine, or dashboard code behind a feature.

## Set up a development checkout

1. Install Python 3.11 or later, Git, and Node.js 22 with npm. CI uses Python 3.11 and 3.12.
2. Create and activate a virtual environment.
3. From the repository root, install the dashboard and Python development dependencies.

```bash
npm --prefix frontend ci --ignore-scripts
npm --prefix frontend run build
python -m pip install ".[dev]"
```

Reinstall from the checkout when you want the installed CLI to pick up source changes. The wheel relocates engine modules under `stackparity/_engine`, so use a regular local install for CLI verification.

## Verify a change

| Change | Check |
| --- | --- |
| Engine, CLI, or backend | `python -m pytest -q` |
| Dashboard | `npm --prefix frontend run build`, then `npm --prefix frontend run test:e2e` |
| Packaging or entry points | Build a fresh wheel and run the installed-wheel check below. |

The browser checks use the `stackparity` executable on PATH by default. Set `STACKPARITY_TEST_BIN` to test a specific installation and `STACKPARITY_TEST_BROWSER` to use a specific Chromium executable. Tests use a temporary application home. Set `STACKPARITY_HOME` to a scratch directory for manual integration tests.

```bash
python -m pip wheel --no-deps . -w dist
python scripts/verify_installed_wheel.py --wheel dist/stackparity-1.0.0-py3-none-any.whl --dashboard
```

Use the actual filename printed by the wheel build if the version differs. See the [release workflow](.github/workflows/release.yml) for the CI matrix.

## Follow the existing contracts

- Register new file formats, scanners, and integrations through the supported [extension points](docs/public/plugins.md).
- Derive shared counts and coverage in [the reporting view](src/reporting/view.py). Check the [API contract](docs/public/api-contracts.md) when changing fields used by both interfaces.
- Bump `SCANNER_VERSION` when a change affects cached analysis output.
- Use synthetic fixtures and keep credentials, private source, and generated scan state out of commits.
- Update the relevant guide and include verification results in your pull request.

Report security issues through the [private reporting process](SECURITY.md).
