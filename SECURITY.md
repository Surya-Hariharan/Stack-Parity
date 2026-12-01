# StackParity security policy

Use [GitHub private vulnerability reporting](https://github.com/Surya-Hariharan/Stack-Parity/security/advisories/new) for security issues in StackParity. If the form is unavailable, ask a maintainer for a private contact channel before sharing details.

## Supported versions

Security fixes target the latest [published release](https://github.com/Surya-Hariharan/Stack-Parity/releases/latest). Update to that release before reporting when practical.

## What to include

- The StackParity version, operating system, and Python version.
- The command, feature, or setting involved.
- The conditions required to reproduce the issue and the expected impact.
- A minimal example using data and systems you control.
- Relevant logs with credentials, personal information, and private repository content removed.

Keep report details in the private thread. Maintainers will acknowledge the report as soon as practical, investigate it, and coordinate remediation and disclosure with you.

## Security model

| Area | How it works |
| --- | --- |
| Scanning | Core checks inspect project files and dependency metadata. Installed scanners and plugins run with the permissions of your StackParity process. |
| Network | Online advisory and registry checks may send package names and versions. Optional AI can send relevant finding context to the configured provider. Use `stackparity scan --offline --no-ai` to avoid those network integrations. |
| Remediation | Review and validation precede checkout changes. Project tests require an explicit option. The Docker dependency-install phase can use the network, and the test phase runs with networking disabled. Applying fixes and opening pull requests each require authorization. |
| Dashboard and artifacts | The dashboard binds to `127.0.0.1`. Protect the application directory and reports, which may contain findings, source excerpts, and patch contents. |
| Coverage | Use reported limitations and coverage to judge what a result supports. Check relevant findings against your own environment before making security decisions. |

See [Security and AI](docs/public/security-and-ai.md) for details on the analysis boundaries and [Configuration](docs/public/configuration.md) for storage and network settings.
