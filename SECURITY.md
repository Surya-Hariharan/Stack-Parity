# Security Policy

The StackParity maintainers welcome reports of security vulnerabilities in the project. Please report suspected vulnerabilities privately so they can be investigated and, where appropriate, fixed before public disclosure.

## Supported versions

Security fixes are developed for the latest release. Older releases may not receive backported fixes; upgrade to the latest available release before reporting an issue when practical.

## Reporting a vulnerability

If GitHub private vulnerability reporting is enabled for this repository, use **Security → Report a vulnerability** to submit a private report. Do not disclose vulnerability details in a public issue, pull request, discussion, or commit.

If private reporting is unavailable, contact the repository maintainers through a private channel listed on the repository's GitHub profile. You can first ask for a private reporting channel without sharing exploit details.

Please include, where possible:

- The affected StackParity version, operating system, and Python version.
- The relevant command, configuration, or feature.
- A concise description of the security impact and conditions required to reproduce it.
- Minimal reproduction steps or a proof of concept that does not access another person's data or systems.
- Any relevant logs with secrets, personal information, and private repository content removed.

We will acknowledge reports as soon as practical, investigate their impact, and coordinate remediation and disclosure with the reporter. Please allow maintainers a reasonable opportunity to address a confirmed issue before making it public.

## Security considerations

StackParity scans repositories and scanner output as untrusted input. A scan is intended to analyze files and metadata; it does not run code from the scanned project. Optional scanners and installed plugins are separate executable components and run with the permissions of the StackParity process. Install only tools and plugins you trust.

Network access depends on the selected scan mode and integrations. Online advisory and registry checks may disclose package names and versions to those services. Optional AI analysis is disabled by default; enabling it can send relevant finding context to the configured model provider. Review the provider's data-handling terms before using AI with sensitive repositories. Use `--offline --no-ai` when you need to avoid those network integrations.

Remediation validation does not run project tests unless you explicitly request `--run-tests`. When requested, tests run in a Docker container with network access isolated by default. Applying validated changes to your checkout and publishing a pull request are separate actions that require explicit authorization; StackParity does not merge pull requests.

The optional dashboard binds to `127.0.0.1`. Do not expose it to an untrusted network. Treat the application home (by default `~/.stackparity`) and generated reports as sensitive: they can contain scan results and source excerpts. Protect them with appropriate local access controls, and do not include databases, credentials, or private source in public bug reports.

StackParity is an analysis aid, not a guarantee that a repository is free of vulnerabilities. Results depend on supported ecosystems, available data sources, and scan coverage. Review reported limitations and validate findings before making security decisions.
