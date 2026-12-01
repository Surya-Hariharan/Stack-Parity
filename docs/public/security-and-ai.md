# Security and AI

StackParity uses local static analysis and deterministic evidence rules in the default workflow. Online lookups and optional model reasoning have separate controls.

## Choose a scan mode

| Mode | Network and data |
| --- | --- |
| Standard | Supported advisory and registry requests may include dependency names and versions. |
| Deep | Adds advisory and registry checks and forces a fresh scan. |
| Offline | Uses the built-in inventory and local checks. Skipped live advisory sources appear as **not assessed**. |
| AI enabled | Optional model reasoning can send relevant finding context to the selected provider. |

```bash
stackparity scan . --offline --no-ai
```

## Evidence and trust boundaries

The optional AI path checks responses against stored evidence identifiers and applies deterministic constraints to its conclusions. Repository content is treated as untrusted input. Review the configured provider's data-handling terms before enabling AI for sensitive repositories.

External scanners and trusted plugins run with local process permissions. Git and scanner execution paths use scrubbed environments where applicable. Project test execution belongs to separately authorized remediation.

The dashboard binds to `127.0.0.1`. Keep the application home and reports private. See the [security policy](../../SECURITY.md), [configuration guide](configuration.md), and [dashboard API protections](api-contracts.md).
