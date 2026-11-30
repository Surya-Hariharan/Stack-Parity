# Security Model & Responsible AI

- **Static-First Scanning**: Core scans inspect files and dependency metadata. Sandbox build and test execution belongs to separately authorized remediation.
- **Credential Protection**: Subprocesses receive a scrubbed allow-listed environment (`scrubbed_env`) for Git and external scanner execution.
- **Offline & No-AI Modes**: `stackparity scan --offline --no-ai` selects the built-in inventory and skips live advisory matching, remote rules and optional AI.
- **Evidence Grounding Gate**: When optional LLM reasoning is enabled (`LLM_API_KEY`), AI outputs must cite real `evidence_id` records and cannot downgrade findings below what deterministic evidence supports. Repository content is treated as untrusted input.
- **Plugins**: Only packages installed in your own Python environment are loaded, never code from a scanned repository.
- **Honest Coverage**: Skipped or failed analysis is reported as not assessed or partial.
- **Localhost-Only Dashboard**: `stackparity dashboard` binds strictly to `127.0.0.1` and is never exposed to public network interfaces by default.
