# Security Model & Responsible AI

- **Static-First Scanning**: Repository code is never executed, built, or installed during scanning. Symlinks are never followed and file reads are strictly confined to the repository root.
- **Credential Protection**: Subprocesses receive a scrubbed allow-listed environment (`scrubbed_env`) so API keys and tokens are never leaked to external tools or untrusted repositories.
- **Offline & No-AI Modes**: `stackparity scan --offline --no-ai` operates deterministically with zero external network or LLM calls.
- **Evidence Grounding Gate**: When optional LLM reasoning is enabled (`LLM_API_KEY`), AI outputs must cite real `evidence_id` records and cannot downgrade findings below what deterministic evidence supports. Repository content is treated as untrusted input.
- **Localhost-Only Dashboard**: `stackparity dashboard` binds strictly to `127.0.0.1` and is never exposed to public network interfaces by default.
