"""StackParity CLI entry point (stackparity.cli:app)."""
from __future__ import annotations

import sys
from pathlib import Path

if __package__ in (None, ""):  # executed as a script from a source checkout
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import stackparity  # noqa: E402,F401  (puts the engine packages on sys.path)
from cli.main import app  # noqa: E402

if __name__ == "__main__":
    app()
