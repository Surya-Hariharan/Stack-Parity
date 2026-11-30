"""StackParity CLI entry point (stackparity.cli:app)."""
from __future__ import annotations

import sys
from pathlib import Path

_PKG_PARENT = str(Path(__file__).resolve().parent.parent)
if _PKG_PARENT not in sys.path:
    sys.path.insert(0, _PKG_PARENT)

from cli.main import app  # noqa: E402, F401

if __name__ == "__main__":
    app()
