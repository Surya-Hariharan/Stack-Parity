"""StackParity — CLI-first, local-first software supply-chain security platform."""
from __future__ import annotations

import sys
from pathlib import Path

__version__ = "0.1.0rc1"  # single source of truth: pyproject.toml reads it ([tool.hatch.version])
__app_name__ = "StackParity"

# Installed wheels ship the engine packages under stackparity/_engine (so they cannot shadow the host environment's modules);
# a source checkout keeps them next to this package under src/.
_ENGINE = Path(__file__).resolve().parent / "_engine"
_SRC = Path(__file__).resolve().parent.parent
for _path in (_ENGINE, _SRC):
    if (_path / "core").is_dir() and str(_path) not in sys.path:
        sys.path.insert(0, str(_path))
        break
