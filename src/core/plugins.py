"""Plugin discovery through the ``stackparity.plugins`` entry-point group.

A plugin is an installed Python package exposing a zero-argument callable that registers its extensions:

    [project.entry-points."stackparity.plugins"]
    my_plugin = "my_package:register"

``register()`` may call ``ecosystems.registry.register``, ``sbom.lockfile_analyzer.register_parser``,
``non_cve.register_scanner`` and ``core.capabilities.register_tool``. Plugins come from the user's own Python
environment, never from the scanned repository. Set ``STACKPARITY_DISABLE_PLUGINS=1`` to load none.
"""
from __future__ import annotations

import os
import threading
from importlib import metadata
from typing import Any, Optional

GROUP = "stackparity.plugins"
_lock = threading.Lock()
_loaded: Optional[list[dict[str, Any]]] = None


def _entry_points():
    return metadata.entry_points(group=GROUP)


def load_plugins(reload: bool = False) -> list[dict[str, Any]]:
    """Load each plugin once per process; a broken plugin is reported, never raised."""
    global _loaded
    with _lock:
        if _loaded is not None and not reload:
            return list(_loaded)
        out: list[dict[str, Any]] = []
        if os.environ.get("STACKPARITY_DISABLE_PLUGINS", "").lower() not in ("1", "true", "yes"):
            for ep in _entry_points():
                try:
                    ep.load()()
                    out.append({"name": ep.name, "status": "loaded"})
                except Exception as exc:  # noqa: BLE001 - third-party code must not stop a scan
                    out.append({"name": ep.name, "status": "error", "error": f"{type(exc).__name__}: {str(exc)[:200]}"})
        _loaded = out
        return list(out)
