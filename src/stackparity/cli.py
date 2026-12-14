"""StackParity CLI entry point."""
from __future__ import annotations

import sys
from pathlib import Path

if __package__ in (None, ""):  # executed as a script from a source checkout
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import stackparity  # noqa: E402  (puts the engine packages on sys.path)


def __getattr__(name: str):
    if name == "app":
        from cli.main import app

        return app
    raise AttributeError(name)


def main() -> None:
    if sys.argv[1:] in (["--version"], ["-V"]):
        print(f"stackparity {stackparity.__version__}")
        return
    if sys.argv[1:2] == ["ensure-path"]:  # standard library only: must work even when PATH or the engine is broken
        from stackparity.pathfix import ensure_path

        raise SystemExit(ensure_path(dry_run="--dry-run" in sys.argv[2:]))
    from cli.main import app

    app(prog_name="stackparity")

if __name__ == "__main__":
    main()
