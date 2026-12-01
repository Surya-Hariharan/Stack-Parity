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
    from cli.main import app

    app()

if __name__ == "__main__":
    main()
