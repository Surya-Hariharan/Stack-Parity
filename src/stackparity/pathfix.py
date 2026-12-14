"""Make the ``stackparity`` command reachable when pip installed it into a directory that is not on PATH.

pip cannot change PATH during installation, so after ``pip install --user`` the script directory (on Windows
``%APPDATA%\\Python\\PythonXY\\Scripts``) is often missing from it. ``python -m stackparity ensure-path`` fixes that for
the current user. It only appends one directory to the user-level PATH, never touches the system PATH, and does nothing
when the directory is already listed. Standard library only, so it works even if the rest of the install is broken.
"""
from __future__ import annotations

import os
import sys
import sysconfig
from pathlib import Path

_MARKER = "# added by stackparity ensure-path"


def _norm(path: str) -> str:
    return os.path.normcase(os.path.normpath(os.path.expandvars(path.strip().strip('"'))))


def scripts_dir() -> Path:
    """Directory holding the installed ``stackparity`` launcher for this interpreter."""
    exe = "stackparity.exe" if os.name == "nt" else "stackparity"
    candidates = [sysconfig.get_path("scripts")]
    try:
        candidates.append(sysconfig.get_path("scripts", sysconfig.get_preferred_scheme("user")))
    except (AttributeError, KeyError):  # Python < 3.10 or unknown scheme
        pass
    existing = [Path(c) for c in candidates if c]
    for directory in existing:
        if (directory / exe).exists():
            return directory
    return existing[-1]


def on_path(directory: Path, path_value: str | None = None) -> bool:
    value = os.environ.get("PATH", "") if path_value is None else path_value
    target = _norm(str(directory))
    return any(part and _norm(part) == target for part in value.split(os.pathsep))


def _windows_add(directory: Path) -> bool:
    import winreg

    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
        try:
            current, kind = winreg.QueryValueEx(key, "Path")
        except FileNotFoundError:
            current, kind = "", winreg.REG_EXPAND_SZ
        if on_path(directory, current):
            return False
        new = f"{current.rstrip(os.pathsep)}{os.pathsep}{directory}" if current else str(directory)
        winreg.SetValueEx(key, "Path", 0, kind if kind in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) else winreg.REG_EXPAND_SZ, new)
    try:  # tell running programs (Explorer, new terminals) that the environment changed
        import ctypes

        ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, 5000, ctypes.byref(ctypes.c_ulong()))
    except Exception:  # noqa: BLE001 - best effort; a new terminal picks the change up anyway
        pass
    return True


def _profile_file() -> Path:
    shell = os.path.basename(os.environ.get("SHELL", ""))
    home = Path.home()
    if shell == "zsh":
        return home / ".zshrc"
    if shell == "bash":
        return home / (".bash_profile" if sys.platform == "darwin" else ".bashrc")
    return home / ".profile"


def _posix_add(directory: Path) -> bool:
    profile = _profile_file()
    text = profile.read_text(encoding="utf-8") if profile.exists() else ""
    if str(directory) in text:
        return False
    with profile.open("a", encoding="utf-8") as handle:
        handle.write(f'\n{_MARKER}\nexport PATH="{directory}:$PATH"\n')
    return True


def ensure_path(dry_run: bool = False) -> int:
    directory = scripts_dir()
    if on_path(directory):
        print(f"OK: {directory} is already on PATH. If 'stackparity' is still not found, open a new terminal.")
        return 0
    if dry_run:
        print(f"{directory} is not on PATH. Run 'python -m stackparity ensure-path' to add it for your user account.")
        return 1
    try:
        changed = _windows_add(directory) if os.name == "nt" else _posix_add(directory)
    except OSError as exc:
        print(f"Could not update PATH automatically: {exc}\nAdd this directory to your PATH manually: {directory}", file=sys.stderr)
        return 2
    where = "your user PATH" if os.name == "nt" else str(_profile_file())
    if changed:
        print(f"Added {directory} to {where}.\nClose this terminal and open a new one, then run: stackparity --version")
    else:
        print(f"{directory} is already configured in {where}. Open a new terminal and run: stackparity --version")
    return 0
