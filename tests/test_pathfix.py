import os
import subprocess
import sys
from pathlib import Path

from stackparity import pathfix


def test_on_path_matches_normalized_entries(tmp_path):
    d = tmp_path / "Scripts"
    assert pathfix.on_path(d, os.pathsep.join(["/nope", str(d) + os.sep]))
    assert not pathfix.on_path(d, "/nope")
    assert not pathfix.on_path(d, "")


def test_ensure_path_dry_run_reports_without_changing(monkeypatch, capsys):
    monkeypatch.setattr(pathfix, "scripts_dir", lambda: Path("/definitely/not/on/path"))
    monkeypatch.setenv("PATH", "/usr/bin")
    assert pathfix.ensure_path(dry_run=True) == 1
    assert "not on PATH" in capsys.readouterr().out


def test_posix_add_is_idempotent(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("SHELL", "/bin/zsh")
    d = tmp_path / "bin"
    assert pathfix._posix_add(d) is True
    assert pathfix._posix_add(d) is False
    assert (tmp_path / ".zshrc").read_text().count(str(d)) == 1


def test_python_dash_m_entry_point():
    src = str(Path(pathfix.__file__).resolve().parent.parent)  # the subprocess must import the same copy as this test
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, [src, os.environ.get("PYTHONPATH", "")]))}
    out = subprocess.run([sys.executable, "-m", "stackparity", "--version"], capture_output=True, text=True, check=True, env=env).stdout
    assert out.startswith("stackparity ")
