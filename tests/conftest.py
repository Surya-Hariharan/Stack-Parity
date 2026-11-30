"""Every test uses a temporary application home, so the suite never touches real scan history or artifacts."""
import pytest


@pytest.fixture(autouse=True)
def isolated_state(tmp_path_factory, monkeypatch):
    from config import settings
    home = tmp_path_factory.mktemp("stackparity-home")
    for name in ("STACKPARITY_DATA_DIR", "STACKPARITY_WORKSPACE_DIR", "SCANNER_DATA_DIR", "SCANNER_WORKSPACE_DIR",
                 "STACKPARITY_CONFIG", "SCANNER_CONFIG"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(settings, "APP_HOME", home)
    monkeypatch.setattr(settings, "_DEFAULT_BASE", home)
    return home
