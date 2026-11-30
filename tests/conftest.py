"""Every test uses a temporary application home and has no network access.

The network guard fails any test that tries to open a non-loopback connection or resolve a public host name, unless the
test is marked ``@pytest.mark.network`` (those run only with STACKPARITY_NETWORK_TESTS=1). The suite runs offline scans,
remediation and validation end to end, so this is the automated check that offline execution never reaches the network.
"""
import ipaddress
import os
import socket

import pytest


def pytest_configure(config):
    config.addinivalue_line("markers", "network: needs internet access; runs only with STACKPARITY_NETWORK_TESTS=1")
    config.addinivalue_line("markers", "own_network_guard: the test installs and asserts its own network checks (core.netpolicy)")


def pytest_collection_modifyitems(config, items):
    if os.environ.get("STACKPARITY_NETWORK_TESTS") == "1":
        return
    skip = pytest.mark.skip(reason="needs network access (set STACKPARITY_NETWORK_TESTS=1)")
    for item in items:
        if item.get_closest_marker("network"):
            item.add_marker(skip)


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


def _loopback(host) -> bool:
    if host is None:
        return True
    host = (host.decode() if isinstance(host, bytes) else str(host)).strip("[]").lower()
    if host in ("localhost", "", "testserver"):
        return True
    try:
        return ipaddress.ip_address(host.split("%")[0]).is_loopback
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def network_guard(request, monkeypatch):
    """Records and refuses every non-loopback connection attempt made by the test's own process."""
    if request.node.get_closest_marker("network") or request.node.get_closest_marker("own_network_guard"):
        yield []
        return
    attempts: list[str] = []
    real_connect, real_connect_ex = socket.socket.connect, socket.socket.connect_ex
    real_getaddrinfo, real_create = socket.getaddrinfo, socket.create_connection

    def host_of(addr):
        return addr[0] if isinstance(addr, tuple) and addr else None

    def refuse(host):
        attempts.append(str(host))
        raise ConnectionRefusedError(f"test network guard: connection to {host} refused")

    def connect(self, addr):
        if self.family in (socket.AF_INET, socket.AF_INET6) and not _loopback(host_of(addr)):
            refuse(host_of(addr))
        return real_connect(self, addr)

    def connect_ex(self, addr):
        if self.family in (socket.AF_INET, socket.AF_INET6) and not _loopback(host_of(addr)):
            refuse(host_of(addr))
        return real_connect_ex(self, addr)

    def getaddrinfo(host, *a, **kw):
        if not _loopback(host):
            refuse(host)
        return real_getaddrinfo(host, *a, **kw)

    def create_connection(addr, *a, **kw):
        if not _loopback(host_of(addr)):
            refuse(host_of(addr))
        return real_create(addr, *a, **kw)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket, "create_connection", create_connection)
    yield attempts
    assert not attempts, f"unexpected network access during the test: {sorted(set(attempts))}"
