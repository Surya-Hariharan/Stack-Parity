"""Centralized execution and network policy shared by scanning, remediation, validation and publication.

A scan records the policy it ran under (``execution_policy`` in the stored result). Remediation and validation of that scan
inherit it: an offline scan is validated offline unless the user explicitly authorizes network access for that step
(``--online`` in the CLI, ``allow_network`` in the dashboard API). Every operation that could leave the machine names its
category and asks the active policy first:

    advisory          OSV / NVD / CISA KEV / EPSS queries
    registry          package-registry metadata (digests, typosquatting corroboration)
    resolution        dependency resolution against a registry (remediation planning)
    compatibility     registry metadata for a proposed version (deprecated, yanked, engines, peers)
    scanner           external scanners that may contact a service (Semgrep remote rules)
    scanner_update    scanner database or application updates (Trivy DB, Syft update check)
    ai                LLM providers
    telemetry         never allowed: StackParity sends no telemetry
    git_remote        git fetch / push / ls-remote against a remote
    pr_publish        GitHub CLI calls (authentication check, pull request creation)
    package_manager   package-manager subprocesses (lockfile regeneration, container dependency install)

Offline mode is enforced twice: callers check ``allows()`` before acting, and while an offline policy is active the process
refuses any socket connection that is not to a loopback address (``guard()``), so a missed check fails closed instead of
leaking a request. Subprocesses cannot be intercepted that way; they receive ``subprocess_env()``, which turns on each
package manager's offline switch, and are only started when the policy allows their category.
"""
from __future__ import annotations

import contextvars
import ipaddress
import os
import socket
import threading
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from typing import Iterator, Optional

OPERATIONS = ("advisory", "registry", "resolution", "compatibility", "scanner", "scanner_update", "ai", "telemetry",
              "git_remote", "pr_publish", "package_manager")
NEVER = frozenset({"telemetry"})


class NetworkDenied(PermissionError):
    """An operation needed network access that the active execution policy does not allow."""

    def __init__(self, operation: str, what: str = "", policy: Optional["ExecutionPolicy"] = None):
        self.operation = operation
        why = "StackParity never sends telemetry" if operation in NEVER else f"the execution policy is {(policy or current()).mode}"
        super().__init__(f"Network access for {operation}{f' ({what})' if what else ''} is not allowed: {why}.")


@dataclass(frozen=True)
class ExecutionPolicy:
    mode: str = "online"                      # online | offline
    origin: str = "default"                   # why: default | scan --offline | inherited from scan <id> | authorized by <actor>
    authorized: tuple[str, ...] = field(default_factory=tuple)   # categories explicitly authorized after an offline scan

    @property
    def offline(self) -> bool:
        return self.mode == "offline"

    def allows(self, operation: str) -> bool:
        if operation not in OPERATIONS:
            raise ValueError(f"Unknown network operation category: {operation}")
        if operation in NEVER:
            return False
        return not self.offline or operation in self.authorized

    def require(self, operation: str, what: str = "") -> None:
        if not self.allows(operation):
            raise NetworkDenied(operation, what, self)

    def authorize(self, operations: tuple[str, ...] | list[str], actor: str) -> "ExecutionPolicy":
        """A copy that additionally allows ``operations``: the explicit transition from offline to online for one step."""
        ops = tuple(sorted(set(self.authorized) | {o for o in operations if o not in NEVER}))
        for o in ops:
            if o not in OPERATIONS:
                raise ValueError(f"Unknown network operation category: {o}")
        return replace(self, authorized=ops, origin=f"{self.origin}; network authorized by {actor} for {', '.join(ops)}")

    def to_dict(self) -> dict:
        return {**asdict(self), "authorized": list(self.authorized),
                "denied": [o for o in OPERATIONS if not self.allows(o)], "recorded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}

    @classmethod
    def from_dict(cls, data: Optional[dict]) -> Optional["ExecutionPolicy"]:
        if not isinstance(data, dict) or data.get("mode") not in ("online", "offline"):
            return None
        return cls(mode=data["mode"], origin=str(data.get("origin") or "stored"), authorized=tuple(data.get("authorized") or ()))


ONLINE = ExecutionPolicy()


def for_scan(scan: dict) -> ExecutionPolicy:
    """The policy a stored scan ran under. Scans stored before policies were recorded are classified from their sources."""
    stored = ExecutionPolicy.from_dict(scan.get("execution_policy"))
    sid = (scan.get("repo") or {}).get("scan_id") or "?"
    if stored:
        return ExecutionPolicy(mode=stored.mode, origin=f"inherited from scan {sid} ({stored.origin})")
    osv = ((scan.get("source_status") or {}).get("OSV") or {}).get("state")
    if osv in ("offline", None):
        return ExecutionPolicy(mode="offline", origin=f"inherited from scan {sid} (advisories were not queried)")
    return ExecutionPolicy(mode="online", origin=f"inherited from scan {sid}")


# ---------------------------------------------------------------------------------------------------------------- active policy
_process_default = ONLINE
_active: contextvars.ContextVar[Optional[ExecutionPolicy]] = contextvars.ContextVar("stackparity_execution_policy", default=None)


_offline_active = 0          # number of offline policies currently in force anywhere in the process
_count_lock = threading.Lock()
_FAIL_CLOSED = ExecutionPolicy(mode="offline", origin="an offline operation is running in this process")


def current() -> ExecutionPolicy:
    """The policy of this context. A worker thread that did not inherit one is treated as offline while any offline policy
    is in force, so a thread pool that drops context variables fails closed instead of reaching the network."""
    pol = _active.get()
    if pol is not None:
        return pol
    return _FAIL_CLOSED if _offline_active else _process_default


def set_process_default(policy: ExecutionPolicy) -> None:
    global _process_default
    _process_default = policy


@contextmanager
def use(policy: ExecutionPolicy) -> Iterator[ExecutionPolicy]:
    """Make ``policy`` active for this context; while it is offline, non-loopback sockets are refused."""
    global _offline_active
    token = _active.set(policy)
    guard()
    if policy.offline:
        with _count_lock:
            _offline_active += 1
    try:
        yield policy
    finally:
        if policy.offline:
            with _count_lock:
                _offline_active -= 1
        _active.reset(token)


# ---------------------------------------------------------------------------------------------------------------- socket guard
_guard_lock = threading.Lock()
_guard_installed = False
_LOOPBACK_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost", ""}


def _is_loopback(host) -> bool:
    if host is None:
        return True
    if isinstance(host, bytes):
        host = host.decode("ascii", "ignore")
    host = str(host).strip("[]").lower()
    if host in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host.split("%")[0]).is_loopback
    except ValueError:
        return False


def _check(host, what: str) -> None:
    pol = current()
    if pol.offline and not _is_loopback(host):
        raise NetworkDenied("network", f"{what} {host}", pol)


def _installed() -> bool:
    return all(getattr(f, "_stackparity_guard", False)
               for f in (socket.socket.connect, socket.socket.connect_ex, socket.getaddrinfo, socket.create_connection))


def guard() -> None:
    """Install the process-wide socket checks consulted by every connection attempt (idempotent; re-installs itself if
    something replaced the socket functions since)."""
    global _guard_installed
    with _guard_lock:
        if _installed():
            return
        orig_connect, orig_connect_ex = socket.socket.connect, socket.socket.connect_ex
        orig_getaddrinfo, orig_create = socket.getaddrinfo, socket.create_connection

        def _addr_host(addr):
            return addr[0] if isinstance(addr, tuple) and addr else None if not isinstance(addr, (str, bytes)) else "localhost"

        def connect(self, address):
            if self.family in (socket.AF_INET, socket.AF_INET6):
                _check(_addr_host(address), "connection to")
            return orig_connect(self, address)

        def connect_ex(self, address):
            if self.family in (socket.AF_INET, socket.AF_INET6):
                _check(_addr_host(address), "connection to")
            return orig_connect_ex(self, address)

        def getaddrinfo(host, *a, **kw):
            _check(host, "name resolution of")
            return orig_getaddrinfo(host, *a, **kw)

        def create_connection(address, *a, **kw):
            _check(_addr_host(address), "connection to")
            return orig_create(address, *a, **kw)

        for f in (connect, connect_ex, getaddrinfo, create_connection):
            f._stackparity_guard = True
        socket.socket.connect, socket.socket.connect_ex = connect, connect_ex
        socket.getaddrinfo, socket.create_connection = getaddrinfo, create_connection
        _guard_installed = True


# ---------------------------------------------------------------------------------------------------------------- subprocesses
_OFFLINE_ENV = {
    "npm_config_offline": "true", "npm_config_prefer_offline": "true", "npm_config_audit": "false", "npm_config_fund": "false",
    "npm_config_update_notifier": "false",
    "PNPM_OFFLINE": "true", "pnpm_config_offline": "true",
    "YARN_ENABLE_NETWORK": "0", "YARN_ENABLE_OFFLINE_MODE": "1",
    "UV_OFFLINE": "1", "PIP_NO_INDEX": "1", "PIPENV_OFFLINE": "1", "POETRY_OFFLINE": "1",
    "GOPROXY": "off",
    "CARGO_NET_OFFLINE": "true", "COMPOSER_DISABLE_NETWORK": "1", "BUNDLE_FROZEN": "true",
}
_ALWAYS_ENV = {
    "SYFT_CHECK_FOR_APP_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false", "TRIVY_SKIP_DB_UPDATE": "true",
    "TRIVY_SKIP_JAVA_DB_UPDATE": "true", "TRIVY_SKIP_CHECK_UPDATE": "true", "SEMGREP_SEND_METRICS": "off",
    "DO_NOT_TRACK": "1", "NEXT_TELEMETRY_DISABLED": "1", "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "HOMEBREW_NO_ANALYTICS": "1",
    "npm_config_ignore_scripts": "true",
}


def subprocess_env(base: Optional[dict] = None, policy: Optional[ExecutionPolicy] = None, operation: str = "package_manager") -> dict:
    """Environment for a child process: telemetry and self-update checks off; each tool's offline switch on when not allowed."""
    pol = policy or current()
    env = dict(os.environ if base is None else base)
    env.update(_ALWAYS_ENV)
    if not pol.allows(operation):
        env.update(_OFFLINE_ENV)
    return env
