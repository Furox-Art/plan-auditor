"""Windows PID adapters for audit_check/traffic/agents; pure-protocol tests.

The helpers are only reachable on Windows in production (``os.kill(pid, 0)``
is ``CTRL_C_EVENT`` there), so on POSIX CI they are exercised through a fake
``ctypes.WinDLL`` kernel32, mirroring the daemon adapter tests.
"""

from __future__ import annotations

import ctypes
from types import SimpleNamespace

import pytest

from scripts import audit_check
from scripts import traffic as traffic_core
from supervisor import agents

PROBE_MODULES = [
    pytest.param(audit_check, id="audit_check"),
    pytest.param(traffic_core, id="traffic"),
    pytest.param(agents, id="agents"),
]

PROBE_FUNCS = [
    pytest.param(audit_check, "_pid_is_alive", id="audit_check"),
    pytest.param(traffic_core, "pid_is_alive", id="traffic"),
    pytest.param(agents, "_pid_alive", id="agents"),
]


class ApiFunction:
    def __init__(self, callback):
        self.callback = callback
        self.argtypes = None
        self.restype = None

    def __call__(self, *args):
        return self.callback(*args)


@pytest.mark.parametrize("module", PROBE_MODULES)
@pytest.mark.parametrize(
    ("handle", "query_ok", "status_code", "expected"),
    [
        (0, True, 259, False),
        (42, False, 259, False),
        (42, True, 0, False),
        (42, True, 259, True),
    ],
)
def test_windows_pid_probe_handle_query_and_exit_status_checks(
    module, monkeypatch, handle, query_ok, status_code, expected
):
    closed = []
    opened = []

    def open_process(permissions, inherit, pid):
        opened.append((permissions, inherit, pid))
        return handle

    def exit_code_query(h, pointer):
        if query_ok:
            pointer._obj.value = status_code
        return query_ok

    fake = SimpleNamespace(
        OpenProcess=ApiFunction(open_process),
        GetExitCodeProcess=ApiFunction(exit_code_query),
        CloseHandle=ApiFunction(lambda h: closed.append(h) or True),
    )
    monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_k: fake, raising=False)
    assert module._windows_pid_alive(12345) is expected
    assert opened == [(0x1000, False, 12345)]
    assert closed == ([42] if handle else [])


@pytest.mark.parametrize("module", PROBE_MODULES)
def test_windows_pid_probe_missing_native_api_is_not_live(module, monkeypatch):
    def missing(*a, **kw):
        raise OSError("Windows kernel API unavailable")

    monkeypatch.setattr(ctypes, "WinDLL", missing, raising=False)
    assert module._windows_pid_alive(12345) is False


@pytest.mark.parametrize(("module", "probe_name"), PROBE_FUNCS)
def test_pid_probe_routes_through_windows_dispatch(module, monkeypatch, probe_name):
    monkeypatch.setattr(module.os, "name", "nt")
    calls = []
    monkeypatch.setattr(
        module, "_windows_pid_alive", lambda pid: calls.append(pid) or True
    )
    assert getattr(module, probe_name)(999) is True
    assert calls == [999]
