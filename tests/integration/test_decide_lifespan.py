"""The server lifespan starts and stops the human-only decision socket (#183)."""

from __future__ import annotations

import inspect
import logging
import os
import socket
import stat
import tomllib
from importlib import resources
from pathlib import Path

import pytest

from shell_runner import decide_server
from shell_runner import server as srv


def test_tests_never_bind_the_real_socket() -> None:
    assert os.environ["SHELL_RUNNER_DECIDE_SOCKET"] == "off"


async def test_start_decision_socket_binds_and_stops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "run" / "decide.sock"
    monkeypatch.setenv("SHELL_RUNNER_DECIDE_SOCKET", str(path))
    handle = await srv._start_decision_socket(srv.app)
    assert handle is not None
    try:
        st = os.lstat(path)
        assert stat.S_ISSOCK(st.st_mode)
        assert stat.S_IMODE(st.st_mode) == 0o600
        assert stat.S_IMODE(os.lstat(path.parent).st_mode) == 0o700
        assert srv.app.state.decide_server is handle
    finally:
        await decide_server.stop(handle)
    assert not path.exists()


async def test_socket_off_logs_and_returns_none(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING, logger="shell_runner.server")
    assert await srv._start_decision_socket(srv.app) is None
    assert "decision socket disabled" in caplog.text


async def test_socket_in_use_is_not_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    d = tmp_path / "run"
    d.mkdir(mode=0o700)
    path = d / "decide.sock"
    live = socket.socket(socket.AF_UNIX)
    live.bind(str(path))
    live.listen(1)
    monkeypatch.setenv("SHELL_RUNNER_DECIDE_SOCKET", str(path))
    caplog.set_level(logging.ERROR, logger="shell_runner.server")
    try:
        assert await srv._start_decision_socket(srv.app) is None
        assert "in use by another server" in caplog.text
        assert path.exists()  # another server's socket is never removed
    finally:
        live.close()


@pytest.mark.parametrize(
    ("var", "value"),
    [("SHELL_RUNNER_DECIDE_UNITS", "x.service=primary"), ("SHELL_RUNNER_DECIDE_SOCKET", "rel")],
)
async def test_bad_config_refuses_socket(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    var: str,
    value: str,
) -> None:
    path = tmp_path / "run" / "decide.sock"
    monkeypatch.setenv("SHELL_RUNNER_DECIDE_SOCKET", str(path))
    monkeypatch.setenv(var, value)
    caplog.set_level(logging.ERROR, logger="shell_runner.server")
    assert await srv._start_decision_socket(srv.app) is None
    assert not path.exists()
    assert "decision socket not started" in caplog.text


def test_lifespan_starts_socket_and_stops_it_before_closing_the_db() -> None:
    src = inspect.getsource(srv._lifespan)
    start = src.index("_start_decision_socket(application)")
    stop = src.index("decide_server.stop(decide_handle)")
    assert start < src.index("yield") < stop < src.index("db.close()")


def test_restart_registry_smoke_env_isolates_decide_socket() -> None:
    raw = resources.files("shell_runner.data").joinpath("restart_registry.toml").read_text()
    smoke_env = tomllib.loads(raw)["servers"]["shell-runner"]["smoke_env"]
    assert smoke_env["SHELL_RUNNER_DECIDE_SOCKET"] == "{tmpdir}/decide.sock"
