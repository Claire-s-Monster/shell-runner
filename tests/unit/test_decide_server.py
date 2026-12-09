"""The decision unix-socket listener (#183)."""

from __future__ import annotations

import asyncio
import http.client
import json
import os
import signal
import socket
import stat
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from shell_runner import decide_server, peer_auth
from shell_runner.peer_auth import PeerVerdict

ACCEPTED = PeerVerdict("banner", "shell-runner-banner.service", 4242, None)


class _UnixConn(http.client.HTTPConnection):
    def __init__(self, path: str) -> None:
        super().__init__("decide", timeout=5)
        self._path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect(self._path)
        self.sock = sock


def _requests(path: str, calls: list[tuple[str, str]]) -> list[tuple[int, bytes]]:
    conn = _UnixConn(path)
    out = []
    try:
        for method, url in calls:
            conn.request(method, url, body=b"{}", headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            out.append((resp.status, resp.read()))
    finally:
        conn.close()
    return out


async def _echo_app(scope: Any, receive: Any, send: Any) -> None:
    """Stand-in for the FastAPI app: echoes the verdict it received."""
    verdict = scope.get("extensions", {}).get(peer_auth.PEER_SCOPE_KEY)
    body = json.dumps(
        {
            "approver": getattr(verdict, "approver", None),
            "confirmed": getattr(verdict, "main_pid_confirmed", None),
            "reason": getattr(verdict, "reason", None),
            "path": scope["path"],
        }
    ).encode()
    while (await receive()).get("more_body"):
        pass
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": body})


# --- bind_socket --------------------------------------------------------------------------


def test_bind_socket_modes(tmp_path: Path) -> None:
    path = tmp_path / "run" / "decide.sock"
    sock = decide_server.bind_socket(path)
    try:
        assert stat.S_IMODE(os.lstat(path.parent).st_mode) == 0o700
        st = os.lstat(path)
        assert stat.S_ISSOCK(st.st_mode)
        assert stat.S_IMODE(st.st_mode) == 0o600
    finally:
        sock.close()


def test_bind_socket_refuses_group_accessible_dir(tmp_path: Path) -> None:
    d = tmp_path / "run"
    d.mkdir(mode=0o700)
    d.chmod(0o750)
    with pytest.raises(decide_server.DecideSocketError, match="group/other"):
        decide_server.bind_socket(d / "decide.sock")


def test_bind_socket_refuses_foreign_owner_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    d = tmp_path / "run"
    d.mkdir(mode=0o700)
    real = os.getuid()
    monkeypatch.setattr(decide_server.os, "getuid", lambda: real + 1)
    with pytest.raises(decide_server.DecideSocketError, match="not owned"):
        decide_server.bind_socket(d / "decide.sock")


def test_bind_socket_refuses_symlinked_dir(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(decide_server.DecideSocketError, match="not a directory"):
        decide_server.bind_socket(link / "decide.sock")


def test_bind_socket_refuses_regular_file_at_path(tmp_path: Path) -> None:
    d = tmp_path / "run"
    d.mkdir(mode=0o700)
    (d / "decide.sock").write_text("x")
    with pytest.raises(decide_server.DecideSocketError, match="not a socket"):
        decide_server.bind_socket(d / "decide.sock")


def test_bind_socket_replaces_stale_socket(tmp_path: Path) -> None:
    d = tmp_path / "run"
    d.mkdir(mode=0o700)
    path = d / "decide.sock"
    stale = socket.socket(socket.AF_UNIX)
    stale.bind(str(path))
    stale.close()  # the file stays, nobody listens
    sock = decide_server.bind_socket(path)
    sock.close()


def test_bind_socket_refuses_live_socket(tmp_path: Path) -> None:
    d = tmp_path / "run"
    d.mkdir(mode=0o700)
    path = d / "decide.sock"
    live = socket.socket(socket.AF_UNIX)
    live.bind(str(path))
    live.listen(1)
    try:
        with pytest.raises(decide_server.DecideSocketError, match="in use"):
            decide_server.bind_socket(path)
        assert path.exists()
    finally:
        live.close()


# --- decision_app ---------------------------------------------------------------------------


async def _body() -> dict:
    return {"type": "http.request", "body": b"", "more_body": False}


async def _no_body() -> dict:
    raise AssertionError("the request body must not be read for an unauthorized request")


async def _call(app: Any, scope: dict, receive: Any = _body) -> tuple[int, bytes]:
    sent: list[dict] = []

    async def send(message: dict) -> None:
        sent.append(message)

    await app(scope, receive, send)
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return status, body


@pytest.mark.parametrize(
    ("method", "path"),
    [("POST", "/execute"), ("POST", "/mcp"), ("GET", "/approve_pending"), ("POST", "/pending")],
)
async def test_decision_app_404s_non_decision_routes(method: str, path: str) -> None:
    async def main(_s: Any, _r: Any, _send: Any) -> None:
        raise AssertionError("must not reach the main app")

    scope = {"type": "http", "method": method, "path": path, "extensions": {}}
    status, _ = await _call(decide_server.decision_app(main), scope)
    assert status == 404


@pytest.mark.real_peer_auth
async def test_decision_app_confirms_main_pid(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[PeerVerdict] = []

    async def confirm(v: PeerVerdict, **_kw: Any) -> PeerVerdict:
        seen.append(v)
        return replace(v, main_pid_confirmed=True)

    monkeypatch.setattr(peer_auth, "confirm_main_pid", confirm)
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/approve_pending",
        "extensions": {peer_auth.PEER_SCOPE_KEY: ACCEPTED},
    }
    status, body = await _call(decide_server.decision_app(_echo_app), scope)
    assert status == 200
    assert seen == [ACCEPTED]
    assert json.loads(body)["confirmed"] is True


@pytest.mark.real_peer_auth
async def test_decision_app_passes_rejections_without_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def confirm(_v: PeerVerdict, **_kw: Any) -> PeerVerdict:
        raise AssertionError("no MainPID lookup for a rejected peer")

    monkeypatch.setattr(peer_auth, "confirm_main_pid", confirm)
    rejected = PeerVerdict(None, None, 1, "peer uid mismatch")
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/deny_bans/revoke",
        "extensions": {peer_auth.PEER_SCOPE_KEY: rejected},
    }

    async def main(_s: Any, _r: Any, _send: Any) -> None:
        raise AssertionError("a rejected peer must not reach the main app (no body parsing)")

    status, body = await _call(decide_server.decision_app(main), scope, _no_body)
    assert status == 403
    assert json.loads(body)["detail"] == "human-only: peer uid mismatch"


@pytest.mark.real_peer_auth
async def test_decision_app_403s_a_peer_that_fails_the_main_pid_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def confirm(v: PeerVerdict, **_kw: Any) -> PeerVerdict:
        return PeerVerdict(None, None, v.pid, "peer is not the main process of x.service")

    monkeypatch.setattr(peer_auth, "confirm_main_pid", confirm)

    async def main(_s: Any, _r: Any, _send: Any) -> None:
        raise AssertionError("must not reach the main app")

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/approve_pending",
        "extensions": {peer_auth.PEER_SCOPE_KEY: ACCEPTED},
    }
    status, _ = await _call(decide_server.decision_app(main), scope, _no_body)
    assert status == 403


@pytest.mark.real_peer_auth
async def test_decision_app_403s_a_connection_without_a_verdict() -> None:
    async def main(_s: Any, _r: Any, _send: Any) -> None:
        raise AssertionError("must not reach the main app")

    scope = {"type": "http", "method": "POST", "path": "/approve_pending", "extensions": {}}
    status, body = await _call(decide_server.decision_app(main), scope, _no_body)
    assert status == 403
    assert json.loads(body)["detail"] == peer_auth.HUMAN_ONLY_DETAIL


def test_failed_bind_does_not_unlink_a_listener_it_did_not_bind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Startup race: another server binds between our lstat and our bind()."""
    import errno

    d = tmp_path / "run"
    d.mkdir(mode=0o700)
    path = d / "decide.sock"
    other = socket.socket(socket.AF_UNIX)

    class RacingSocket(socket.socket):
        def bind(self, address: Any) -> None:
            other.bind(str(address))
            other.listen(1)
            raise OSError(errno.EADDRINUSE, "in use")

    monkeypatch.setattr(decide_server.socket, "socket", RacingSocket)
    try:
        with pytest.raises(OSError, match="in use"):
            decide_server.bind_socket(path)
        assert path.exists()  # the other server's socket survives
    finally:
        other.close()


# --- real uvicorn on a unix socket (the uvicorn-internals tripwire) --------------------------


@pytest.fixture
def fake_peer(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    calls: list[int] = []

    def identify(_sock: Any, **_kw: Any) -> PeerVerdict:
        calls.append(1)
        return ACCEPTED

    async def confirm(v: PeerVerdict, **_kw: Any) -> PeerVerdict:
        return replace(v, main_pid_confirmed=True)

    monkeypatch.setattr(peer_auth, "identify", identify)
    monkeypatch.setattr(peer_auth, "confirm_main_pid", confirm)
    return calls


@pytest.mark.real_peer_auth
async def test_real_uvicorn_uds_roundtrip(tmp_path: Path, fake_peer: list[int]) -> None:
    path = tmp_path / "run" / "decide.sock"
    before = signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)
    handle = await decide_server.start(_echo_app, path)
    try:
        assert stat.S_IMODE(os.lstat(path).st_mode) == 0o600
        ((status, body),) = await asyncio.to_thread(
            _requests, str(path), [("POST", "/approve_pending")]
        )
        assert status == 200
        data = json.loads(body)
        assert data == {
            "approver": "banner",
            "confirmed": True,
            "reason": None,
            "path": "/approve_pending",
        }
        ((status, _),) = await asyncio.to_thread(_requests, str(path), [("POST", "/execute")])
        assert status == 404
    finally:
        await decide_server.stop(handle)
    assert not path.exists()
    assert (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)) == before


async def test_cancellation_during_startup_leaves_no_listener_or_socket(tmp_path: Path) -> None:
    path = tmp_path / "run" / "decide.sock"
    starting = asyncio.create_task(decide_server.start(_echo_app, path))
    await asyncio.sleep(0)  # bound, serving task created, polling for `started`
    assert path.exists()
    starting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await starting
    assert not path.exists()
    leftovers = [
        t for t in asyncio.all_tasks() if t.get_name() == "decision-socket" and not t.done()
    ]
    assert leftovers == []


@pytest.mark.real_peer_auth
async def test_identify_runs_once_per_connection(tmp_path: Path, fake_peer: list[int]) -> None:
    path = tmp_path / "run" / "decide.sock"
    handle = await decide_server.start(_echo_app, path)
    try:
        results = await asyncio.to_thread(
            _requests, str(path), [("POST", "/approve_pending"), ("POST", "/extra_path_dirs")]
        )
        assert [s for s, _ in results] == [200, 200]
        assert len(fake_peer) == 1
    finally:
        await decide_server.stop(handle)


@pytest.mark.real_peer_auth
async def test_real_identify_rejects_this_test_process(tmp_path: Path) -> None:
    """Unpatched: pytest is not in an allowlisted unit, so the verdict is a rejection."""
    path = tmp_path / "run" / "decide.sock"
    handle = await decide_server.start(_echo_app, path)
    try:
        ((status, body),) = await asyncio.to_thread(
            _requests, str(path), [("POST", "/approve_pending")]
        )
        assert status == 403
        # the real SO_PEERCRED / SO_PEERPIDFD / cgroup path ran through the transport socket
        assert "not a decision surface" in json.loads(body)["detail"]
    finally:
        await decide_server.stop(handle)


async def test_stop_keeps_a_replaced_socket_file(tmp_path: Path, fake_peer: list[int]) -> None:
    path = tmp_path / "run" / "decide.sock"
    handle = await decide_server.start(_echo_app, path)
    path.unlink()
    other = socket.socket(socket.AF_UNIX)
    other.bind(str(path))
    try:
        await decide_server.stop(handle)
        assert path.exists()  # not ours any more: left alone
    finally:
        other.close()
