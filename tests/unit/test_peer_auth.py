"""Peer authentication of the human-only decision socket (#183)."""

from __future__ import annotations

import ast
import errno
import os
import socket
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from shell_runner import peer_auth
from shell_runner.peer_auth import PeerVerdict

UID = os.getuid()
BANNER_CG = (
    f"0::/user.slice/user-{UID}.slice/user@{UID}.service/app.slice/shell-runner-banner.service\n"
)
UI_CG = f"0::/user.slice/user-{UID}.slice/user@{UID}.service/app.slice/shell-runner-ui.service\n"


# --- allowlist ------------------------------------------------------------------------


def test_default_allowlist() -> None:
    assert peer_auth.allowed_units({}) == {
        "shell-runner-banner.service": "banner",
        "shell-runner-ui.service": "ui",
    }


def test_env_allowlist_pairs_and_bare_names() -> None:
    env = {"SHELL_RUNNER_DECIDE_UNITS": "a.service=alpha, shell-runner-kiosk.service"}
    assert peer_auth.allowed_units(env) == {
        "a.service": "alpha",
        "shell-runner-kiosk.service": "kiosk",
    }


@pytest.mark.parametrize(
    "raw",
    [
        "x.service=primary",
        "x.service=primary-session-1",
        "x.scope=x",
        "x.service=Bad Id",
        "../x.service=x",
        ",",
    ],
)
def test_env_allowlist_rejects(raw: str) -> None:
    with pytest.raises(ValueError, match="SHELL_RUNNER_DECIDE_UNITS"):
        peer_auth.allowed_units({"SHELL_RUNNER_DECIDE_UNITS": raw})


def test_human_approver_ids_default_and_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SHELL_RUNNER_DECIDE_UNITS", raising=False)
    assert peer_auth.human_approver_ids() == {"banner", "ui"}
    monkeypatch.setenv("SHELL_RUNNER_DECIDE_UNITS", "k.service=kiosk")
    assert peer_auth.human_approver_ids() == {"banner", "ui", "kiosk"}
    monkeypatch.setenv("SHELL_RUNNER_DECIDE_UNITS", "bad")
    assert peer_auth.human_approver_ids() == {"banner", "ui"}


# --- cgroup parsing -------------------------------------------------------------------

UNITS = peer_auth.DEFAULT_UNITS


@pytest.mark.parametrize(
    ("text", "unit"),
    [
        (BANNER_CG, "shell-runner-banner.service"),
        (UI_CG, "shell-runner-ui.service"),
        ("1:name=systemd:/x\n" + BANNER_CG, "shell-runner-banner.service"),
    ],
)
def test_unit_from_cgroup_accepts(text: str, unit: str) -> None:
    assert peer_auth.unit_from_cgroup(text, UID, UNITS) == unit


@pytest.mark.parametrize(
    "text",
    [
        f"0::/user.slice/user-{UID}.slice/user@{UID}.service/app.slice/vte-spawn-1.scope\n",
        BANNER_CG.rstrip("\n") + "/sub\n",
        BANNER_CG.replace(f"user@{UID}.service", f"user@{UID + 1}.service"),
        "0::/system.slice/shell-runner-banner.service\n",
        "0::/shell-runner-banner.service\n",
        "12:pids:/user.slice/shell-runner-banner.service\n",
        "",
        BANNER_CG.rstrip("\n") + "-evil\n",
        f"0::/user.slice/user@{UID}.service\n",
    ],
)
def test_unit_from_cgroup_rejects(text: str) -> None:
    assert peer_auth.unit_from_cgroup(text, UID, UNITS) is None


# --- identify (real SO_PEERCRED of this process via a socketpair, /proc stubbed) --------


@pytest.fixture
def pair() -> Iterator[socket.socket]:
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        yield a
    finally:
        a.close()
        b.close()


def _proc(tmp_path: Path, text: str | None) -> Path:
    if text is not None:
        d = tmp_path / str(os.getpid())
        d.mkdir()
        (d / "cgroup").write_text(text)
    return tmp_path


def test_identify_accepts_banner_unit(pair: socket.socket, tmp_path: Path) -> None:
    v = peer_auth.identify(pair, proc_root=_proc(tmp_path, BANNER_CG))
    assert v.accepted
    assert v.approver == "banner"
    assert v.unit == "shell-runner-banner.service"
    assert v.pid == os.getpid()
    assert v.main_pid_confirmed is False


def test_identify_accepts_ui_unit(pair: socket.socket, tmp_path: Path) -> None:
    assert peer_auth.identify(pair, proc_root=_proc(tmp_path, UI_CG)).approver == "ui"


def test_identify_rejects_other_unit(pair: socket.socket, tmp_path: Path) -> None:
    text = f"0::/user.slice/user@{UID}.service/app.slice/vte-spawn-9.scope\n"
    v = peer_auth.identify(pair, proc_root=_proc(tmp_path, text))
    assert not v.accepted
    assert v.reason is not None
    assert "not a decision surface" in v.reason
    assert "vte-spawn-9.scope" in v.reason


def test_identify_rejects_uid_mismatch(pair: socket.socket, tmp_path: Path) -> None:
    # no cgroup file: the uid check comes first, so nothing is read
    v = peer_auth.identify(pair, proc_root=_proc(tmp_path, None), own_uid=UID + 1)
    assert not v.accepted
    assert v.reason == "peer uid mismatch"


def test_identify_rejects_unreadable_cgroup(pair: socket.socket, tmp_path: Path) -> None:
    v = peer_auth.identify(pair, proc_root=_proc(tmp_path, None))
    assert not v.accepted
    assert v.reason == "cannot read the peer's cgroup"


def test_identify_rejects_bad_allowlist(
    pair: socket.socket, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHELL_RUNNER_DECIDE_UNITS", "x.service=primary")
    v = peer_auth.identify(pair, proc_root=_proc(tmp_path, BANNER_CG))
    assert not v.accepted


def test_identify_custom_units(pair: socket.socket, tmp_path: Path) -> None:
    text = f"0::/user.slice/user@{UID}.service/app.slice/kiosk.service\n"
    v = peer_auth.identify(pair, proc_root=_proc(tmp_path, text), units={"kiosk.service": "kiosk"})
    assert v.approver == "kiosk"


def test_identify_rejects_when_pidfd_says_exited(
    pair: socket.socket, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(peer_auth, "_peer_pidfd", lambda _s: os.open("/dev/null", os.O_RDONLY))
    monkeypatch.setattr(peer_auth, "_pidfd_alive", lambda _fd: False)
    v = peer_auth.identify(pair, proc_root=_proc(tmp_path, BANNER_CG))
    assert not v.accepted
    assert v.reason == "the peer process exited"


def test_identify_keeps_the_pidfd_when_accepted_until_released(
    pair: socket.socket, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fd = os.open("/dev/null", os.O_RDONLY)
    monkeypatch.setattr(peer_auth, "_peer_pidfd", lambda _s: fd)
    monkeypatch.setattr(peer_auth, "_pidfd_alive", lambda _fd: True)
    v = peer_auth.identify(pair, proc_root=_proc(tmp_path, BANNER_CG))
    assert v.accepted
    assert v.pidfd is not None
    os.fstat(fd)  # still open: pinned for the whole connection
    peer_auth.release(v)
    with pytest.raises(OSError, match="Bad file descriptor"):
        os.fstat(fd)


def test_identify_closes_the_pidfd_when_rejected(
    pair: socket.socket, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fd = os.open("/dev/null", os.O_RDONLY)
    monkeypatch.setattr(peer_auth, "_peer_pidfd", lambda _s: fd)
    monkeypatch.setattr(peer_auth, "_pidfd_alive", lambda _fd: True)
    text = f"0::/user.slice/user@{UID}.service/app.slice/other.service\n"
    assert not peer_auth.identify(pair, proc_root=_proc(tmp_path, text)).accepted
    with pytest.raises(OSError, match="Bad file descriptor"):
        os.fstat(fd)


class _NoPidfdSock:
    def __init__(self, real: socket.socket) -> None:
        self.real = real

    def getsockopt(self, level: int, opt: int, size: int) -> bytes:
        if opt == peer_auth.SO_PEERPIDFD:
            raise OSError(errno.ENOPROTOOPT, "nope")
        return self.real.getsockopt(level, opt, size)


def test_identify_without_pidfd_support_fails_closed(pair: socket.socket, tmp_path: Path) -> None:
    v = peer_auth.identify(_NoPidfdSock(pair), proc_root=_proc(tmp_path, BANNER_CG))
    assert not v.accepted
    assert v.reason is not None
    assert "SO_PEERPIDFD" in v.reason


class _BrokenSock:
    def getsockopt(self, *_a: object) -> bytes:
        raise OSError(errno.EBADF, "bad")


def test_identify_rejects_unreadable_creds(tmp_path: Path) -> None:
    v = peer_auth.identify(_BrokenSock(), proc_root=tmp_path)
    assert not v.accepted
    assert v.pid is None


def test_real_pidfd_is_used_when_supported(pair: socket.socket) -> None:
    fd = peer_auth._peer_pidfd(pair)
    if fd is None:
        pytest.skip("kernel lacks SO_PEERPIDFD")
    try:
        assert peer_auth._pidfd_alive(fd)  # this very process
    finally:
        os.close(fd)


_CONNECT_AND_BLOCK = (
    "import socket, sys\n"
    "s = socket.socket(socket.AF_UNIX)\n"
    "s.connect(sys.argv[1])\n"
    "sys.stdin.read()\n"
)


def test_pidfd_alive_tracks_process_exit(tmp_path: Path) -> None:
    """A real peer pidfd of a child polls alive until the child exits."""
    import subprocess
    import sys

    path = str(tmp_path / "s.sock")
    server = socket.socket(socket.AF_UNIX)
    server.bind(path)
    server.listen(1)
    child = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", _CONNECT_AND_BLOCK, path], stdin=subprocess.PIPE
    )
    conn, _ = server.accept()
    try:
        fd = peer_auth._peer_pidfd(conn)
        if fd is None:
            child.communicate(b"")
            pytest.skip("kernel lacks SO_PEERPIDFD")
        try:
            assert peer_auth.peer_creds(conn)[0] == child.pid
            assert peer_auth._pidfd_alive(fd)
            child.communicate(b"")
            assert not peer_auth._pidfd_alive(fd)
        finally:
            os.close(fd)
    finally:
        conn.close()
        server.close()


# --- MainPID ----------------------------------------------------------------------------

ACCEPTED = PeerVerdict(
    approver="banner",
    unit="shell-runner-banner.service",
    pid=1234,
    reason=None,
    pidfd=peer_auth.PinnedPid(3),  # never polled for real: tests patch _pidfd_alive
)


async def test_confirm_main_pid_rejects_a_connection_closed_during_the_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """connection_lost() closes the pidfd while the lookup is suspended: the fd number may be
    reused, so the closed pin must report dead even if polling any fd would say alive."""
    monkeypatch.setattr(peer_auth, "_pidfd_alive", lambda _fd: True)
    verdict = replace(ACCEPTED, pidfd=peer_auth.PinnedPid(os.open("/dev/null", os.O_RDONLY)))

    async def show(_unit: str) -> int:
        peer_auth.release(verdict)  # the disconnect lands while the lookup is awaiting
        return 1234

    v = await peer_auth.confirm_main_pid(verdict, show=show)
    assert not v.accepted
    assert v.reason == "the peer process exited or cannot be pinned"


async def test_confirm_main_pid_rejects_when_the_peer_exited_during_the_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def show(_unit: str) -> int:
        return 1234

    monkeypatch.setattr(peer_auth, "_pidfd_alive", lambda _fd: False)
    v = await peer_auth.confirm_main_pid(ACCEPTED, show=show)
    assert not v.accepted
    assert v.reason == "the peer process exited or cannot be pinned"


async def test_confirm_main_pid_rejects_without_a_pidfd() -> None:
    async def show(_unit: str) -> int:
        return 1234

    unpinned = PeerVerdict("banner", "shell-runner-banner.service", 1234, None)
    assert not (await peer_auth.confirm_main_pid(unpinned, show=show)).accepted


# --- the client's check of the server -----------------------------------------------------


SERVER_ARGV = "uvicorn\0shell_runner.server:app\0--port\04111\0"


def _procs(tmp_path: Path, **procs: tuple[int, str]) -> Path:
    """A fake /proc: name -> (ppid, argv); the pid is the number after the name's last '_'."""
    for name, (ppid, argv) in procs.items():
        d = tmp_path / name.rsplit("_", 1)[1]
        d.mkdir(exist_ok=True)
        (d / "status").write_text(f"Name:\tx\nPPid:\t{ppid}\n")
        (d / "cmdline").write_bytes(argv.encode())
    return tmp_path


def test_verify_server_peer_accepts_the_server_as_the_units_main_process(
    pair: socket.socket, tmp_path: Path
) -> None:
    me = os.getpid()
    root = _procs(tmp_path, **{f"server_{me}": (1, SERVER_ARGV)})
    peer_auth.verify_server_peer(pair, proc_root=root, main_pid=lambda _u: me)


def test_verify_server_peer_accepts_the_server_child_of_a_wrapper(
    pair: socket.socket, tmp_path: Path
) -> None:
    me = os.getpid()
    # the real shape: pixi's own argv carries the app marker, uvicorn is a python console script
    pixi_argv = "pixi\0run\0--environment\0ci\0uvicorn\0shell_runner.server:app\0--port\04111\0"
    py_argv = "/env/bin/python3.14\0/env/bin/uvicorn\0shell_runner.server:app\0--port\04111\0"
    root = _procs(tmp_path, **{f"server_{me}": (4242, py_argv), "pixi_4242": (1, pixi_argv)})
    peer_auth.verify_server_peer(pair, proc_root=root, main_pid=lambda _u: 4242)
    # python -m uvicorn is the same server
    root = _procs(
        tmp_path,
        **{
            f"server_{me}": (4242, "python\0-m\0uvicorn\0shell_runner.server:app\0"),
            "pixi_4242": (1, pixi_argv),
        },
    )
    peer_auth.verify_server_peer(pair, proc_root=root, main_pid=lambda _u: 4242)


LIVE_DEV = "/home/memento/ClaudeCode/Servers/shell-runner/development"
LIVE_PIXI_ARGV = "\0".join(
    [
        "/home/memento/.pixi/bin/pixi",
        "run",
        "--manifest-path",
        f"{LIVE_DEV}/pyproject.toml",
        "--environment",
        "ci",
        "uvicorn",
        "shell_runner.server:app",
        "--host",
        "127.0.0.1",
        "--port",
        "4111",
    ]
)
LIVE_UVICORN_ARGV = "\0".join(
    [
        f"{LIVE_DEV}/.pixi/envs/ci/bin/python3.14",
        f"{LIVE_DEV}/.pixi/envs/ci/bin/uvicorn",
        "shell_runner.server:app",
        "--host",
        "127.0.0.1",
        "--port",
        "4111",
    ]
)


def test_the_live_pixi_main_pid_is_not_the_server_and_its_uvicorn_child_is(
    pair: socket.socket, tmp_path: Path
) -> None:
    """The exact argvs of the running daemon (MainPID 2870770 = pixi, child 2870823)."""
    me = os.getpid()
    root = _procs(
        tmp_path,
        **{f"uvicorn_{me}": (2870770, LIVE_UVICORN_ARGV), "pixi_2870770": (1, LIVE_PIXI_ARGV)},
    )
    assert not peer_auth._is_server(root, 2870770)
    assert peer_auth._is_server(root, me)
    peer_auth.verify_server_peer(pair, proc_root=root, main_pid=lambda _u: 2870770)


def test_a_wrapper_carrying_the_marker_is_not_the_server(
    pair: socket.socket, tmp_path: Path
) -> None:
    """MainPID = pixi (marker in its argv) must not count as 'the server'; an unrelated
    child that merely has the marker as an argument is not the server either."""
    me = os.getpid()
    pixi_argv = "pixi\0run\0uvicorn\0shell_runner.server:app\0"
    root = _procs(
        tmp_path,
        **{
            f"rogue_{me}": (4242, "python3\0evil.py\0shell_runner.server:app\0"),
            "pixi_4242": (1, pixi_argv),
        },
    )
    with pytest.raises(OSError, match="is not shell-runner.service"):
        peer_auth.verify_server_peer(pair, proc_root=root, main_pid=lambda _u: 4242)


def test_verify_server_peer_rejects_a_child_of_a_main_process_that_is_the_server(
    pair: socket.socket, tmp_path: Path
) -> None:
    """When the MainPID is itself uvicorn, its children are jobs, not the server."""
    me = os.getpid()
    root = _procs(tmp_path, **{f"job_{me}": (4242, SERVER_ARGV), "server_4242": (1, SERVER_ARGV)})
    with pytest.raises(OSError, match="is not shell-runner.service"):
        peer_auth.verify_server_peer(pair, proc_root=root, main_pid=lambda _u: 4242)


def test_verify_server_peer_rejects_a_child_that_is_not_the_server(
    pair: socket.socket, tmp_path: Path
) -> None:
    me = os.getpid()
    root = _procs(
        tmp_path, **{f"fake_{me}": (4242, "python3\0evil.py\0"), "pixi_4242": (1, "pixi\0")}
    )
    with pytest.raises(OSError, match="is not shell-runner.service"):
        peer_auth.verify_server_peer(pair, proc_root=root, main_pid=lambda _u: 4242)


def test_verify_server_peer_rejects_a_listener_that_is_not_the_daemon(
    pair: socket.socket, tmp_path: Path
) -> None:
    root = _procs(tmp_path, **{f"x_{os.getpid()}": (999, SERVER_ARGV)})
    with pytest.raises(OSError, match="is not shell-runner.service"):
        peer_auth.verify_server_peer(pair, proc_root=root, main_pid=lambda _u: 4242)


def test_verify_server_peer_rejects_a_listener_that_exited(
    pair: socket.socket, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    me = os.getpid()
    root = _procs(tmp_path, **{f"server_{me}": (1, SERVER_ARGV)})
    monkeypatch.setattr(peer_auth, "_pidfd_alive", lambda _fd: False)
    with pytest.raises(OSError, match="exited"):
        peer_auth.verify_server_peer(pair, proc_root=root, main_pid=lambda _u: me)


def test_verify_server_peer_fails_closed(pair: socket.socket, tmp_path: Path) -> None:
    def boom(_unit: str) -> int:
        raise RuntimeError("no systemd")

    with pytest.raises(OSError, match="cannot verify"):
        peer_auth.verify_server_peer(pair, proc_root=tmp_path, main_pid=boom)
    with pytest.raises(OSError):
        peer_auth.verify_server_peer(pair, proc_root=tmp_path, main_pid=lambda _u: 0)
    with pytest.raises(OSError, match="SO_PEERPIDFD"):
        peer_auth.verify_server_peer(_NoPidfdSock(pair), proc_root=tmp_path, main_pid=lambda _u: 5)


async def test_confirm_main_pid_match(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(peer_auth, "_pidfd_alive", lambda _fd: True)

    async def show(unit: str) -> int:
        assert unit == "shell-runner-banner.service"
        return 1234

    v = await peer_auth.confirm_main_pid(ACCEPTED, show=show)
    assert v.accepted
    assert v.main_pid_confirmed


@pytest.mark.parametrize("main_pid", [0, 1, 1235])
async def test_confirm_main_pid_mismatch(main_pid: int) -> None:
    async def show(_unit: str) -> int:
        return main_pid

    v = await peer_auth.confirm_main_pid(ACCEPTED, show=show)
    assert not v.accepted
    assert v.reason == "peer is not the main process of shell-runner-banner.service"


async def test_confirm_main_pid_lookup_error() -> None:
    async def show(_unit: str) -> int:
        raise OSError("no bus")

    v = await peer_auth.confirm_main_pid(ACCEPTED, show=show)
    assert not v.accepted
    assert v.reason == "cannot look up the unit's main process"


async def test_confirm_main_pid_leaves_rejections_alone() -> None:
    rejected = PeerVerdict(None, None, 5, "peer uid mismatch")

    async def show(_unit: str) -> int:
        raise AssertionError("must not be called")

    assert await peer_auth.confirm_main_pid(rejected, show=show) is rejected


async def test_systemctl_main_pid_rejects_bad_unit_name() -> None:
    with pytest.raises(ValueError, match="bad unit name"):
        await peer_auth.systemctl_main_pid("--evil")


# --- human_approver (the seam) ----------------------------------------------------------


def _scope(verdict: object) -> dict:
    return {"type": "http", "extensions": {peer_auth.PEER_SCOPE_KEY: verdict}}


@pytest.mark.real_peer_auth
def test_human_approver_rejects_scope_without_verdict() -> None:
    with pytest.raises(peer_auth.HumanOnlyError) as exc:
        peer_auth.human_approver({"type": "http"})
    assert exc.value.detail == peer_auth.HUMAN_ONLY_DETAIL
    assert exc.value.detail.startswith("human-only: decide in the desktop banner or web UI")


@pytest.mark.real_peer_auth
def test_human_approver_rejected_verdict_detail() -> None:
    with pytest.raises(peer_auth.HumanOnlyError) as exc:
        peer_auth.human_approver(_scope(PeerVerdict(None, None, 1, "peer uid mismatch")))
    assert exc.value.detail == "human-only: peer uid mismatch"


@pytest.mark.real_peer_auth
def test_human_approver_requires_main_pid_confirmation() -> None:
    with pytest.raises(peer_auth.HumanOnlyError):
        peer_auth.human_approver(_scope(ACCEPTED))


@pytest.mark.real_peer_auth
def test_human_approver_accepts_confirmed_verdict() -> None:
    confirmed = PeerVerdict("ui", "shell-runner-ui.service", 9, None, main_pid_confirmed=True)
    assert peer_auth.human_approver(_scope(confirmed)) == "ui"


@pytest.mark.real_peer_auth
@pytest.mark.parametrize("fake", [{"approver": "banner"}, "banner", None, 1])
def test_human_approver_ignores_non_verdict_objects(fake: object) -> None:
    with pytest.raises(peer_auth.HumanOnlyError):
        peer_auth.human_approver(_scope(fake))


def test_module_is_stdlib_only() -> None:
    tree = ast.parse(Path(peer_auth.__file__).read_text())
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            roots.add((node.module or "").split(".")[0])
    assert "shell_runner" not in roots
    assert not roots & {"fastapi", "starlette", "uvicorn", "pydantic", "httpx"}
