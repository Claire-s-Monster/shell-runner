"""The human-only decision socket: a second uvicorn listener on a unix socket (#183).

The TCP server (``uvicorn shell_runner.server:app``) starts this from its lifespan, in the
same process and event loop. It serves only POSTs to :data:`DECISION_PATHS`, forwarding them
to the main FastAPI app with the kernel-derived peer verdict in
``scope["extensions"][peer_auth.PEER_SCOPE_KEY]``; the routes take the approver from there
(``peer_auth.human_approver``), so on TCP they answer 403.

Peer credentials are not in the ASGI scope, so :class:`PeerH11Protocol` (an
``H11Protocol`` subclass, ``uvicorn.Config(http=...)``) identifies the peer in
``connection_made`` and wraps its per-connection ``self.app``. That attribute is uvicorn
internals (0.46.0: ``h11_impl.py`` sets it in ``__init__`` and reads it per request);
``tests/unit/test_decide_server.py::test_real_uvicorn_uds_roundtrip`` fails if an upgrade
changes it.
"""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import json
import logging
import os
import socket
import stat
from collections.abc import Awaitable, Callable, Iterator, MutableMapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol

from shell_runner import peer_auth

logger = logging.getLogger(__name__)

DECISION_PATHS = frozenset(
    {
        "/approve_pending",
        "/deny_bans/revoke",
        "/script_approvals/revoke",
        "/extra_path_dirs",
        "/extra_path_dirs/revoke",
    }
)
START_TIMEOUT_S = 5.0
STOP_TIMEOUT_S = 5.0
_BACKLOG = 64

Scope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


class DecideSocketError(RuntimeError):
    """The decision socket cannot be bound or started safely."""


def _with_verdict(inner: ASGIApp, verdict: peer_auth.PeerVerdict) -> ASGIApp:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            extensions = dict(scope.get("extensions") or {})
            extensions[peer_auth.PEER_SCOPE_KEY] = verdict
            scope = {**scope, "extensions": extensions}
        await inner(scope, receive, send)

    return app


class PeerH11Protocol(H11Protocol):
    """h11 protocol that pins the kernel's view of the peer to every request on the
    connection (identified once, when the connection is accepted)."""

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        verdict = peer_auth.identify(transport.get_extra_info("socket"))
        if not verdict.accepted:
            logger.warning("decision socket: rejected peer pid=%s: %s", verdict.pid, verdict.reason)
        self._peer_verdict: peer_auth.PeerVerdict | None = verdict
        self.app = _with_verdict(self.app, verdict)  # type: ignore[assignment,arg-type]

    def connection_lost(self, exc: Exception | None) -> None:
        verdict = getattr(self, "_peer_verdict", None)
        if verdict is not None:
            self._peer_verdict = None
            peer_auth.release(verdict)
        super().connection_lost(exc)


async def _plain(send: Send, status: int, body: bytes) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"text/plain; charset=utf-8")],
        }
    )
    await send({"type": "http.response.body", "body": body})


def decision_app(main_app: ASGIApp) -> ASGIApp:
    """Route only POSTs to DECISION_PATHS into the main app, after the MainPID check."""

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http":
            return
        if scope.get("method") != "POST" or scope.get("path") not in DECISION_PATHS:
            await _plain(send, 404, b"not a decision route\n")
            return
        extensions = dict(scope.get("extensions") or {})
        verdict = extensions.get(peer_auth.PEER_SCOPE_KEY)
        if isinstance(verdict, peer_auth.PeerVerdict) and verdict.accepted:
            confirmed = await peer_auth.confirm_main_pid(verdict)
            if not confirmed.accepted:
                logger.warning(
                    "decision socket: rejected peer pid=%s: %s", confirmed.pid, confirmed.reason
                )
            extensions[peer_auth.PEER_SCOPE_KEY] = confirmed
        try:
            peer_auth.human_approver({"extensions": extensions})
        except peer_auth.HumanOnlyError as exc:
            # Refuse before FastAPI reads or validates an unauthenticated body.
            body = json.dumps({"detail": exc.detail}).encode()
            await send(
                {
                    "type": "http.response.start",
                    "status": 403,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        await main_app({**scope, "extensions": extensions}, receive, send)

    return app


def _check_private_dir(directory: Path) -> None:
    st = os.lstat(directory)
    if not stat.S_ISDIR(st.st_mode):
        raise DecideSocketError(f"{directory} is not a directory")
    if st.st_uid != os.getuid():
        raise DecideSocketError(f"{directory} is not owned by the server's uid")
    if st.st_mode & 0o077:
        raise DecideSocketError(f"{directory} is accessible by group/other (need 0700)")


def _socket_in_use(path: Path) -> bool:
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    probe.settimeout(1.0)
    try:
        probe.connect(str(path))
    except (ConnectionRefusedError, FileNotFoundError):
        return False
    except OSError:
        return True  # cannot tell: never steal it
    finally:
        probe.close()
    return True


def bind_socket(path: Path) -> socket.socket:
    """A listening, non-blocking AF_UNIX socket at ``path`` (mode 0600) in a private dir.

    The dir is created 0700 if missing and must be a real dir owned by the server's uid
    with no group/other access. A stale socket is replaced; a live one (another server
    accepts on it) or a non-socket at the path raises DecideSocketError.
    """
    return _bind(path)[0]


@contextlib.contextmanager
def _path_lock(path: Path) -> Iterator[None]:
    """Serialize everything that creates or removes ``path`` among cooperating instances
    (startup probe/unlink/bind, inode capture and cleanup). A same-uid process that ignores
    the lock is outside what this protects (README, residual risk)."""
    lock_fd = os.open(f"{path}.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(lock_fd)  # closing releases the flock


def _bind(path: Path) -> tuple[socket.socket, tuple[int, int]]:
    """bind_socket plus the inode of the socket file it created, captured under the lock."""
    directory = path.parent
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    _check_private_dir(directory)
    with _path_lock(path):
        return _bind_locked(path)


def _bind_locked(path: Path) -> tuple[socket.socket, tuple[int, int]]:
    try:
        existing = os.lstat(path)
    except FileNotFoundError:
        existing = None
    if existing is not None:
        if not stat.S_ISSOCK(existing.st_mode):
            raise DecideSocketError(f"{path} exists and is not a socket")
        if _socket_in_use(path):
            raise DecideSocketError(f"decision socket {path} is in use by another server")
        path.unlink()
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    inode: tuple[int, int] | None = None
    try:
        sock.bind(str(path))
        st = os.lstat(path)
        inode = (st.st_dev, st.st_ino)
        os.chmod(path, 0o600)
        sock.listen(_BACKLOG)
        sock.setblocking(False)
    except BaseException:
        sock.close()
        if inode is not None:  # only remove what this attempt itself bound
            _unlink_if_ours(path, inode, locked=True)
        raise
    assert inode is not None  # noqa: S101 - bind() succeeded, so the inode was captured
    return sock, inode


class DecisionServer(uvicorn.Server):
    """The TCP server owns SIGINT/SIGTERM; this one never touches signal handlers."""

    @contextlib.contextmanager
    def capture_signals(self) -> Iterator[None]:
        yield


@dataclass
class DecisionHandle:
    server: DecisionServer
    task: asyncio.Task[None]
    path: Path
    inode: tuple[int, int]


def _unlink_if_ours(path: Path, inode: tuple[int, int], *, locked: bool = False) -> None:
    """Remove ``path`` if it is still the inode we bound; under the path lock (the caller
    already holds it when ``locked``)."""
    with contextlib.nullcontext() if locked else _path_lock(path):
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return
        if (st.st_dev, st.st_ino) == inode:
            with contextlib.suppress(FileNotFoundError):
                path.unlink()


async def start(main_app: ASGIApp, path: Path) -> DecisionHandle:
    """Bind ``path`` and serve the decision routes of ``main_app`` on it."""
    sock, inode = _bind(path)
    config = uvicorn.Config(
        decision_app(main_app),
        http=PeerH11Protocol,
        ws="none",
        lifespan="off",
        log_config=None,
        access_log=False,
        proxy_headers=False,
        server_header=False,
        timeout_graceful_shutdown=int(STOP_TIMEOUT_S),
    )
    server = DecisionServer(config)
    task = asyncio.create_task(server.serve(sockets=[sock]), name="decision-socket")
    loop = asyncio.get_running_loop()
    deadline = loop.time() + START_TIMEOUT_S
    try:
        while not server.started:
            if task.done() or loop.time() > deadline:
                raise DecideSocketError("the decision socket server failed to start")
            await asyncio.sleep(0.01)
    except BaseException:  # startup failure or cancellation: leave no listener or socket behind
        server.should_exit = True
        if not task.done():
            task.cancel()
        with contextlib.suppress(BaseException):
            await task
        sock.close()
        _unlink_if_ours(path, inode)
        raise
    logger.info("decision socket listening on %s (human-only decisions, #183)", path)
    return DecisionHandle(server=server, task=task, path=path, inode=inode)


async def stop(handle: DecisionHandle) -> None:
    """Stop serving and remove the socket file if it is still the one we bound."""
    handle.server.should_exit = True
    try:
        await asyncio.wait_for(asyncio.shield(handle.task), STOP_TIMEOUT_S + 1.0)
    except TimeoutError:
        logger.warning("decision socket server did not stop in time; cancelling it")
    except Exception:
        logger.exception("decision socket server failed while stopping")
    finally:
        if not handle.task.done():
            handle.task.cancel()
        _unlink_if_ours(handle.path, handle.inode)
