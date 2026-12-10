"""Peer authentication for the human-only decision socket (#183).

Stdlib only (the classifier imports it). A connection on the decision socket is accepted
only when the kernel says the peer:

1. runs as the server's own uid (SO_PEERCRED),
2. sits exactly in the cgroup of an allowlisted systemd user unit
   (``/proc/<pid>/cgroup``; default ``shell-runner-banner.service`` -> ``banner`` and
   ``shell-runner-ui.service`` -> ``ui``, configurable via ``SHELL_RUNNER_DECIDE_UNITS``),
3. is still the same process when the cgroup was read (a pidfd from SO_PEERPIDFD, Linux
   >= 6.5, polled for exit; held open for the whole connection; without SO_PEERPIDFD the
   peer is rejected: no reliable identity check, no decision), and
4. is that unit's MainPID (checked per request by :func:`confirm_main_pid`, which also
   re-checks the pidfd is alive after the lookup): a process that migrated itself into the
   unit's cgroup, or a child of the banner, is not its MainPID.

The approver identity recorded for a decision is derived from the unit, never from the
request body. :func:`human_approver` is the one seam the server calls; the test suite
patches it (``tests/conftest.py``), production has no switch that bypasses it.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import logging
import os
import re
import select
import socket
import struct
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

UNITS_ENV = "SHELL_RUNNER_DECIDE_UNITS"
DEFAULT_UNITS: dict[str, str] = {
    "shell-runner-banner.service": "banner",
    "shell-runner-ui.service": "ui",
}
PEER_SCOPE_KEY = "shell_runner.peer"
HUMAN_ONLY_DETAIL = (
    "human-only: decide in the desktop banner or web UI; agents cannot approve, deny or "
    "revoke (#183)"
)
# socket.SO_PEERPIDFD is missing from older Pythons; 77 is its Linux value.
SO_PEERPIDFD: int = getattr(socket, "SO_PEERPIDFD", 77)
MAIN_PID_TIMEOUT_S = 5.0

_UNIT_RE = re.compile(r"^[A-Za-z0-9:_.\\@-]+\.service$")
_APPROVER_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_CREDS = struct.Struct("3i")
_NO_PIDFD_ERRNOS = frozenset({errno.ENOPROTOOPT, errno.EINVAL, errno.EOPNOTSUPP})
_warned_no_pidfd = False


class HumanOnlyError(Exception):
    """The caller is not an authenticated human decision surface; ``detail`` says why."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


@dataclass(frozen=True)
class PeerVerdict:
    """Who is on the other end of a decision-socket connection."""

    approver: str | None  # "banner" / "ui" when accepted
    unit: str | None
    pid: int | None
    reason: str | None  # why it was rejected (shown in the 403)
    main_pid_confirmed: bool = False
    pidfd: PinnedPid | None = field(default=None, compare=False, repr=False)  # pins the peer

    @property
    def accepted(self) -> bool:
        return self.approver is not None


def _reject(pid: int | None, reason: str) -> PeerVerdict:
    return PeerVerdict(approver=None, unit=None, pid=pid, reason=reason)


def _approver_for_bare_unit(unit: str) -> str:
    name = unit.removesuffix(".service")
    return name.removeprefix("shell-runner-")


def _is_primary_like(approver: str) -> bool:
    return approver == "primary" or approver.startswith("primary-")


def parse_units(raw: str) -> dict[str, str]:
    """Parse ``unit[=approver],...``; raises ValueError on a bad entry."""
    units: dict[str, str] = {}
    for entry in (e.strip() for e in raw.split(",")):
        if not entry:
            continue
        unit, sep, approver = (p.strip() for p in entry.partition("="))
        if not sep:
            approver = _approver_for_bare_unit(unit)
        if not _UNIT_RE.match(unit):
            raise ValueError(f"{UNITS_ENV}: {unit!r} is not a .service unit name")
        if not _APPROVER_RE.match(approver) or _is_primary_like(approver):
            raise ValueError(f"{UNITS_ENV}: bad approver id {approver!r} for {unit}")
        units[unit] = approver
    if not units:
        raise ValueError(f"{UNITS_ENV} names no unit")
    return units


def allowed_units(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """The decision-surface units mapped to their approver ids."""
    env = os.environ if environ is None else environ
    raw = env.get(UNITS_ENV, "").strip()
    return dict(DEFAULT_UNITS) if not raw else parse_units(raw)


@lru_cache(maxsize=8)
def _approver_ids_for(raw: str) -> frozenset[str]:
    ids = set(DEFAULT_UNITS.values())
    if raw.strip():
        try:
            ids.update(parse_units(raw).values())
        except ValueError:
            pass  # the socket refuses to start with a bad allowlist; reserve the defaults
    return frozenset(ids)


def human_approver_ids() -> frozenset[str]:
    """Approver ids of the human decision surfaces; reserved from execution."""
    return _approver_ids_for(os.environ.get(UNITS_ENV, ""))


def unit_from_cgroup(text: str, uid: int, units: Iterable[str]) -> str | None:
    """The allowlisted unit whose cgroup (exactly, not a sub-cgroup) holds the process.

    Only the cgroup v2 line (``0::<path>``) counts, and the path must be inside the user
    manager of ``uid`` (``.../user@<uid>.service/...``).
    """
    allowed = set(units)
    for line in text.splitlines():
        if not line.startswith("0::"):
            continue
        parts = line[3:].strip().split("/")
        if f"user@{uid}.service" not in parts[:-1]:
            return None
        return parts[-1] if parts[-1] in allowed else None
    return None


def _cgroup_summary(text: str) -> str:
    for line in text.splitlines():
        if line.startswith("0::"):
            leaf = line[3:].strip().rsplit("/", 1)[-1]
            return "".join(c for c in leaf if c.isprintable())[:80] or "/"
    return "no cgroup v2 entry"


def peer_creds(sock: Any) -> tuple[int, int, int]:
    """(pid, uid, gid) of the peer via SO_PEERCRED."""
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDS.size)
    pid, uid, gid = _CREDS.unpack(raw)
    return pid, uid, gid


def _peer_pidfd(sock: Any) -> int | None:
    """A pidfd for the peer (SO_PEERPIDFD), or None when the kernel lacks it."""
    global _warned_no_pidfd
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, SO_PEERPIDFD, 4)
    except OSError as exc:
        if exc.errno not in _NO_PIDFD_ERRNOS:
            raise
        if not _warned_no_pidfd:
            _warned_no_pidfd = True
            logger.warning("SO_PEERPIDFD unsupported; peer pid reuse is not detected")
        return None
    (fd,) = struct.unpack("i", raw)
    return fd if fd >= 0 else None


def _pidfd_alive(pidfd: int) -> bool:
    """Whether the process behind a pidfd has not exited. A pidfd polls readable once its
    process exits; a pid is only reused after that, so "alive" means /proc/<pid> was it."""
    try:
        poller = select.poll()
        poller.register(pidfd, select.POLLIN)
        return not poller.poll(0)
    except OSError:
        return False


class PinnedPid:
    """A pidfd shared by a connection's verdicts. ``close`` invalidates it first, so a
    request suspended in a lookup cannot poll a descriptor number the OS has reused."""

    def __init__(self, fd: int) -> None:
        self._fd: int | None = fd

    def alive(self) -> bool:
        return self._fd is not None and _pidfd_alive(self._fd)

    def close(self) -> None:
        fd, self._fd = self._fd, None
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)


def identify(
    sock: Any,
    *,
    proc_root: Path = Path("/proc"),
    own_uid: int | None = None,
    units: Mapping[str, str] | None = None,
) -> PeerVerdict:
    """The verdict for a freshly accepted decision-socket connection. Never raises."""
    try:
        pid, uid, _gid = peer_creds(sock)
    except (OSError, struct.error) as exc:
        return _reject(None, f"cannot read peer credentials ({type(exc).__name__})")
    own = os.getuid() if own_uid is None else own_uid
    if uid != own:
        return _reject(pid, "peer uid mismatch")
    try:
        allow = allowed_units() if units is None else dict(units)
    except ValueError as exc:
        return _reject(pid, str(exc))
    try:
        pidfd = _peer_pidfd(sock)
    except (OSError, struct.error):
        return _reject(pid, "cannot pin the peer process")
    if pidfd is None:
        return _reject(pid, "cannot pin the peer process (SO_PEERPIDFD unavailable)")
    try:
        text = (proc_root / str(pid) / "cgroup").read_text()
    except (OSError, UnicodeDecodeError):
        os.close(pidfd)
        return _reject(pid, "cannot read the peer's cgroup")
    unit = unit_from_cgroup(text, own, allow)
    if not _pidfd_alive(pidfd):
        os.close(pidfd)
        return _reject(pid, "the peer process exited")
    if unit is None:
        os.close(pidfd)
        return _reject(pid, f"peer is not a decision surface (cgroup {_cgroup_summary(text)})")
    # An accepted verdict owns the pidfd: it stays open for the connection so every request
    # can re-check liveness (the caller closes it, see release()).
    return PeerVerdict(
        approver=allow[unit], unit=unit, pid=pid, reason=None, pidfd=PinnedPid(pidfd)
    )


def release(verdict: PeerVerdict) -> None:
    """Close the pidfd an accepted verdict holds (once, when its connection ends)."""
    if verdict.pidfd is not None:
        verdict.pidfd.close()


MainPidLookup = Callable[[str], Awaitable[int]]


def _systemd_env() -> dict[str, str]:
    env = dict(os.environ)
    runtime = env.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    env["XDG_RUNTIME_DIR"] = runtime
    env.setdefault("DBUS_SESSION_BUS_ADDRESS", f"unix:path={runtime}/bus")
    return env


async def systemctl_main_pid(unit: str) -> int:
    """MainPID of a user unit (0 when it is not running); raises on any failure."""
    if not _UNIT_RE.match(unit):
        raise ValueError(f"bad unit name {unit!r}")
    proc = await asyncio.create_subprocess_exec(
        "systemctl",
        "--user",
        "show",
        "--property=MainPID",
        "--value",
        unit,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        env=_systemd_env(),
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), MAIN_PID_TIMEOUT_S)
    except BaseException:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        raise
    if proc.returncode != 0:
        raise OSError(f"systemctl show exited {proc.returncode}")
    return int(out.decode().strip())


async def confirm_main_pid(
    verdict: PeerVerdict, *, show: MainPidLookup | None = None
) -> PeerVerdict:
    """Accept only the unit's MainPID; any lookup failure rejects. Never raises."""
    if not verdict.accepted or verdict.unit is None:
        return verdict
    lookup = systemctl_main_pid if show is None else show
    try:
        main_pid = await lookup(verdict.unit)
    except Exception:  # noqa: BLE001 - fail closed on any lookup error
        logger.exception("MainPID lookup for %s failed", verdict.unit)
        return _reject(verdict.pid, "cannot look up the unit's main process")
    if main_pid <= 0 or main_pid != verdict.pid:
        return _reject(verdict.pid, f"peer is not the main process of {verdict.unit}")
    # The lookup is an await: the peer may have exited and its pid been reused meanwhile.
    if verdict.pidfd is None or not verdict.pidfd.alive():
        return _reject(verdict.pid, "the peer process exited or cannot be pinned")
    return replace(verdict, main_pid_confirmed=True)


SERVER_UNIT_ENV = "SHELL_RUNNER_SERVER_UNIT"
DEFAULT_SERVER_UNIT = "shell-runner.service"


def _ppid(proc_root: Path, pid: int) -> int:
    for line in (proc_root / str(pid) / "status").read_text().splitlines():
        if line.startswith("PPid:"):
            return int(line.split()[1])
    raise OSError("no PPid")


_SERVER_MARKER = "shell_runner.server:app"


def _is_server(proc_root: Path, pid: int) -> bool:
    """Whether ``pid`` runs the shell-runner ASGI server (uvicorn shell_runner.server:app)."""
    argv = [
        a.decode(errors="replace")
        for a in (proc_root / str(pid) / "cmdline").read_bytes().split(b"\0")
        if a
    ]
    # `uvicorn APP ...`, `python uvicorn APP ...` (console-script shebang) or
    # `python -m uvicorn APP ...`: the app is the first non-option argument after uvicorn.
    # A wrapper such as `pixi run ... uvicorn APP` has another program in argv[0].
    names = [Path(a).name for a in argv[:3]]
    if names[:1] == ["uvicorn"]:
        rest = argv[1:]
    elif names[:1] and names[0].startswith("python") and names[1:2] == ["uvicorn"]:
        rest = argv[2:]
    elif names[:1] and names[0].startswith("python") and argv[1:3] == ["-m", "uvicorn"]:
        rest = argv[3:]
    else:
        return False
    return next((a for a in rest if not a.startswith("-")), None) == _SERVER_MARKER


def verify_server_peer(
    sock: Any,
    *,
    timeout: float = MAIN_PID_TIMEOUT_S,
    proc_root: Path = Path("/proc"),
    main_pid: Callable[[str], int] | None = None,
) -> None:
    """Client side: raise OSError unless the listener behind ``sock`` is the shell-runner
    daemon, within ``timeout`` seconds. Same uid; the listener is pinned by its pidfd (no
    pid reuse; no SO_PEERPIDFD means refusal) and is either the unit's MainPID, or, only
    when the MainPID is a wrapper that is not itself the server (``pixi run``), the server
    process that is that MainPID's direct child. A listener an agent job started descends
    from the server process, not from the unit's main process. Fails closed."""
    import subprocess  # noqa: PLC0415

    pidfd: PinnedPid | None = None
    try:
        pid, uid, _gid = peer_creds(sock)
        if uid != os.getuid():
            raise OSError("decision socket server runs as another uid")
        raw_fd = _peer_pidfd(sock)
        if raw_fd is None:
            raise OSError("cannot pin the decision socket server (SO_PEERPIDFD unavailable)")
        pidfd = PinnedPid(raw_fd)
        unit = os.environ.get(SERVER_UNIT_ENV, "").strip() or DEFAULT_SERVER_UNIT
        if not _UNIT_RE.match(unit):
            raise OSError(f"bad {SERVER_UNIT_ENV}")
        if main_pid is None:
            proc = subprocess.run(  # noqa: S603
                ["systemctl", "--user", "show", "--property=MainPID", "--value", unit],  # noqa: S607
                capture_output=True,
                text=True,
                timeout=min(MAIN_PID_TIMEOUT_S, timeout),
                env=_systemd_env(),
                check=True,
            )
            main = int(proc.stdout.strip())
        else:
            main = main_pid(unit)
        if main <= 0:
            raise OSError(f"{unit} is not running")
        if pid != main and not (
            _ppid(proc_root, pid) == main
            and not _is_server(proc_root, main)
            and _is_server(proc_root, pid)
        ):
            raise OSError(f"decision socket server is not {unit}")
        if not pidfd.alive():  # the pid was read before the lookups: still the same process?
            raise OSError("the decision socket server exited")
    except OSError:
        raise
    except Exception as exc:  # noqa: BLE001 - fail closed
        raise OSError(f"cannot verify the decision socket server ({type(exc).__name__})") from exc
    finally:
        if pidfd is not None:
            pidfd.close()


def human_approver(scope: Mapping[str, Any]) -> str:
    """The authenticated human approver id for an ASGI scope; raises HumanOnlyError.

    Only a verdict injected by the decision socket's protocol (``decide_server``) and
    confirmed as the unit's MainPID counts. TCP and MCP callers carry no verdict.
    """
    extensions = scope.get("extensions") or {}
    verdict = extensions.get(PEER_SCOPE_KEY)
    if not isinstance(verdict, PeerVerdict):
        raise HumanOnlyError(HUMAN_ONLY_DETAIL)
    if verdict.approver is None or not verdict.main_pid_confirmed:
        raise HumanOnlyError(f"human-only: {verdict.reason or 'peer not confirmed'}")
    return verdict.approver
