"""Run inline and background jobs in their own cgroup scope (issue #270).

Jobs spawned by the server would otherwise sit in the server's cgroup, so job memory pressure
throttles the server (MemoryHigh). With the scope enabled every job argv is prefixed with
``systemd-run --user --scope``: systemd registers a transient scope under ``sr-jobs.slice`` and
then execs the command in place (same PID: ``--scope`` never forks, so ``proc.pid`` IS the
payload's PID), so the Popen handle, pipes, pgid and the server's mount-namespace sandbox are
all kept.

Inside the scope a tiny trusted gate (``/bin/bash``) waits on an inherited pipe for the payload
before it execs it. The systemd-run argv holds only fixed trusted strings (no user data, no ``$``
or ``%``: systemd >= 258 expands variables in it); the gate script itself arrives on a second
pipe, written at plan time. The server writes the payload frame only after the scope is
registered AND the approval guards were re-checked, so a revoked approval never starts the
payload. EOF, a short read or a malformed/oversize frame (server died, guard tripped) makes the
gate exit 126 without running anything. The gate also drops the variables the scope and the
shell add to the environment, so the payload sees the allowlist.

Frame: NUL-terminated fields; the first is the decimal count of the fields that follow, then the
space separated names the gate unsets, then the payload argv.

Wrapping happens only at spawn; classification, audit and telemetry see the original command.

Modes: "on" (wrapping), "off" (SHELL_RUNNER_JOB_SCOPE=0), "fallback" (wanted, but systemd-run is
untrusted/missing or a bounded trusted probe failed: jobs run in the server cgroup, with one
warning). Off and fallback jobs still start behind the same pipe gate, just without the
``systemd-run --scope`` prefix, so the final approval check is one serialized step for every job.
The mode is never derived from a job's own output.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import select
import stat
import subprocess
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal

logger = logging.getLogger(__name__)

Mode = Literal["on", "fallback", "off"]

DEFAULT_JOB_SLICE = "sr-jobs.slice"
DEFAULT_DETACHED_SLICE = "sr-detached.slice"

PROBE_TIMEOUT_S = 5.0
PROBE_MIN_INTERVAL_S = 60.0
SCOPE_START_TIMEOUT_S = 5.0
KILL_TIMEOUT_S = 5.0
# bound of the payload write at release (the server may hold the db write lock meanwhile)
RELEASE_TIMEOUT_S = 2.0
GATE_MAX_FIELDS = 4096  # names-to-unset field + payload argv
GATE_MAX_FIELD_LEN = 131072  # a field must be shorter (MAX_ARG_STRLEN counts the NUL)

_TRUSTED_DIRS = ("/usr/bin", "/bin")
_SLICE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.slice")
_IDENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*")
_UNIT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@-]*\.service")
_UNIT_PREFIX = "sr-run-"

# Variables the scope launcher or the gate shell may add; dropped unless the caller's env has them.
_GATE_ADDED_VARS = ("INVOCATION_ID", "PWD", "OLDPWD", "SHLVL", "_")
# systemd-run reaches the user manager through these; the job may not be allowed to see them.
_BUS_VARS = ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")
_GATE_SHELL = "/bin/bash"  # read -d '' / -u with any fd number
# Sourced from the script pipe (@S@), reads the frame from the payload pipe (@P@). Every field
# is read in full (NUL-terminated, bounded) before anything runs; exec is the last line.
_GATE_SCRIPT = """\
exec @S@<&-
IFS= read -r -d '' -n 8 -u @P@ _sr_c || exit 126
[[ $_sr_c =~ ^[1-9][0-9]{0,3}$ ]] && (( _sr_c >= 2 && _sr_c <= @F@ )) || exit 126
_sr_a=()
while (( ${#_sr_a[@]} < _sr_c )); do
  IFS= read -r -d '' -n @L@ -u @P@ _sr_x || exit 126
  (( ${#_sr_x} < @L@ )) || exit 126
  _sr_a+=("$_sr_x")
done
exec @P@<&-
set -- "${_sr_a[@]}"
unset _sr_a _sr_c _sr_x $1
shift
exec "$@"
"""


@dataclass(frozen=True)
class _State:
    """One immutable snapshot, swapped atomically, so readers never see a torn mode/path pair."""

    mode: Mode
    launcher: str | None = None
    systemctl: str | None = None
    server_unit: str | None = None


_lock = threading.Lock()
_state: _State | None = None
_probe_lock = threading.Lock()
_last_probe: float | None = None


def _slice_from_env(var: str, default: str, environ: Mapping[str, str] | None = None) -> str:
    source = os.environ if environ is None else environ
    value = source.get(var)
    if value is None or value == "":
        return default
    if _SLICE_RE.fullmatch(value):
        return value
    logger.warning("%s=%r is not a valid slice name; using %s", var, value, default)
    return default


def job_slice(environ: Mapping[str, str] | None = None) -> str:
    return _slice_from_env("SHELL_RUNNER_JOB_SLICE", DEFAULT_JOB_SLICE, environ)


def detached_slice(environ: Mapping[str, str] | None = None) -> str:
    return _slice_from_env("SHELL_RUNNER_DETACHED_SLICE", DEFAULT_DETACHED_SLICE, environ)


def _trusted_executable(path: str, root_uid: int = 0) -> bool:
    """A regular executable owned by root and not group/world-writable."""
    try:
        st = os.stat(path)  # noqa: PTH116
    except OSError:
        return False
    return (
        stat.S_ISREG(st.st_mode)
        and st.st_uid == root_uid
        and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        and os.access(path, os.X_OK)
    )


def _resolve_trusted(name: str) -> str | None:
    """Absolute path of `name` in a trusted system dir; never searched on PATH."""
    for directory in _TRUSTED_DIRS:
        candidate = os.path.join(directory, name)
        if _trusted_executable(candidate):
            return candidate
    return None


def server_unit() -> str | None:
    """The user-manager service the server runs in (SHELL_RUNNER_SERVER_UNIT overrides)."""
    override = os.environ.get("SHELL_RUNNER_SERVER_UNIT", "").strip()
    if override:
        if _UNIT_RE.fullmatch(override):
            return override
        logger.warning("SHELL_RUNNER_SERVER_UNIT=%r is not a .service name; ignored", override)
    try:
        text = Path("/proc/self/cgroup").read_text()
    except OSError:
        return None
    for line in text.splitlines():
        path = line.split(":", 2)[-1]
        last = path.rsplit("/", 1)[-1]
        # only a unit of the user manager can be named from `systemd-run --user`
        if "/user@" in path and _UNIT_RE.fullmatch(last):
            return last
    return None


def _launcher_argv(launcher: str, command: list[str]) -> list[str]:
    return [
        launcher,
        "--user",
        "--scope",
        "--quiet",
        "--collect",
        f"--slice={job_slice()}",
        *command,
    ]


def _probe(launcher: str) -> bool:
    """Start a trusted /bin/true scope with a deadline: the manager and bus really work."""
    argv = _launcher_argv(launcher, ["--", "/bin/true"])
    try:
        done = subprocess.run(  # noqa: S603
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=PROBE_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def _detect() -> _State:
    if os.environ.get("SHELL_RUNNER_JOB_SCOPE", "1").strip() == "0":
        return _State("off")
    launcher = _resolve_trusted("systemd-run")
    if launcher is None:
        logger.warning(
            "job scope unavailable (no systemd-run in the system binary dirs); "
            "jobs run in the server cgroup"
        )
        return _State("fallback")
    if not _probe(launcher):
        logger.warning("job scope unavailable (probe scope failed); jobs run in the server cgroup")
        return _State("fallback")
    unit = server_unit()
    if unit is None:
        logger.warning("server unit not detected; job scopes are not bound to the server's life")
    return _State("on", launcher, _resolve_trusted("systemctl"), unit)


def _current() -> _State:
    global _state, _last_probe
    state = _state
    if state is None:
        with _lock:
            state = _state
            if state is None:
                try:
                    state = _detect()
                except Exception:
                    # e.g. an undecodable /proc/self/cgroup: never abort startup over the probe
                    logger.exception("job scope detection failed; jobs run in the server cgroup")
                    state = _State("fallback")
                _last_probe = time.monotonic()
                _state = state
    return state


def mode() -> Mode:
    """The job-scope mode, detected once (with a bounded probe) at first use."""
    return _current().mode


def unit_name(ident: str) -> str:
    """The scope unit name of one job (ident: job or run id)."""
    if not _IDENT_RE.fullmatch(ident):
        raise ValueError(f"invalid scope id: {ident!r}")
    return f"{_UNIT_PREFIX}{ident}.scope"


def _gate_argv(state: _State, launcher: str, unit: str, script_fd: int) -> list[str]:
    """The launcher argv of a gated scope: fixed trusted strings only (no user data)."""
    ident = unit.removeprefix(_UNIT_PREFIX).removesuffix(".scope")
    opts = [f"--unit={unit}", f"--description=shell-runner job {ident}", "--"]
    if state.server_unit is not None:
        opts = ["-p", f"BindsTo={state.server_unit}", "-p", f"After={state.server_unit}", *opts]
    return [*_launcher_argv(launcher, opts), _GATE_SHELL, "-c", f"source /dev/fd/{script_fd}"]


def encode_frame(fields: list[str]) -> bytes:
    """The payload frame (see the module docstring); ValueError if the gate would refuse it."""
    if not 2 <= len(fields) <= GATE_MAX_FIELDS:
        raise ValueError(f"job payload needs 1..{GATE_MAX_FIELDS - 1} argv items")
    encoded = [os.fsencode(f) for f in fields]  # as Popen encodes argv
    if any(b"\0" in f or len(f) >= GATE_MAX_FIELD_LEN for f in encoded):
        raise ValueError("job payload argument has a NUL byte or is too long")
    return b"".join(f + b"\0" for f in [str(len(encoded)).encode(), *encoded])


def _write_all(fd: int, data: bytes, timeout: float, *, room_after: bool = False) -> None:
    """Write data to a pipe within timeout without assuming it fits the pipe buffer.

    room_after: also wait until the pipe is writable again, so a later small write (the
    frame terminator) cannot block."""
    os.set_blocking(fd, False)
    view = memoryview(data)
    deadline = time.monotonic() + timeout
    poller = select.poll()
    poller.register(fd, select.POLLOUT)
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("job scope gate did not read the payload")
        if not poller.poll(remaining * 1000):
            continue
        if not view:
            return
        try:
            view = view[os.write(fd, view) :]
        except BlockingIOError:
            continue
        if not view and not room_after:
            return


class ReleaseGate:
    """Arbiter between a release and a cancellation of one launch, shareable across threads
    before the Launch exists (an inline request hands it to its executor thread).

    cancel() and the release's "not cancelled?" check plus its terminator write are mutually
    exclusive under one lock: after cancel() returned, nothing is written any more, and its
    result says whether the payload was already handed over."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.cancelled = False
        self.released = False

    def cancel(self) -> bool:
        """Forbid every later release. True if the payload was already released."""
        with self.lock:
            self.cancelled = True
            return self.released


class Launch:
    """One planned spawn: the argv, its scope unit and the gate pipes (unit None: unwrapped)."""

    def __init__(
        self,
        argv: list[str],
        unit: str | None = None,
        env: dict[str, str] | None = None,
        *,
        read_fds: tuple[int, ...] = (),
        write_fd: int | None = None,
        frame: bytes = b"",
        gate: ReleaseGate | None = None,
    ) -> None:
        self.argv = argv
        self.unit = unit
        self.env = env  # launcher environment (None: the caller's job env as is)
        self._read_fds = read_fds  # gate script pipe and payload pipe, read ends
        self._write_fd = write_fd  # payload pipe, write end
        self._frame = frame
        self._sent = 0  # frame bytes already written (prewrite)
        self.gated = bool(frame)  # a gate holds the payload until release()
        self._arbiter = gate if gate is not None else ReleaseGate()
        # fd handling; prewrite() abandons a stuck gate while holding it. release() takes the
        # arbiter's lock first, then this one; nothing takes them in the other order
        self._lock = threading.RLock()

    @property
    def _cancelled(self) -> bool:
        return self._arbiter.cancelled

    @property
    def pass_fds(self) -> tuple[int, ...]:
        return self._read_fds

    @property
    def wrapped(self) -> bool:
        """Launched through the scope launcher (systemd-run); a gated launch may be unscoped."""
        return self.unit is not None

    def spawned(self) -> None:
        """The child has its own copies of the gate's read ends: close the parent's."""
        fds, self._read_fds = self._read_fds, ()
        for fd in fds:
            _close_quietly(fd)

    def prewrite(self) -> None:
        """Write the frame except its final NUL (blocks up to RELEASE_TIMEOUT_S: off the event
        loop). The gate reads it but cannot act: its last read waits for the terminator, and
        EOF instead makes it exit 126. Failure abandons the launch (the gate exits 126)."""
        with self._lock:
            fd = self._write_fd
            if fd is None or not self._frame or self._cancelled:
                return
            try:
                _write_all(fd, self._frame[:-1], RELEASE_TIMEOUT_S, room_after=True)
            except OSError:
                logger.warning("job scope gate is gone or stuck; the payload did not start")
                self.abandon()
            else:
                self._sent = len(self._frame) - 1

    def release(self) -> None:
        """Hand the rest of the frame to the gate, which then execs the payload: after
        prewrite() only the 1-byte terminator (prewrite waited for pipe room, so it does not
        block), else the whole frame, bounded by RELEASE_TIMEOUT_S. Nothing is written once
        cancel() or abandon() ran. The flag check and the write are one step against cancel()."""
        with self._arbiter.lock, self._lock:
            fd, self._write_fd = self._write_fd, None
            if fd is None:
                return
            try:
                if not self._arbiter.cancelled:
                    _write_all(fd, self._frame[self._sent :], RELEASE_TIMEOUT_S)
                    self._arbiter.released = True
            except OSError:
                logger.warning("job scope gate is gone or stuck; the payload did not start")
            finally:
                _close_quietly(fd)

    def cancel(self) -> bool:
        """Forbid the release from now on, without waiting for a worker thread that is in
        prewrite() (it does not hold the arbiter). Atomic against release(): returns True if
        the release already handed the payload over (it cannot be undone), else False and
        nothing is ever written."""
        return self._arbiter.cancel()

    def abandon(self) -> None:
        """Close every end without a frame: the gate exits 126 and the payload never runs (a
        release() after this finds no pipe; the shared arbiter is left alone, a retry launch
        may use it)."""
        with self._lock:
            self.spawned()
            self._close_write_end()

    def _close_write_end(self) -> None:
        fd, self._write_fd = self._write_fd, None
        if fd is not None:
            _close_quietly(fd)


def _close_quietly(fd: int) -> None:
    with contextlib.suppress(OSError):
        os.close(fd)


def plan(
    argv: list[str], ident: str, env: Mapping[str, str], gate: ReleaseGate | None = None
) -> Launch:
    """The spawn of `argv`, always behind the pipe gate: scope-wrapped when the mode is "on",
    else (off / fallback) the same gate without the launcher, so every start is released by
    one serialized final check and no spawn ever runs under the revocation barrier.

    The launcher needs the user-bus variables even when the job's allowlist excludes them: it
    gets them from the server's own environment, and the gate removes the ones the job's env
    did not have before it execs the payload.
    """
    state = _current()
    launcher = state.launcher if state.mode == "on" else None
    unit = unit_name(ident) if launcher is not None else None
    drop = tuple(v for v in (*_GATE_ADDED_VARS, *_BUS_VARS) if v not in env)
    frame = encode_frame([" ".join(drop), *argv])
    launcher_env: dict[str, str] | None = None
    if launcher is not None:
        launcher_env = dict(env)
        for var in _BUS_VARS:
            if var not in env and var in os.environ:
                launcher_env[var] = os.environ[var]
    fds: list[int] = []
    try:
        script_r, script_w = os.pipe()
        fds += [script_r, script_w]
        payload_r, payload_w = os.pipe()
        fds += [payload_r, payload_w]
        script = (
            _GATE_SCRIPT.replace("@S@", str(script_r))
            .replace("@P@", str(payload_r))
            .replace("@F@", str(GATE_MAX_FIELDS))
            .replace("@L@", str(GATE_MAX_FIELD_LEN))
        )
        os.write(script_w, script.encode())  # far below PIPE_BUF: one atomic write
        os.close(script_w)
        fds.remove(script_w)
        os.set_inheritable(script_r, True)
        os.set_inheritable(payload_r, True)
        if launcher is not None and unit is not None:
            wrapped = _gate_argv(state, launcher, unit, script_r)
        else:
            wrapped = [_GATE_SHELL, "-c", f"source /dev/fd/{script_r}"]
    except BaseException:
        for fd in fds:
            _close_quietly(fd)
        raise
    return Launch(
        wrapped,
        unit,
        launcher_env,
        read_fds=(script_r, payload_r),
        write_fd=payload_w,
        frame=frame,
        gate=gate,
    )


def scope_registered(pid: int, unit: str) -> bool:
    """True once the process is a member of the named scope (systemd finished registering it)."""
    try:
        text = Path(f"/proc/{pid}/cgroup").read_text()
    except OSError:
        return False
    return any(line.endswith(f"/{unit}") for line in text.splitlines())


def mark_fallback(reason: str) -> None:
    """Stop wrapping for later calls (the trusted launcher itself is unusable)."""
    global _state
    with _lock:
        state = _state
        if state is not None and state.mode == "on":
            _state = replace(state, mode="fallback")
            logger.warning("job scope disabled for this process: %s", reason)


def verify_launcher() -> bool:
    """After a scope failed to start: run the bounded trusted probe (at most once per 60 s) and
    move to fallback only if it fails. Returns False when the launcher is confirmed broken."""
    global _last_probe
    state = _state
    if state is None or state.mode != "on" or state.launcher is None:
        return True
    with _probe_lock:
        now = time.monotonic()
        if _last_probe is not None and now - _last_probe < PROBE_MIN_INTERVAL_S:
            return True
        _last_probe = now
    if _probe(state.launcher):
        return True
    mark_fallback("the verification probe scope failed")
    return False


def kill_scope(unit: str) -> None:
    """SIGKILL every process of a scope (bounded): descendants outside the job's process group
    would otherwise survive a timeout and hold its pipes open."""
    _systemctl(["kill", "--signal=SIGKILL", unit], unit)


def stop_scope(unit: str) -> None:
    """Stop a scope left over from a previous server process (bounded; no-op if it is gone)."""
    _systemctl(["stop", unit], unit)


def _systemctl(args: list[str], unit: str) -> None:
    state = _state
    if state is None or state.systemctl is None:
        return
    try:
        subprocess.run(  # noqa: S603
            [state.systemctl, "--user", *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=KILL_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        logger.warning("systemctl %s failed for scope %s", args[0], unit)


def health() -> dict[str, str]:
    return {"mode": mode(), "job_slice": job_slice(), "detached_slice": detached_slice()}


def reset_for_tests() -> None:
    global _state, _last_probe
    with _lock:
        _state = None
        _last_probe = None
