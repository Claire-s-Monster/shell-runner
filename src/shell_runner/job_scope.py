"""Run inline and background jobs in their own cgroup scope (issue #270).

Jobs spawned by the server would otherwise sit in the server's cgroup, so job memory pressure
throttles the server (MemoryHigh). With the scope enabled every job argv is prefixed with
``systemd-run --user --scope``: systemd registers a transient scope under ``sr-jobs.slice`` and
then execs the command in place (same PID: ``--scope`` never forks, so ``proc.pid`` IS the
payload's PID), so the Popen handle, pipes, pgid and the server's mount-namespace sandbox are
all kept.

Inside the scope a tiny trusted gate (``/bin/bash``) waits for a go-ahead byte on an inherited pipe
before it execs the payload. The server sends it only after the scope is registered AND the
approval guards were re-checked, so a revoked approval never starts the payload. EOF on the pipe
(server died, guard tripped) makes the gate exit without running anything. The gate also drops
the variables the scope and the shell add to the environment, so the payload sees the allowlist.

Wrapping happens only at spawn; classification, audit and telemetry see the original command.

Modes: "on" (wrapping), "off" (SHELL_RUNNER_JOB_SCOPE=0), "fallback" (wanted, but systemd-run is
untrusted/missing or a bounded trusted probe failed: jobs run unwrapped, with one warning).
The mode is never derived from a job's own output.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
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
# systemd release that added systemd-run --expand-environment= (per the systemd-run manual);
# from 258 on, expansion in the launched argv is on by default
EXPAND_ENVIRONMENT_MIN_VERSION = 254

_TRUSTED_DIRS = ("/usr/bin", "/bin")
_SLICE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.slice")
_IDENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*")
_UNIT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@-]*\.service")
_UNIT_PREFIX = "sr-run-"

# Variables the scope launcher or the gate shell may add; dropped unless the caller's env has them.
_GATE_ADDED_VARS = ("INVOCATION_ID", "PWD", "OLDPWD", "SHLVL", "_")
# systemd-run reaches the user manager through these; the job may not be allowed to see them.
_BUS_VARS = ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")
# $0 = gate fd, $1 = space separated names to unset, rest = payload argv.
_GATE_SHELL = "/bin/bash"  # dash cannot address fds above 9
_GATE_SCRIPT = (
    'read -r -u "$0" g || exit 126; [ "$g" = go ] || exit 126; '
    'eval "exec $0<&-"; unset $1; shift; exec "$@"'
)


@dataclass(frozen=True)
class _State:
    """One immutable snapshot, swapped atomically, so readers never see a torn mode/path pair."""

    mode: Mode
    launcher: str | None = None
    systemctl: str | None = None
    server_unit: str | None = None
    no_expand: bool = False  # systemd-run takes --expand-environment=no (and needs it)
    launcher_id: tuple[int, int, int] | None = None  # (ino, mtime_ns, size) of the launcher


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


def _launcher_version(launcher: str) -> int | None:
    """Major systemd version reported by `systemd-run --version`, or None when unknown."""
    try:
        done = subprocess.run(  # noqa: S603
            [launcher, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=PROBE_TIMEOUT_S,
            check=False,
            text=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.match(r"systemd (\d+)", done.stdout) if done.returncode == 0 else None
    return int(match.group(1)) if match else None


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
    version = _launcher_version(launcher)
    if version is None:
        # systemd >= 258 expands $VAR in the payload argv by default; without the version we
        # cannot tell whether --expand-environment=no is needed or accepted: fail closed
        logger.warning("systemd-run version unknown; jobs run in the server cgroup")
        return _State("fallback")
    unit = server_unit()
    if unit is None:
        logger.warning("server unit not detected; job scopes are not bound to the server's life")
    no_expand = version >= EXPAND_ENVIRONMENT_MIN_VERSION
    return _State(
        "on", launcher, _resolve_trusted("systemctl"), unit, no_expand, _launcher_identity(launcher)
    )


def _launcher_identity(launcher: str) -> tuple[int, int, int] | None:
    try:
        st = os.stat(launcher)  # noqa: PTH116
    except OSError:
        return None
    return (st.st_ino, st.st_mtime_ns, st.st_size)


def _refresh_version(state: _State) -> _State:
    """Re-read the launcher version when the launcher file changed (a live systemd upgrade)."""
    global _state
    if state.mode != "on" or state.launcher is None:
        return state
    identity = _launcher_identity(state.launcher)
    if identity == state.launcher_id:
        return state
    version = _launcher_version(state.launcher)
    if version is None:
        logger.warning("systemd-run changed, version unknown; jobs run in the server cgroup")
        new = replace(state, mode="fallback", launcher_id=identity)
    else:
        new = replace(
            state,
            no_expand=version >= EXPAND_ENVIRONMENT_MIN_VERSION,
            launcher_id=identity,
        )
    with _lock:
        if _state is state:
            _state = new
            return new
        return _state or new


def _current() -> _State:
    global _state, _last_probe
    state = _state
    if state is None:
        with _lock:
            state = _state
            if state is None:
                state = _detect()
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


def wrap_argv(
    argv: list[str],
    *,
    unit: str | None = None,
    gate_fd: int | None = None,
    drop_vars: tuple[str, ...] = (),
) -> list[str]:
    """argv prefixed with the systemd-run scope launcher when the mode is "on".

    unit names the scope; gate_fd is an inherited pipe the in-scope gate waits on before it
    execs argv; drop_vars are unset by the gate (names the launcher or shell adds).
    """
    state = _refresh_version(_current())
    if state.mode != "on" or state.launcher is None:
        return argv
    command = ["--"]
    if state.no_expand:
        command = ["--expand-environment=no", *command]
    if unit is not None:
        ident = unit.removeprefix(_UNIT_PREFIX).removesuffix(".scope")
        command = [f"--unit={unit}", f"--description=shell-runner job {ident}", *command]
    if state.server_unit is not None:
        command = [
            "-p",
            f"BindsTo={state.server_unit}",
            "-p",
            f"After={state.server_unit}",
            *command,
        ]
    payload = argv
    if gate_fd is not None:
        payload = [_GATE_SHELL, "-c", _GATE_SCRIPT, str(gate_fd), " ".join(drop_vars), *argv]
    return [*_launcher_argv(state.launcher, command), *payload]


class Launch:
    """One planned spawn: the argv, its scope unit and the gate pipe (both None: unwrapped)."""

    def __init__(
        self,
        argv: list[str],
        unit: str | None = None,
        gate: tuple[int, int] | None = None,
        env: dict[str, str] | None = None,
    ) -> None:
        self.argv = argv
        self.unit = unit
        self.env = env  # launcher environment (None: the caller's job env as is)
        self._read_fd: int | None = None if gate is None else gate[0]
        self._write_fd: int | None = None if gate is None else gate[1]

    @property
    def pass_fds(self) -> tuple[int, ...]:
        return () if self._read_fd is None else (self._read_fd,)

    @property
    def wrapped(self) -> bool:
        return self.unit is not None

    def spawned(self) -> None:
        """The child has its own copy of the gate's read end: close the parent's."""
        if self._read_fd is not None:
            _close_quietly(self._read_fd)
            self._read_fd = None

    def release(self) -> None:
        """Tell the gate to exec the payload."""
        fd, self._write_fd = self._write_fd, None
        if fd is None:
            return
        try:
            os.write(fd, b"go\n")
        except OSError:
            logger.warning("job scope gate is gone; the payload did not start")
        finally:
            _close_quietly(fd)

    def abandon(self) -> None:
        """Close both ends without go-ahead: the gate exits and the payload never runs."""
        self.spawned()
        fd, self._write_fd = self._write_fd, None
        if fd is not None:
            _close_quietly(fd)


def _close_quietly(fd: int) -> None:
    with contextlib.suppress(OSError):
        os.close(fd)


def plan(argv: list[str], ident: str, env: Mapping[str, str]) -> Launch:
    """The spawn of `argv`: scope-wrapped and gated when the mode is "on", else as is.

    The launcher needs the user-bus variables even when the job's allowlist excludes them: it
    gets them from the server's own environment, and the gate removes the ones the job's env
    did not have before it execs the payload.
    """
    if _current().mode != "on":
        return Launch(argv)
    unit = unit_name(ident)
    read_fd, write_fd = os.pipe()
    try:
        os.set_inheritable(read_fd, True)
        os.set_inheritable(write_fd, False)
        launcher_env = dict(env)
        for var in _BUS_VARS:
            if var not in env and var in os.environ:
                launcher_env[var] = os.environ[var]
        drop = tuple(v for v in (*_GATE_ADDED_VARS, *_BUS_VARS) if v not in env)
        wrapped = wrap_argv(argv, unit=unit, gate_fd=read_fd, drop_vars=drop)
    except BaseException:
        _close_quietly(read_fd)
        _close_quietly(write_fd)
        raise
    if wrapped is argv:  # lost a race with mark_fallback
        _close_quietly(read_fd)
        _close_quietly(write_fd)
        return Launch(argv)
    return Launch(wrapped, unit, (read_fd, write_fd), launcher_env)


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
