"""Run inline and background jobs in their own cgroup scope (issue #270).

Jobs spawned by the server would otherwise sit in the server's cgroup, so job memory pressure
throttles the server (MemoryHigh). With the scope enabled every job argv is prefixed with
``systemd-run --user --scope``: systemd registers a transient scope under ``sr-jobs.slice`` and
then execs the command in place (same PID), so the Popen handle, pipes, pgid and the server's
mount-namespace sandbox are all kept.

Wrapping happens only at spawn; classification, audit and telemetry see the original command.

Modes: "on" (wrapping), "off" (SHELL_RUNNER_JOB_SCOPE=0), "fallback" (wanted, but systemd-run or
the user bus is unavailable: jobs run unwrapped, with one warning).
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import stat
import threading
from typing import Literal

logger = logging.getLogger(__name__)

Mode = Literal["on", "fallback", "off"]

DEFAULT_JOB_SLICE = "sr-jobs.slice"
DEFAULT_DETACHED_SLICE = "sr-detached.slice"

_SLICE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.slice")
# systemd-run's own failures before the command exec'd (the command never ran).
_SCOPE_FAILED_RE = re.compile(
    r"\AFailed to (start transient scope unit|connect to bus|create bus connection|"
    r"register transient scope)"
)

_lock = threading.Lock()
_mode: Mode | None = None
_systemd_run: str | None = None


def _slice_from_env(var: str, default: str) -> str:
    value = os.environ.get(var)
    if value is None or value == "":
        return default
    if _SLICE_RE.fullmatch(value):
        return value
    logger.warning("%s=%r is not a valid slice name; using %s", var, value, default)
    return default


def job_slice() -> str:
    return _slice_from_env("SHELL_RUNNER_JOB_SLICE", DEFAULT_JOB_SLICE)


def detached_slice() -> str:
    return _slice_from_env("SHELL_RUNNER_DETACHED_SLICE", DEFAULT_DETACHED_SLICE)


def _bus_reachable() -> bool:
    if os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        return True
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if not runtime:
        return False
    try:
        return stat.S_ISSOCK(os.stat(os.path.join(runtime, "bus")).st_mode)
    except OSError:
        return False


def _detect() -> tuple[Mode, str | None]:
    if os.environ.get("SHELL_RUNNER_JOB_SCOPE", "1").strip() == "0":
        return "off", None
    path = shutil.which("systemd-run")
    if path is None:
        logger.warning(
            "job scope unavailable (systemd-run not found); jobs run in the server cgroup"
        )
        return "fallback", None
    if not _bus_reachable():
        logger.warning("job scope unavailable (no user bus); jobs run in the server cgroup")
        return "fallback", None
    return "on", path


def mode() -> Mode:
    """The job-scope mode, detected once at first use."""
    global _mode, _systemd_run
    if _mode is None:
        with _lock:
            if _mode is None:
                _mode, _systemd_run = _detect()
    return _mode


def wrap_argv(argv: list[str]) -> list[str]:
    """argv prefixed with the systemd-run scope launcher when the mode is "on"."""
    if mode() != "on" or _systemd_run is None:
        return argv
    return [
        _systemd_run,
        "--user",
        "--scope",
        "--quiet",
        "--collect",
        f"--slice={job_slice()}",
        "--",
        *argv,
    ]


def is_wrapped(argv: list[str]) -> bool:
    return _systemd_run is not None and bool(argv) and argv[0] == _systemd_run


def mark_fallback(reason: str) -> None:
    """Stop wrapping for later calls (systemd-run itself failed)."""
    global _mode
    with _lock:
        if _mode == "on":
            _mode = "fallback"
            logger.warning("job scope disabled for this process: %s", reason)


def scope_failed(exit_code: int, stderr: bytes) -> bool:
    """True if a finished wrapped run failed inside systemd-run, before the command started."""
    if exit_code == 0:
        return False
    return _SCOPE_FAILED_RE.match(stderr[:200].decode("utf-8", "replace")) is not None


def health() -> dict[str, str]:
    return {"mode": mode(), "job_slice": job_slice(), "detached_slice": detached_slice()}


def reset_for_tests() -> None:
    global _mode, _systemd_run
    with _lock:
        _mode = None
        _systemd_run = None
