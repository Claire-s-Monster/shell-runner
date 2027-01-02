"""Sandboxed subprocess executor for shell-runner.

Runs commands via /bin/bash with:
- cwd validation (must exist, must be a directory, symlinks resolved)
- env stripping (only allowlisted vars passed through)
- timeout enforcement
- output truncation with overflow files
"""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import errno
import fcntl
import grp
import hashlib
import logging
import os
import pwd
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
import tomllib
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import job_scope, script_store
from .models import MAX_TIMEOUT_S
from .unit_runner import (
    UNPARSEABLE_RESULT,
    SystemdBackend,
    UnitBackend,
    UnitResult,
    build_unit_argv,
    resolve_memory_max,
    resolve_runtime_max_s,
    unit_name,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from contextlib import AbstractContextManager
    from typing import IO

    from .persistence import Persistence

# Exit code of a pinned (approve_script) run whose pinned files changed after they were hashed
PIN_CHANGED_EXIT = -4
PIN_CHANGED_MESSAGE = (
    "shell-runner: a pinned script changed between its approval check and the run (or while "
    "it ran); the run was stopped and its result must not be trusted. Review the script and "
    "approve again.\n"
)


RULE_REVOKED_MESSAGE = (
    "shell-runner: the approval rule that allowed this command was revoked before it ran "
    "(issue #156); it was not run, or was stopped right after it started, and its result "
    "must not be trusted. Approve the command again if it should run.\n"
)


GUARD_ERROR_MESSAGE = (
    "shell-runner: the approval-rule check failed (database error) before the command could "
    "be confirmed as still approved; the run was stopped (fail closed), not because the rule "
    "was revoked. Its result must not be trusted. Retry the command.\n"
)

# decision_path step the audit row of such a run carries (issue #156)
RULE_REVOKED_MARKER = "approval_rule_revoked_before_dispatch"
# decision_path steps of approve_script runs (issues #158, #160): the run executed a sealed
# in-memory copy of the verified store entry (script_store); a pinned file changed and the rule
# was revoked
SEALED_MARKER = "SEALED"
PIN_CHANGED_MARKER = "PIN_CHANGED_RULE_REVOKED"


def seal_refused_message(reason: str) -> str:
    """stderr of an approve_script run refused because its stored copy could not be used."""
    return (
        f"shell-runner: the approved copy of this script in the server's script store could "
        f"not be used ({reason}); the run was refused and did not start. The approval itself "
        "stands: retry, or check the server log.\n"
    )


class _PinChangedError(Exception):
    """A guard reported a change right after spawn; args[0] is the stderr message."""


@dataclass(frozen=True)
class SealPlan:
    """How to run an approve_script command from the stored copy of its script.

    Built by script_pin.seal_plan for the shapes where the copy is the whole story; see there.
    The run executes a sealed memfd (fd N) holding the verified bytes of the store entry.
    kind 'shell': argv = argv_prefix + ['/dev/fd/N'] + args. kind 'python': argv =
    argv_prefix + ['-c', _PYTHON_BOOT, N, store_path, script_path, dirname(real_path)] + args.
    """

    kind: str  # 'shell' | 'python'
    argv_prefix: tuple[str, ...]  # the interpreter (absolute path) and its reproduced options
    script_path: str  # absolute path of the script as the command names it
    real_path: str  # its realpath: the original (the pin's path-map key)
    sha256: str  # the pinned digest of the original, and the stored copy's name
    store_path: str  # the script_store entry the run executes
    args: tuple[str, ...] = ()
    argv0: str = ""  # the script operand as the command spells it (sys.argv[0]); "" = script_path


class SealError(Exception):
    """Base of the failures to provide the stored copy."""


class SealMismatchError(SealError):
    """The original's bytes are not the pinned ones: a pin-guard trip, the run must not start."""


class SealUnavailableError(SealError):
    """The store copy cannot be read, written or sealed right now (EIO, EINTR, a full or
    read-only store, no memfd sealing, any unexpected error): the run is refused, the rule is
    kept."""


class SealTamperedError(SealError):
    """The store copy exists but is not the pinned bytes: the run is refused and logged; the
    rule is kept (the original may well be fine)."""


_SEAL_MAX_BYTES = script_store.MAX_ENTRY_BYTES

# memfd seals (linux/fcntl.h); the fcntl module only exports them from Python 3.12 on
_F_ADD_SEALS = getattr(fcntl, "F_ADD_SEALS", 1033)
_SEAL_FLAGS = (
    getattr(fcntl, "F_SEAL_SEAL", 0x1)
    | getattr(fcntl, "F_SEAL_SHRINK", 0x2)
    | getattr(fcntl, "F_SEAL_GROW", 0x4)
    | getattr(fcntl, "F_SEAL_WRITE", 0x8)
)
_MFD_CLOEXEC = 0x1
_MFD_ALLOW_SEALING = 0x2

# Runs the sealed copy under `python -c` (sys.argv = ['-c', FD, STORE, SCRIPT, DIR, args...]).
# The code is read from the inherited memfd FD (never from STORE) and compiled with STORE as
# its file name. A fresh __main__ module (what runpy.run_path would build: __file__ = STORE,
# __spec__ / __loader__ / __cached__ None, builtins dict) replaces the -c one, so
# multiprocessing spawn / forkserver children re-run STORE (the residual window: they read the
# store entry, not the memfd). sys.argv[0] is the original SCRIPT path, and DIR, the original's
# directory, replaces the cwd entry of sys.path like `python script.py` (not under -I / -P).
_PYTHON_BOOT = """\
def _boot():
    import builtins, os, sys, types
    fd, store, script, here = sys.argv[1:5]
    fd = int(fd)
    chunks, offset = [], 0
    while chunk := os.pread(fd, 1 << 20, offset):
        chunks.append(chunk)
        offset += len(chunk)
    os.close(fd)
    code = compile(b"".join(chunks), store, "exec", dont_inherit=True)
    boot_main = sys.modules["__main__"]  # the -c module stays alive while the script runs
    main = types.ModuleType("__main__")
    main.__file__ = store
    main.__cached__ = None
    main.__spec__ = None
    main.__loader__ = None
    main.__builtins__ = builtins.__dict__
    sys.modules["__main__"] = main
    sys.argv[:5] = [script]
    isolated = sys.flags.isolated or getattr(sys.flags, "safe_path", False)
    if not isolated and sys.path and sys.path[0] == "":
        sys.path[0] = here
    del chunks
    exec(code, vars(main))
_boot()
"""


_TRANSIENT_IO_ERRNOS = frozenset({errno.EIO, errno.EINTR})


def _seal_io_error(what: str, exc: OSError) -> SealError:
    """A transient I/O error (EIO, EINTR) says nothing about the script's bytes: the copy is
    unavailable. Any other error means the original is gone or unreadable (a mismatch)."""
    if exc.errno in _TRANSIENT_IO_ERRNOS:
        return SealUnavailableError(f"{what}: {exc}")
    return SealMismatchError(f"{what}: {exc}")


class _NotPlainFileError(Exception):
    """The file to copy is not a regular file, or larger than any pinned script."""


def _read_plain_file(path: str) -> bytes:
    """All bytes of the regular file `path`, read from one O_RDONLY|O_NOFOLLOW descriptor.

    OSError: it cannot be opened (ELOOP for a symlink) or read. _NotPlainFileError: not a
    regular file, or larger than _SEAL_MAX_BYTES.
    """
    src = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(src).st_mode):
            raise _NotPlainFileError(f"{path} is not a regular file")
        chunks: list[bytes] = []
        total = 0
        while chunk := os.read(src, 1 << 20):
            total += len(chunk)
            if total > _SEAL_MAX_BYTES:
                raise _NotPlainFileError(f"{path} grew beyond the pinned size limit")
            chunks.append(chunk)
    finally:
        os.close(src)
    return b"".join(chunks)


def _read_original(plan: SealPlan) -> bytes:
    """The original's bytes, when they hash to plan.sha256.

    SealMismatchError: the original is gone, a symlink, not a regular file, too large, or other
    bytes. SealUnavailableError: a transient I/O error.
    """
    try:
        data = _read_plain_file(plan.real_path)
    except OSError as exc:
        raise _seal_io_error(f"cannot read {plan.real_path}", exc) from exc
    except _NotPlainFileError as exc:
        raise SealMismatchError(str(exc)) from exc
    if hashlib.sha256(data).hexdigest() != plan.sha256:
        raise SealMismatchError(f"{plan.real_path}: the script's bytes are not the pinned ones")
    return data


def _check_entry(plan: SealPlan) -> bool:
    """Whether the store entry is there and verified (False: missing). SealTamperedError /
    SealUnavailableError otherwise."""
    try:
        script_store.verify_entry(plan.store_path, plan.sha256)
    except FileNotFoundError:
        return False
    except script_store.EntryTamperedError as exc:
        raise SealTamperedError(str(exc)) from exc
    except OSError as exc:
        if exc.errno in _TRANSIENT_IO_ERRNOS:
            raise SealUnavailableError(f"cannot read {plan.store_path}: {exc}") from exc
        raise SealTamperedError(f"cannot read {plan.store_path}: {exc}") from exc
    return True


def _write_entry(plan: SealPlan, data: bytes) -> None:
    try:
        script_store.write_entry(plan.store_path, data, plan.sha256)
    except OSError as exc:
        raise SealUnavailableError(f"cannot write {plan.store_path}: {exc}") from exc


def store_script(plan: SealPlan) -> None:
    """approve_script: put the original's pinned bytes into the store (once per digest).

    The original is read and checked against the pin first (SealMismatchError otherwise); an
    existing entry that verifies is kept, anything else is (re)written atomically.
    SealUnavailableError: the store cannot be written.
    """
    data = _read_original(plan)
    try:
        if _check_entry(plan):
            return
    except SealError:
        pass  # a broken or unreadable entry is replaced by the verified bytes
    _write_entry(plan, data)


def prepare_store_entry(plan: SealPlan) -> None:
    """Make sure the run can execute plan.store_path: the entry must hash to plan.sha256.

    A missing entry (a rule from before the store, a wiped store) is re-created, but only from
    an original whose bytes hash to the pin; otherwise SealMismatchError (a pin trip: the rule
    is revoked). SealTamperedError: the entry holds other bytes. SealUnavailableError: a
    transient error, or the entry cannot be re-created. Any unexpected error is unavailable.
    """
    try:
        if not _check_entry(plan):
            _write_entry(plan, _read_original(plan))
    except SealError:
        raise
    except Exception as exc:
        raise SealUnavailableError(f"preparing the stored copy failed: {exc}") from exc


def _memfd_create(name: str, flags: int) -> int:
    """memfd_create(2): os.memfd_create where Python has it, else libc's (some builds, e.g.
    conda's, lack the os function). OSError when the kernel or libc has none."""
    create = getattr(os, "memfd_create", None)
    if create is not None:
        return int(create(name, flags))
    libc = ctypes.CDLL(None, use_errno=True)
    fn = getattr(libc, "memfd_create", None)
    if fn is None:
        raise OSError(errno.ENOSYS, "memfd_create is not available")
    fn.argtypes = [ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    fd = int(fn(name.encode(), flags))
    if fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return fd


def _sealed_copy(data: bytes, plan: SealPlan) -> int:
    """`data` in a memfd sealed against write, grow, shrink and further sealing, re-hashed
    from offset 0 after sealing; returns its fd (O_CLOEXEC; the caller closes it).

    SealTamperedError: the sealed bytes are not plan.sha256. SealUnavailableError: memfd or
    sealing is unavailable, or any other failure. The fd is closed on every failure.
    """
    try:
        fd = _memfd_create("shell-runner-script", _MFD_ALLOW_SEALING | _MFD_CLOEXEC)
    except Exception as exc:
        raise SealUnavailableError(f"memfd_create failed: {exc}") from exc
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view) :]
        fcntl.fcntl(fd, _F_ADD_SEALS, _SEAL_FLAGS)
        digest = hashlib.sha256()
        offset = 0
        while chunk := os.pread(fd, 1 << 20, offset):
            digest.update(chunk)
            offset += len(chunk)
        if digest.hexdigest() != plan.sha256:
            raise SealTamperedError(f"store entry {plan.store_path} does not hash to its name")
    except SealError:
        os.close(fd)
        raise
    except Exception as exc:
        os.close(fd)
        raise SealUnavailableError(f"sealing the script copy failed: {exc}") from exc
    except BaseException:
        os.close(fd)
        raise
    return fd


def _entry_copy(plan: SealPlan) -> int:
    """Read the store entry once and return a sealed memfd holding exactly those bytes, checked
    against plan.sha256 after sealing (see _sealed_copy). A rewrite of the entry after this
    point cannot change what the run's main process executes.

    SealTamperedError: the entry is gone, a symlink, not a regular file or other bytes.
    SealUnavailableError: a transient I/O error (EIO, EINTR), no memfd sealing, anything else.
    """
    try:
        data = _read_plain_file(plan.store_path)
    except OSError as exc:
        if exc.errno in _TRANSIENT_IO_ERRNOS:
            raise SealUnavailableError(f"cannot read {plan.store_path}: {exc}") from exc
        raise SealTamperedError(f"cannot read {plan.store_path}: {exc}") from exc
    except _NotPlainFileError as exc:
        raise SealTamperedError(str(exc)) from exc
    except Exception as exc:
        raise SealUnavailableError(f"reading the stored copy failed: {exc}") from exc
    return _sealed_copy(data, plan)


@dataclass
class _Spawn:
    """argv of one spawn, and the sealed memfd it inherits (None: the plain bash -c run)."""

    argv: list[str]
    fd: int | None = None
    sealed: bool = False

    @property
    def pass_fds(self) -> tuple[int, ...]:
        return () if self.fd is None else (self.fd,)

    def close(self) -> None:
        """Close the parent's copy of the fd (the child has its own after the spawn)."""
        if self.fd is not None:
            with contextlib.suppress(OSError):
                os.close(self.fd)
            self.fd = None


def _sealed_argv(plan: SealPlan, fd: int) -> list[str]:
    if plan.kind == "python":
        here = os.path.dirname(plan.real_path)
        boot = [_PYTHON_BOOT, str(fd), plan.store_path, plan.argv0 or plan.script_path, here]
        return [*plan.argv_prefix, "-c", *boot, *plan.args]
    return [*plan.argv_prefix, f"/dev/fd/{fd}", *plan.args]


def _prepare_spawn(command: str, seal: SealPlan | None) -> _Spawn:
    """argv for `command`, executing a sealed in-memory copy of the stored script when `seal`
    is given (the returned _Spawn owns the fd: spawn with pass_fds, then close()).

    SealError propagates (the run must not start): a mismatch of the original trips the pin,
    a tampered or unavailable store copy (or no memfd sealing) refuses the run without
    revoking anything.
    """
    if seal is None:
        return _Spawn(["/bin/bash", "-c", command])
    prepare_store_entry(seal)
    fd = _entry_copy(seal)
    return _Spawn(_sealed_argv(seal, fd), fd, sealed=True)


async def _prepare_spawn_async(command: str, seal: SealPlan | None) -> _Spawn:
    """_prepare_spawn in a thread. When the caller is cancelled meanwhile, the thread still
    finishes; the sealed fd it returns is closed then, so a cancelled run leaks nothing."""
    task = asyncio.ensure_future(asyncio.to_thread(_prepare_spawn, command, seal))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:

        def _close_late(done: asyncio.Future[_Spawn]) -> None:
            if not done.cancelled() and done.exception() is None:
                done.result().close()

        task.add_done_callback(_close_late)
        raise


def _seal_refusal(exc: SealError) -> str:
    """Log a refused run and return its stderr message (non-mismatch SealErrors only)."""
    if isinstance(exc, SealTamperedError):
        logger.error("approve_script run refused: the stored script copy was tampered: %s", exc)
    else:
        logger.warning("approve_script run refused: the stored script copy is unavailable: %s", exc)
    return seal_refused_message(str(exc))


def _notify_trip(on_pin_trip: Callable[[], None] | None) -> None:
    """Tell the owner of the approval that a pinned script no longer matches its pin."""
    if on_pin_trip is None:
        return
    try:
        on_pin_trip()
    except Exception:
        logger.exception("pin-trip handler failed; the run still fails closed")


def _guard_stop_message(
    pin_guard: Callable[[], bool] | None, epoch_guard: Callable[[], bool] | None
) -> str | None:
    """The message of the guard that forbids the run (None: both allow it).

    epoch_guard (rule revoked since the match) is cheap and checked first; pin_guard
    re-hashes the pinned files.
    """
    if epoch_guard is not None:
        try:
            allowed = epoch_guard()
        except Exception:
            logger.exception("rule epoch guard failed; stopping the run (fail closed)")
            return GUARD_ERROR_MESSAGE
        if not allowed:
            return RULE_REVOKED_MESSAGE
    if pin_guard is not None and not pin_guard():
        return PIN_CHANGED_MESSAGE
    return None


class RevocationGuard:
    """An epoch guard whose final check can be serialized against revocation commits.

    barrier() (Persistence.revocation_barrier) holds the database write lock: while it is held
    no revocation, from this process or another one on the same database, can commit.

    The check is split: `precheck` (filesystem / NSS lookups, unbounded) runs before the
    barrier; `check` (the cheap database revocation check) is all that runs inside it.

    `epoch` (the revocation counter, any rule or trusted-PATH-dir revocation bumps it) is read
    before the precheck and compared again under the barrier: if it moved, the precheck may
    be stale (a PATH-trust revocation commits no script-rule change), so it is redone.

    The barrier yields the connection that holds the write lock (or None); the checks run
    inside it take that connection, so they open no second one while the lock is held.
    """

    def __init__(
        self,
        check: Callable[..., bool],
        barrier: Callable[[], AbstractContextManager[Any]],
        precheck: Callable[[], bool] | None = None,
        epoch: Callable[..., int] | None = None,
    ) -> None:
        self._check = check
        self._precheck = precheck
        self._epoch = epoch
        self.barrier = barrier

    def epoch(self, conn: Any = None) -> int | None:
        """The revocation epoch (None: the guard has no counter and is never retried). `conn`:
        the barrier's connection, when called inside it."""
        if self._epoch is None:
            return None
        return self._epoch() if conn is None else self._epoch(conn)

    def precheck(self) -> bool:
        """The part of the guard that may touch the filesystem or NSS: never call it with the
        barrier held."""
        return self._precheck is None or self._precheck()

    def locked_check(self, conn: Any = None) -> bool:
        """The cheap database check, the only part that may run inside the barrier (`conn`:
        the barrier's connection)."""
        return self._check() if conn is None else self._check(conn)

    def __call__(self) -> bool:
        return self.precheck() and self._check()


_FINAL_CHECK_ATTEMPTS = 3  # precheck rounds when the revocation epoch keeps moving


class _EpochMoved:
    """A revocation committed between the precheck and the barrier: redo the precheck."""


_EPOCH_MOVED = _EpochMoved()


def _final_check(
    epoch_guard: RevocationGuard, action: Callable[[], None] | None = None
) -> str | None:
    """The guard's pre-check, then its database check and `action` under the barrier
    (blocking: off the event loop). Returns the stop message (None: allowed, action ran).

    The epoch is read before the precheck and verified under the barrier; when it moved, the
    barrier is left, the precheck rerun, and the round retried (bounded: then the run is
    refused as revoked). Any failure fails closed, unless `action` already ran (the barrier
    only failed to end). `action` must not spawn anything: it runs under the database lock.
    """
    for _ in range(_FINAL_CHECK_ATTEMPTS):
        try:
            seen = epoch_guard.epoch()
            if not epoch_guard.precheck():
                return RULE_REVOKED_MESSAGE
        except Exception:
            logger.exception("rule epoch guard failed; stopping the run (fail closed)")
            return GUARD_ERROR_MESSAGE
        outcome = _locked_check(epoch_guard, action, seen)
        if not isinstance(outcome, _EpochMoved):
            return outcome
    logger.warning("revocation epoch kept moving; stopping the run (fail closed)")
    return RULE_REVOKED_MESSAGE


def _locked_check(
    epoch_guard: RevocationGuard, action: Callable[[], None] | None, seen: int | None
) -> str | None | _EpochMoved:
    """One barrier round of _final_check."""
    done = False
    try:
        with epoch_guard.barrier() as conn:
            if seen is not None and epoch_guard.epoch(conn) != seen:
                return _EPOCH_MOVED
            if not epoch_guard.locked_check(conn):
                return RULE_REVOKED_MESSAGE
            if action is not None:
                action()
                done = True
    except Exception:
        if done:  # the payload was handed over; only ending the barrier failed
            logger.exception("revocation barrier failed after the release")
            return None
        logger.exception("revocation barrier failed; stopping the run (fail closed)")
        return GUARD_ERROR_MESSAGE
    return None


def _release_guarded(
    launch: job_scope.Launch, epoch_guard: Callable[[], bool] | None
) -> str | None:
    """The final epoch check and the gate release as one step (blocking: off the event loop).

    Under the guard's revocation barrier a revocation either committed before the check (the
    run is refused, the payload never starts) or commits after the payload was handed over.
    The frame minus its terminator is written before the barrier, so the db write lock is
    held only for the check and a 1-byte write. Returns the stop message (None: released).
    A guard without a barrier cannot be serialized against revocations: a gated payload is
    never released on its word (fail closed).
    """
    launch.prewrite()  # a stalled gate times out here, outside the lock (abandoned: exits 126)
    if isinstance(epoch_guard, RevocationGuard):
        return _final_check(epoch_guard, launch.release)
    if epoch_guard is None:
        launch.release()
        return None
    message = _guard_stop_message(None, epoch_guard)
    if message is None:
        logger.error("epoch guard has no revocation barrier; stopping the run (fail closed)")
        return GUARD_ERROR_MESSAGE
    return message


OUTPUT_HEAD_BYTES = 4096
OUTPUT_TAIL_BYTES = 4096
DEFAULT_TIMEOUT_S = 30
# Window a timed-out child gets to run its own cleanup (e.g. lockfile removal)
# after SIGTERM before we escalate to SIGKILL. Module-level so tests can
# monkeypatch it to keep timeout tests fast.
TERMINATE_GRACE_S = 3.0
_GROUP_POLL_S = 0.05  # probe interval while waiting for the whole group to exit

DEFAULT_INLINE_BUDGET_S = 20


def inline_budget_s() -> int:
    """Seconds a command may block the inline/foreground path before it is
    diverted to the background job path (issue #46). 0 disables diverting."""
    raw = os.environ.get("SHELL_RUNNER_INLINE_BUDGET_S", str(DEFAULT_INLINE_BUDGET_S))
    try:
        return max(0, int(raw))
    except ValueError:
        return DEFAULT_INLINE_BUDGET_S


DEFAULT_ENV_PASSTHROUGH = [
    "HOME",
    "USER",
    "PATH",
    "LANG",
    "TERM",
    "XDG_RUNTIME_DIR",  # needed by `systemctl --user` / `journalctl --user`
    "DBUS_SESSION_BUS_ADDRESS",
]

# /opt/conda/bin last (issue #126): appended like the rest, so it never shadows /usr/bin
# tools, and skipped when the dir does not exist. As a default it is also skipped unless
# /opt/conda/bin and its parents are root-owned and not group/world-writable (_root_owned_chain).
_OPT_CONDA_BIN = "/opt/conda/bin"
DEFAULT_EXTRA_PATH = ["~/.pixi/bin", "~/.local/bin", "~/.cargo/bin", _OPT_CONDA_BIN]
_FALLBACK_PATH = "/usr/local/bin:/usr/bin:/bin"


def extra_path_dirs() -> list[str]:
    """User tool dirs appended to the child's PATH (config-session feedback
    2026-10-15). Appended, not prepended, so they never shadow a binary the
    server's PATH already resolves (e.g. the pixi env's python).
    SHELL_RUNNER_EXTRA_PATH (colon-separated) replaces the default
    when set, even to empty (= none). ~ is expanded; missing dirs and dirs
    already on PATH are skipped; order is preserved."""
    on_path = set(os.environ.get("PATH", "").split(":"))
    return [p for p in _configured_extra_dirs() if p not in on_path]


def _configured_extra_dirs() -> list[str]:
    """Expanded, existing, de-duplicated SHELL_RUNNER_EXTRA_PATH / default dirs
    (no already-on-PATH filter)."""
    raw = os.environ.get("SHELL_RUNNER_EXTRA_PATH")
    entries = DEFAULT_EXTRA_PATH if raw is None else raw.split(":")
    dirs: list[str] = []
    for entry in entries:
        if not entry:
            continue
        path = os.path.expanduser(entry)
        if path in dirs or not os.path.isdir(path):
            continue
        if raw is None and path == _OPT_CONDA_BIN and not _root_owned_chain(path):
            logger.debug("skipping default extra PATH dir %s: not root-owned or writable", path)
            continue
        dirs.append(path)
    return dirs


TRUSTED_SYSTEM_BIN_DIRS = [
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
    "/usr/local/sbin",
    "/usr/sbin",
    "/sbin",
]


def trusted_bin_dirs() -> list[str]:
    """Dirs whose binaries the normalizer treats as the bare verb, so
    `/usr/bin/ls` and `ls` share a template (and rules/approvals). System bin
    dirs plus the user tool dirs, normalised but NOT symlink-resolved and NOT
    filtered by what is already on PATH. Only existing dirs are returned."""
    dirs: list[str] = []
    for entry in [*TRUSTED_SYSTEM_BIN_DIRS, *_configured_extra_dirs()]:
        path = os.path.normpath(entry)
        if path not in dirs and os.path.isdir(path):
            dirs.append(path)
    return dirs


def _no_extra_dirs() -> list[str]:
    return []


_extra_dir_provider: Callable[[], list[str]] = _no_extra_dirs


def set_extra_dir_provider(provider: Callable[[], list[str]] | None) -> None:
    """Install the callable returning the DB-trusted PATH dirs (issue #157). It is called on
    every trust check, so a change made by another server on the shared DB applies without a
    restart. None restores the default (no DB dirs)."""
    global _extra_dir_provider  # noqa: PLW0603
    _extra_dir_provider = provider or _no_extra_dirs


def db_extra_dirs() -> list[str]:
    """Realpaths of the DB-trusted PATH dirs. A provider failure yields [] (fail closed: the
    DB dirs then count as untrusted, so a PATH holding one is refused)."""
    try:
        stored = list(_extra_dir_provider())
    except Exception:
        logger.warning("extra PATH dir provider failed; DB dirs untrusted", exc_info=True)
        return []
    dirs: list[str] = []
    for entry in stored:
        real = os.path.realpath(entry)
        # the same rules as when the dir was added: it (or a parent) may have become
        # writable by others since
        why = unsafe_chain_reason(real)
        if why is not None:
            logger.warning("trusted PATH dir %s is unsafe now, untrusted: %s", entry, why)
            continue
        dirs.append(real)
    return dirs


def server_env_bin_dirs() -> list[str]:
    """The running interpreter's own bin dirs (issue #157): dirname(realpath(sys.executable))
    and <sys.prefix>/bin, realpath-normalised and de-duplicated."""
    dirs: list[str] = []
    for entry in (
        os.path.dirname(os.path.realpath(sys.executable)),
        os.path.join(sys.prefix, "bin"),
    ):
        real = os.path.realpath(entry)
        if real not in dirs:
            dirs.append(real)
    return dirs


def _configured_extra_entries() -> list[str]:
    """Expanded SHELL_RUNNER_EXTRA_PATH / default entries whether or not they exist, so a
    configured-but-missing dir is trusted like the ones _build_env appends."""
    raw = os.environ.get("SHELL_RUNNER_EXTRA_PATH")
    entries = DEFAULT_EXTRA_PATH if raw is None else raw.split(":")
    return [os.path.expanduser(e) for e in entries if e]


def _literal_trusted_dirs() -> set[str]:
    """Normalised system and configured dirs, trusted by name (symlinks included)."""
    return {os.path.normpath(d) for d in [*TRUSTED_SYSTEM_BIN_DIRS, *_configured_extra_entries()]}


def static_trusted_path_dirs() -> set[str]:
    """Realpaths of the PATH dirs trusted without the DB: system, configured, server env bin."""
    return {os.path.realpath(d) for d in _literal_trusted_dirs()} | set(server_env_bin_dirs())


def _stat_path(path: str) -> os.stat_result:
    return os.stat(path)


def _writable_by_server(path: str) -> bool:
    return os.access(path, os.W_OK)


_ACL_XATTR = "system.posix_acl_access"
_NO_ACL_ERRNOS = frozenset({errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS})


def has_extended_acl(path: str) -> bool:
    """Whether `path` carries a POSIX access ACL. The kernel stores the xattr only when the
    ACL goes beyond the base mode bits, so its presence means another user or group may have
    write access the mode does not show. A missing xattr, an unsupporting filesystem or a
    missing path count as no ACL; any other error fails closed."""
    getxattr = getattr(os, "getxattr", None)
    if getxattr is None:
        return False
    try:
        getxattr(path, _ACL_XATTR)
    except OSError as exc:
        return exc.errno not in _NO_ACL_ERRNOS and exc.errno != errno.ENOENT
    return True


def private_group(uid: int, gid: int) -> bool:
    """Whether `gid` is `uid`'s own primary group with nobody else in it. Unsure: False."""
    try:
        if pwd.getpwuid(uid).pw_gid != gid or grp.getgrgid(gid).gr_mem:
            return False
        return all(p.pw_gid != gid or p.pw_uid == uid for p in pwd.getpwall())
    except (KeyError, OSError):
        return False


_OVERFLOW_UID_FILE = "/proc/sys/kernel/overflowuid"
_DEFAULT_OVERFLOW_UID = 65534


# An overflow-uid owner is trusted only below these prefixes (and on a read-only mount): the
# mount is read-only per namespace, so a real host user the namespace cannot map might still
# write the dir from outside it. On a sane system host non-root users own nothing under these
# prefixes, so there the unmapped owner is root.
_SYSTEM_PREFIXES = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/opt")


def _under_system_prefix(path: Path | str) -> bool:
    """Whether the realpath of `path` is a system prefix or below one. `/` counts too: every
    chain ends there, and it holds nothing but the prefixes themselves."""
    real = os.path.realpath(str(path))
    return real == "/" or any(real == p or real.startswith(p + "/") for p in _SYSTEM_PREFIXES)


def _overflow_uid() -> int:
    """The uid the kernel shows for files whose owner is unmapped in this user namespace.
    Read on every call (cheap), so a changed setting is never stale."""
    try:
        with open(_OVERFLOW_UID_FILE) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return _DEFAULT_OVERFLOW_UID


def _statvfs_flags(path: str) -> int:
    return os.statvfs(path).f_flag


def _read_only_mount(path: str) -> bool:
    try:
        return bool(_statvfs_flags(path) & os.ST_RDONLY)
    except OSError:
        return False


def _system_owner_ok(path: Path | str, st: os.stat_result) -> bool:
    """Whether `path` is owned by root. Under PrivateUsers=yes root shows as the overflow uid;
    that counts only on a read-only mount (ProtectSystem=strict) AND below a system prefix:
    the mount is read-only per namespace, and an unmapped owner may be a real host user who
    can write the dir from outside it. If the server itself runs as the overflow uid, an
    overflow owner is indistinguishable from the server and is never trusted."""
    if st.st_uid == 0:
        return True
    overflow = _overflow_uid()
    if st.st_uid != overflow or os.geteuid() == overflow:
        return False
    return _read_only_mount(str(path)) and _under_system_prefix(path)


def unsafe_dir_reason(part: Path | str, st: os.stat_result) -> str | None:
    """Why dir `part` (a trusted PATH dir or one of its parents, with stat result `st`) makes
    executables below it replaceable by others (issue #157), else None."""
    if st.st_mode & stat.S_IWOTH:
        return f"{part} is world-writable, so anyone could replace executables there"
    euid = os.geteuid()
    unmapped_server = st.st_uid == euid and euid == _overflow_uid()  # not provably the server
    if (st.st_uid != euid or unmapped_server) and not _system_owner_ok(part, st):
        return f"{part} is owned by uid {st.st_uid}, neither root nor the server's user"
    if st.st_mode & stat.S_IWGRP and not private_group(st.st_uid, st.st_gid):
        return f"{part} is group-writable by a group other than its owner's private group"
    if has_extended_acl(str(part)):
        return f"{part} has an extended POSIX ACL that may grant others write access"
    return None


def unsafe_chain_reason(real: str) -> str | None:
    """Why `real` or one of its parents fails unsafe_dir_reason (or cannot be stat'ed)."""
    path = Path(real)
    for part in (path, *path.parents):
        try:
            st = _stat_path(str(part))
        except OSError:
            return f"cannot stat {part}"
        why = unsafe_dir_reason(part, st)
        if why is not None:
            return why
    return None


def _root_owned_chain(real: str) -> bool:
    """Whether `real` and every parent up to / are root-owned and neither group- nor
    world-writable (no ACL either): the server uid cannot change anything in them."""
    path = real
    while True:
        try:
            st = _stat_path(path)
        except OSError:
            return False
        if (
            not _system_owner_ok(path, st)
            or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
            or has_extended_acl(path)
        ):
            return False
        parent = os.path.dirname(path)
        if parent == path:
            return True
        path = parent


_MAX_SYMLINK_HOPS = 40


def path_entry_real(entry: str) -> str | None:
    """The physical path of an absolute PATH entry, or None when it cannot be relied on.

    Every component is walked, including those of symlink targets (and `..` inside them): if
    a symlink sits in a dir the server uid can write, the server could repoint it, so the
    entry is None. An entry whose own text has `..` components is refused too, since the
    shell resolves it physically after any symlink before it. A repoint between this check
    and the spawn stays a TOCTOU window that the pre-spawn re-check only narrows (#158/#160).
    """
    parts = entry.split("/")
    if ".." in parts:
        return None
    pending = [p for p in reversed(parts) if p and p != "."]
    current = "/"
    hops = 0
    while pending:
        part = pending.pop()
        if part == "..":  # only from a symlink target: `current` is already physical
            current = os.path.dirname(current)
            continue
        nxt = os.path.join(current, part)
        if os.path.islink(nxt):
            hops += 1
            if hops > _MAX_SYMLINK_HOPS or _writable_by_server(current):
                return None
            try:
                target = os.readlink(nxt)
            except OSError:
                return None
            if target.startswith("/"):
                current = "/"
            pending.extend(p for p in reversed(target.split("/")) if p and p != ".")
            continue
        current = nxt
    return current


def untrusted_path_dirs() -> list[str]:
    """Absolute spawn PATH entries outside the trusted set, order-preserving, de-duplicated
    (issue #157). Trusted: system and configured dirs (even if missing), the server's env bin,
    the DB list and dirs only root can change. Non-literal entries are judged by realpath, and
    only when no symlink on their path is repointable by the server uid. Relative or empty
    entries are not listed here (script_pin refuses those separately)."""
    literal = _literal_trusted_dirs()
    trusted = static_trusted_path_dirs() | set(db_extra_dirs())
    out: list[str] = []
    for entry in spawn_path().split(":"):
        if not entry.startswith("/") or entry in out:
            continue
        if ".." not in entry.split("/") and os.path.normpath(entry) in literal:
            continue  # `..` entries skip the by-name shortcut: path_entry_real refuses them
        real = path_entry_real(entry)
        if real is None or not (real in trusted or _root_owned_chain(real)):
            out.append(entry)
    return out


def resolve_trusted_executable(name: str) -> str | None:
    """Realpath of the file the spawn PATH would run for the bare command `name`, but only
    when that resolution is provably trusted; None otherwise (fail closed). Used by rules
    that bind a verb by basename (codex-gate, #255), where a same-named executable in an
    earlier, writable PATH dir would otherwise run unprompted.

    Walks spawn_path() in order. An empty or relative entry, or an untrusted entry
    (untrusted_path_dirs) at or before the first hit, refuses. The hit's realpath must sit in
    a dir chain nobody else can write, and be owned by root or the server user and not
    group/world-writable."""
    if not name or "/" in name:
        return None
    untrusted = set(untrusted_path_dirs())
    for entry in spawn_path().split(":"):
        if not entry.startswith("/") or entry in untrusted:
            return None
        cand = os.path.join(entry, name)
        if not (os.path.isfile(cand) and os.access(cand, os.X_OK)):
            continue
        real = os.path.realpath(cand)
        try:
            st = _stat_path(real)
        except OSError:
            return None
        if unsafe_chain_reason(os.path.dirname(real)) is not None:
            return None
        if st.st_uid not in (0, os.geteuid()) or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return None
        return real
    return None


def _build_env(env_passthrough: list[str] | None) -> dict[str, str]:
    """Restricted child environment: allowlisted vars, plus extra PATH dirs."""
    allowed = env_passthrough if env_passthrough is not None else DEFAULT_ENV_PASSTHROUGH
    env = {k: v for k, v in os.environ.items() if k in allowed}
    if "PATH" in allowed:
        extra = extra_path_dirs()
        if extra:
            env["PATH"] = ":".join([env.get("PATH", _FALLBACK_PATH), *extra])
    return env


def spawn_path() -> str:
    """The PATH a spawned command searches (the default child environment's PATH)."""
    # fallback only when PATH is absent: a present-but-empty PATH must stay visible so the
    # empty-entry refusal in script_pin fires (fail closed)
    return _build_env(None).get("PATH", _FALLBACK_PATH)


_OVERFLOW_DIR = Path("/tmp/shell-runner-overflow")  # noqa: S108

logger = logging.getLogger(__name__)

_cwd_roots_lock = threading.Lock()
_CWD_ROOTS: list[Path] = []


_CWD_ROOTS_ERROR: str | None = None


class CwdRootsConfigError(ValueError):
    """The cwd-roots configuration exists but is unreadable or invalid."""


def _absolute_root(raw: object, source: str) -> Path:
    if not isinstance(raw, str) or not raw or not os.path.isabs(raw):  # noqa: PTH117
        raise CwdRootsConfigError(f"{source}: root must be an absolute path string, got {raw!r}")
    return Path(raw).resolve()


def _toml_roots() -> list[Path]:
    """Roots from cwd-roots.toml. A missing file yields []; an existing file that
    cannot be read, parsed or validated raises CwdRootsConfigError."""
    xdg_config = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    toml_path = Path(xdg_config) / "shell-runner" / "cwd-roots.toml"
    if not toml_path.exists():
        return []
    try:
        with toml_path.open("rb") as fh:
            data = tomllib.load(fh)
        raw_roots = data.get("roots", [])
        if not isinstance(raw_roots, list):
            raise CwdRootsConfigError(f"'roots' must be a list, got {type(raw_roots).__name__}")  # noqa: TRY301
        return [_absolute_root(raw, "roots") for raw in raw_roots]
    except Exception as exc:  # noqa: BLE001
        raise CwdRootsConfigError(f"invalid cwd-roots config {toml_path}: {exc}") from exc


def _load_cwd_roots() -> list[Path]:
    """Load the allowed cwd roots from all configured sources and return a deduplicated list.

    Raises CwdRootsConfigError if the TOML file exists but is invalid, or an env
    value is not an absolute path (fail closed; see reload_cwd_roots).

    Precedence (union, later sources do not override — all are merged):
      1. TOML file at ${XDG_CONFIG_HOME:-$HOME/.config}/shell-runner/cwd-roots.toml
      2. SHELL_RUNNER_CWD_ROOTS env var (colon-separated)
      3. SHELL_RUNNER_CWD_ROOT env var (legacy single-path)
      4. Fallback: [cwd] when all three are empty
    """
    paths: list[Path] = _toml_roots()

    # 2. SHELL_RUNNER_CWD_ROOTS (colon-separated list)
    roots_env = os.environ.get("SHELL_RUNNER_CWD_ROOTS", "")
    if roots_env:
        for part in roots_env.split(":"):
            part = part.strip()
            if part:
                paths.append(_absolute_root(part, "SHELL_RUNNER_CWD_ROOTS"))

    # 3. SHELL_RUNNER_CWD_ROOT (legacy single-path)
    root_env = os.environ.get("SHELL_RUNNER_CWD_ROOT", "")
    if root_env:
        paths.append(_absolute_root(root_env, "SHELL_RUNNER_CWD_ROOT"))

    # 4. Fallback to cwd when all sources are empty
    if not paths:
        paths.append(Path(os.getcwd()).resolve())

    # Deduplicate while preserving order
    seen: set[Path] = set()
    result: list[Path] = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            result.append(p)
    return result


def reload_cwd_roots() -> list[Path]:
    """Reload allowed cwd roots from all configured sources.

    Thread-safe via module-level lock. Safe to call from a signal handler
    dispatched onto the asyncio event loop (not a raw OS signal handler).
    """
    global _CWD_ROOTS, _CWD_ROOTS_ERROR
    try:
        new_roots = _load_cwd_roots()
        error = None
    except CwdRootsConfigError as exc:
        logger.error("cwd-roots config invalid; refusing all executions: %s", exc)
        new_roots, error = [], str(exc)
    with _cwd_roots_lock:
        _CWD_ROOTS = new_roots
        _CWD_ROOTS_ERROR = error
    return new_roots


def cwd_roots_error() -> str | None:
    """Current cwd-roots config error (None when healthy); surfaced by shell_health."""
    with _cwd_roots_lock:
        return _CWD_ROOTS_ERROR


def current_cwd_roots() -> list[Path]:
    """Snapshot of the current allowed cwd roots (shell_monitor's log_path allowlist)."""
    with _cwd_roots_lock:
        return list(_CWD_ROOTS)


def job_dir_base() -> Path:
    """Root directory of per-job log dirs (public for shell_monitor)."""
    return _job_dir_base()


# Initialise on import
reload_cwd_roots()


@dataclass(frozen=True)
class ExecutionResult:
    exit_code: int  # -1 timeout, -2 signal, -3 cwd_jail violation
    stdout: str
    stderr: str
    stdout_full_path: str | None
    stderr_full_path: str | None
    duration_ms: int
    timed_out: bool
    # issue #156: stopped (or never spawned) because its approving rule was revoked
    rule_revoked: bool = False
    # issues #158/#160: an approve_script run stopped (or never spawned) because a pinned file
    # no longer matched its pin; the server revokes the rule. sealed: it ran the stored copy.
    pin_changed: bool = False
    sealed: bool = False


def _build_truncated(raw: bytes, head: int, tail: int) -> tuple[str, bool]:
    """Decode raw bytes to text, truncating with a marker if it exceeds
    head+tail. Returns (text, was_truncated). Pure — performs no I/O — so
    execute() (overflow file) and job_result() (existing job log path) can
    share identical marker text while differing in what they point
    stdout_full_path/stderr_full_path at.
    """
    if len(raw) <= head + tail:
        return raw.decode("utf-8", errors="replace"), False
    head_str = raw[:head].decode("utf-8", errors="replace")
    tail_str = raw[-tail:].decode("utf-8", errors="replace")
    omitted = len(raw) - head - tail
    truncated = f"{head_str}\n...truncated {omitted} bytes...\n{tail_str}"
    return truncated, True


def _truncate_output(
    raw: bytes,
    head: int,
    tail: int,
    overflow_path: Path | None,
) -> tuple[str, str | None]:
    text, was_truncated = _build_truncated(raw, head, tail)
    if not was_truncated:
        return text, None
    if overflow_path is not None:
        overflow_path.write_bytes(raw)
    return text, str(overflow_path) if overflow_path is not None else None


def resolve_cwd(cwd: str) -> tuple[Path | None, str | None]:
    """Resolve cwd once and validate it, returning (resolved, None) on success
    or (None, error_message) on failure.

    Callers MUST use the returned path rather than re-deriving it with their own
    realpath() call. Re-deriving opens a TOCTOU window: a symlink component
    swapped between validation and use would let the process run in a directory
    that was never validated. Resolving once and threading the validated value
    through is what closes it.
    """
    resolved = Path(os.path.realpath(cwd))  # noqa: PTH113
    if cwd_roots_error() is not None:
        reload_cwd_roots()  # config may have been fixed since; recover without a restart
    with _cwd_roots_lock:
        config_error = _CWD_ROOTS_ERROR
        current_roots = list(_CWD_ROOTS)
    if config_error is not None:
        return None, f"cwd roots config error, refusing all executions: {config_error}"
    if not any(resolved.is_relative_to(r) for r in current_roots):
        sorted_roots = sorted(str(r) for r in current_roots)
        return None, f"cwd escapes allowed root(s) {sorted_roots}: {cwd}"
    if not resolved.exists():
        return None, f"cwd does not exist: {cwd}"
    if not resolved.is_dir():
        return None, f"cwd is not a directory: {cwd}"
    return resolved, None


def validate_cwd(cwd: str) -> str | None:
    """Return a human-readable error message if cwd is unusable, else None.

    Shared by execute(), execute_background(), and the T3/T4 prompt-creation
    path in server.py so that a command whose cwd can never be honoured is
    rejected at classify/prompt time rather than after an approval token has
    already been spent on it (issue #36).

    This is the error-only view of resolve_cwd() for callers that only need
    the failure message and do not need the resolved path itself.
    """
    _, error = resolve_cwd(cwd)
    return error


def _signal_group(pid: int, sig: int) -> None:
    """Send sig to the process group led by child pid, falling back to the bare pid.

    Never signals shell-runner's own process group (see _child_pgid). The
    group is addressed as pgid == pid, not via getpgid(pid), so it still works
    after the leader was reaped while descendants remain. Swallows
    ProcessLookupError (the group may already be gone); PermissionError is
    logged at warning level, since the group then keeps running.
    """
    pgid = _child_pgid(pid)
    if pgid is None:
        logger.warning(
            "Child pid %d is shell-runner's own process group; "
            "signalling pid directly instead of killpg",
            pid,
        )
    try:
        if pgid is not None:
            os.killpg(pgid, sig)
        else:
            os.kill(pid, sig)
    except ProcessLookupError:
        pass
    except PermissionError:
        logger.warning("Permission denied signalling pid/group %d with signal %d", pid, sig)


def _child_pgid(pid: int) -> int | None:
    """The process group of a child spawned with start_new_session=True.

    Such a child is its own session and group leader, so pgid == pid by
    construction. Computing it instead of calling getpgid(pid) keeps it valid
    after the leader has exited and been reaped while descendants still hold
    the group (a pgid stays reserved while any member exists). Returns None
    only when pid is shell-runner's own group, which must never be killpg'd.
    """
    return None if pid == os.getpgrp() else pid


def _terminate_group_sync(proc: subprocess.Popen[bytes], unit: str | None = None) -> None:
    """SIGTERM the process group led by proc, then SIGKILL it if still alive
    after TERMINATE_GRACE_S.

    Gives a child (e.g. git) a window to run its own cleanup — such as
    removing a lockfile — before being force-killed. Used on the synchronous
    foreground execute() path. proc.wait(timeout=...) both detects exit and
    reaps the child; polling with os.kill(pid, 0) instead would report a
    reaped-but-not-yet-collected zombie as "still alive" for the whole grace
    window. Callers still call communicate() afterwards to drain any
    buffered pipe output. A scoped job's whole scope (`unit`, the launch's own) is SIGKILLed
    afterwards (bounded), so descendants in other process groups cannot outlive it.
    """
    try:
        _terminate_pgid_sync(proc)
    finally:
        if unit is not None:
            job_scope.kill_scope(unit)


def _terminate_pgid_sync(proc: subprocess.Popen[bytes]) -> None:
    pgid = _child_pgid(proc.pid)  # == pid; valid even once the leader is reaped
    deadline = time.monotonic() + TERMINATE_GRACE_S
    _signal_group(proc.pid, signal.SIGTERM)
    try:
        proc.wait(timeout=TERMINATE_GRACE_S)
    except subprocess.TimeoutExpired:
        _signal_group(proc.pid, signal.SIGKILL)
        return
    if pgid is None:
        return
    while _group_alive(pgid):
        if time.monotonic() >= deadline:
            _sigkill_group(pgid, log_denied=True)
            return
        time.sleep(_GROUP_POLL_S)


async def _terminate_group_async(proc: asyncio.subprocess.Process, unit: str | None = None) -> None:
    """Async counterpart of _terminate_group_sync for the background job path.

    SIGTERM the process group led by proc, wait (bounded by TERMINATE_GRACE_S)
    for the whole group to exit, then SIGKILL it if any member remains.
    Callers must still await proc.wait() afterwards to finish reaping. A scoped job's whole
    scope (`unit`, the launch's own) is SIGKILLed afterwards (bounded), so descendants in
    other groups cannot outlive it.
    """
    try:
        await _terminate_pgid_proc_async(proc)
    finally:
        await _kill_scope_of(unit)


async def _terminate_pgid_proc_async(proc: asyncio.subprocess.Process) -> None:
    pgid = _child_pgid(proc.pid)  # == pid; valid even once the leader is reaped
    deadline = time.monotonic() + TERMINATE_GRACE_S
    _signal_group(proc.pid, signal.SIGTERM)
    try:
        await asyncio.wait_for(proc.wait(), timeout=TERMINATE_GRACE_S)
    except TimeoutError:
        _signal_group(proc.pid, signal.SIGKILL)
        return
    except asyncio.CancelledError:
        # Cancelled during the grace wait: do not leave the group running.
        _signal_group(proc.pid, signal.SIGKILL)
        raise
    if pgid is None:
        return
    await _wait_group_gone_async(pgid, deadline, log_denied=True)


async def _wait_group_gone_async(
    pgid: int,
    deadline: float,
    *,
    log_denied: bool = False,
    still_job: Callable[[], bool] | None = None,
) -> bool:
    """Poll until group pgid is empty; SIGKILL it at the deadline.

    Returns True if escalation to SIGKILL happened. Polling stops at the first
    ESRCH (see _group_alive). Does not wait on the leader with os.kill(pid, 0):
    an unreaped zombie leader would look alive. If the task is cancelled while
    waiting, the group is SIGKILLed synchronously before the cancellation
    propagates, so a TERM-ignoring member cannot outlive the cancelled request.
    A PermissionError from the SIGKILL propagates unless log_denied is set.

    still_job: re-verifies, with no await before the killpg, that the group is still the
    job's (the pid may have been reused during the awaits); False: nothing is signalled.
    """
    try:
        while _group_alive(pgid):
            if time.monotonic() >= deadline:
                if still_job is not None and not still_job():
                    return False
                _sigkill_group(pgid, log_denied=log_denied)
                return True
            await asyncio.sleep(_GROUP_POLL_S)
    except asyncio.CancelledError:
        if still_job is None or still_job():
            _sigkill_group(pgid, log_denied=True)
        raise
    return False


async def _terminate_pgid_async(
    pgid: int,
    first_sig: int,
    still_job: Callable[[], bool] | None = None,
    on_delivered: Callable[[], None] | None = None,
) -> bool:
    """Signal group pgid with first_sig, wait up to TERMINATE_GRACE_S for it to
    empty, then SIGKILL any survivor. Returns True if it had to escalate.

    The first signal is sent before any await. PermissionError (first signal or
    SIGKILL) propagates to the caller instead of being reported as success. `still_job`
    (see _wait_group_gone_async) is consulted right before the SIGKILL escalation;
    `on_delivered` runs right after the first signal landed (no await in between).
    """
    deadline = time.monotonic() + TERMINATE_GRACE_S
    try:
        os.killpg(pgid, first_sig)
    except ProcessLookupError:
        return False
    if on_delivered is not None:
        on_delivered()
    return await _wait_group_gone_async(pgid, deadline, still_job=still_job)


_TERMINATING_SIGNALS = frozenset({signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGQUIT})


def is_ending_signal(sig: int) -> bool:
    """True if delivering sig ends the job (SIGKILL, or a terminating signal that is escalated
    to SIGKILL); SIGSTOP, SIGCONT and the like leave it alive."""
    return sig == signal.SIGKILL or sig in _TERMINATING_SIGNALS


class JobIdentityError(OSError):
    """The process behind a job could not be identified: nothing is signalled."""


@dataclass(frozen=True)
class JobIdentity:
    """What identifies the process of one running background job: its pid, its /proc start time
    (clock ticks since boot, taken right after the spawn: boot-relative, so immune to wall-clock
    steps; None if /proc could not be read) and its scope unit."""

    pid: int
    ticks: int | None
    unit: str | None


# job id -> identity of the running background jobs (process-local, removed when the job ends).
# Keyed by job id, never by pid: a pid reused by a newer job must not inherit the identity (or
# the scope) of the job that had it before.
_job_identities: dict[str, JobIdentity] = {}


def _proc_start_ticks(pid: int) -> int:
    """Field 22 of /proc/<pid>/stat (OSError: unreadable or gone; ValueError: malformed)."""
    stat_text = Path(f"/proc/{pid}/stat").read_text()
    return int(stat_text.rpartition(")")[2].split()[19])


def _register_job(job_id: str, pid: int, unit: str | None) -> None:
    """Remember the identity of a just spawned job; unreadable /proc: no ticks (then nothing
    signals the job by pid, see kill_job_process)."""
    try:
        ticks: int | None = _proc_start_ticks(pid)
    except (OSError, ValueError, IndexError):
        ticks = None
    _job_identities[job_id] = JobIdentity(pid, ticks, unit)


def _forget_job(job_id: str) -> None:
    """Drop the identity of a job that ended."""
    _job_identities.pop(job_id, None)


def _same_process(ident: JobIdentity) -> bool:
    """True if pid `ident.pid` is (or, with no /proc entry, was) the job's process: its /proc
    start ticks equal the ones recorded at spawn. No /proc entry: the leader is gone (True; the
    group, if survivors remain, is still the job's). Raises JobIdentityError when the ticks
    were never recorded or /proc exists but cannot be read or parsed: an unverifiable identity
    is never treated as a match (nor as a confirmed exit)."""
    if ident.ticks is None:
        raise JobIdentityError(f"no start time was recorded for pid {ident.pid}")
    try:
        return _proc_start_ticks(ident.pid) == ident.ticks
    except (FileNotFoundError, ProcessLookupError):
        return True
    except (OSError, ValueError, IndexError) as exc:
        raise JobIdentityError(f"cannot verify the identity of pid {ident.pid}: {exc}") from exc


def _still_the_job(ident: JobIdentity) -> bool:
    """_same_process for a killpg that must not happen unless the group is provably the job's:
    an unverifiable identity counts as "no" (nothing is signalled)."""
    try:
        return _same_process(ident)
    except JobIdentityError:
        logger.warning("job pid %d could not be verified; not signalling its group", ident.pid)
        return False


async def kill_job_process(
    job_id: str, pid: int, sig: int, on_delivered: Callable[[], None] | None = None
) -> bool:
    """Deliver sig to the process group of background job `job_id` (shell_kill).

    The job's identity (pid, /proc start ticks, scope) is the one recorded under its job id at
    spawn. With none recorded for this id and pid, or with ticks that are missing, unreadable
    or malformed, JobIdentityError (an OSError) is raised and nothing is signalled: that is
    neither a confirmed exit nor a kill. A reused pid is never signalled (ProcessLookupError).
    The leader is signalled through a pidfd opened before the identity check; a group kill
    (a pidfd cannot target a group) re-verifies the ticks right before every killpg, escalation
    included.

    Returns True if a terminating signal was ignored by some group member and
    the group had to be SIGKILLed after TERMINATE_GRACE_S. Non-terminating
    signals and SIGKILL are delivered without waiting. The group is pgid == pid
    (start_new_session=True), so it is still signalled after the leader was
    reaped while descendants survive; the bare pid is used only where killpg
    would hit shell-runner's own group (see _child_pgid). Raises
    ProcessLookupError if the group is gone and PermissionError if the signal
    (or the SIGKILL escalation) is denied. The first signal is sent before any
    await, so the caller can read the job row and signal with no await between.
    `on_delivered` is called right after the first signal was delivered, with no await in
    between: a watcher that sees the job exit afterwards can tell the signal was sent.
    """
    ident = _job_identities.get(job_id)  # captured now: the watcher may pop it during the awaits
    if ident is None or ident.pid != pid:
        raise JobIdentityError(f"no process identity is recorded for job {job_id} (pid {pid})")
    pidfd = _pidfd_open(pid)  # opened before the identity check, so it refers to that process
    try:
        unit = ident.unit
        pgid = _child_pgid(pid)
        # the identity check and the leader probe sit right before the first signal: no await
        if not _same_process(ident) or _pidfd_reaped(pidfd):
            raise ProcessLookupError(pid)
        if pgid is None:
            if pidfd is not None:
                signal.pidfd_send_signal(pidfd, sig)
            else:
                os.kill(pid, sig)
            if on_delivered is not None:
                on_delivered()
            return False
        if sig not in _TERMINATING_SIGNALS:
            try:
                os.killpg(pgid, sig)
                if on_delivered is not None:
                    on_delivered()
            finally:
                if sig == signal.SIGKILL:
                    await _kill_scope_of(unit)
            return False
        try:
            return await _terminate_pgid_async(
                pgid, sig, lambda: _still_the_job(ident), on_delivered
            )
        finally:
            await _kill_scope_of(unit)
    finally:
        if pidfd is not None:
            with contextlib.suppress(OSError):
                os.close(pidfd)


def _pidfd_open(pid: int) -> int | None:
    """A pidfd of `pid` (None: no such process, or no pidfd support)."""
    opener = getattr(os, "pidfd_open", None)
    if opener is None:
        return None
    try:
        return int(opener(pid))
    except OSError:
        return None


def _pidfd_reaped(pidfd: int | None) -> bool:
    """True if the process behind the pidfd no longer exists (reaped: its pid may be reused).
    A signal-0 probe through the pidfd, so it cannot hit a process that reused the number."""
    if pidfd is None:
        return False
    try:
        signal.pidfd_send_signal(pidfd, 0)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    return False


async def _kill_scope_of(unit: str | None) -> None:
    """Kill the scope captured before the kill (never looked up again: the pid may have been
    reused). Shielded: a cancellation must not drop a cleanup still waiting for a worker."""
    if unit is not None:
        await asyncio.shield(asyncio.ensure_future(asyncio.to_thread(job_scope.kill_scope, unit)))


# Job ids for which shell_kill has been requested and not yet finished. In-memory
# and process-local on purpose: background jobs are owned (spawned and watched)
# by the process that runs them, so _watch() and the shell_kill route share this
# set; there is deliberately no cross-process mechanism. _watch() records
# "killed" instead of a failed/exit-code status for these jobs.
#
# A count per job id, one per pending request: concurrent requests (a second ending signal,
# or any other) never clear each other's attribution; the entry goes when the last request
# that marked it has finished.
_kill_requested: dict[str, int] = {}


def mark_kill_requested(job_id: str) -> None:
    _kill_requested[job_id] = _kill_requested.get(job_id, 0) + 1


def clear_kill_requested(job_id: str) -> None:
    left = _kill_requested.get(job_id, 0) - 1
    if left > 0:
        _kill_requested[job_id] = left
    else:
        _kill_requested.pop(job_id, None)


def _group_alive(pgid: int) -> bool:
    """True while any member of process group pgid exists.

    killpg(pgid, 0) raising ESRCH means the group is empty; EPERM means a
    member exists that we cannot signal, so it counts as alive. A pgid cannot
    be reused while any member exists, so a True answer is never about an
    unrelated group; callers stop probing at the first False and never
    signal afterwards.

    Out of scope: descendants that call setsid/setpgid leave the group and
    are not tracked here. Detached (systemd) runs use their cgroup kill.
    """
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _sigkill_group(pgid: int, *, log_denied: bool = False) -> None:
    """SIGKILL group pgid; only called right after _group_alive returned True.

    ESRCH is fine (already gone). PermissionError propagates so shell_kill can
    report the failure; with log_denied it is logged at warning level instead
    (executor terminators and cancellation, which have no caller to tell).
    """
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        if not log_denied:
            raise
        logger.warning("Permission denied SIGKILLing process group %d; it may keep running", pgid)


def execute(
    *,
    command: str,
    cwd: str,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    env_passthrough: list[str] | None = None,
    truncate_threshold: int = OUTPUT_HEAD_BYTES + OUTPUT_TAIL_BYTES,
    overflow_dir: str = str(_OVERFLOW_DIR),
    pin_guard: Callable[[], bool] | None = None,
    epoch_guard: Callable[[], bool] | None = None,
    seal: SealPlan | None = None,
    on_pin_trip: Callable[[], None] | None = None,
    cancel: job_scope.ReleaseGate | None = None,
) -> ExecutionResult:
    """Run command (see _execute); a stored-copy run holds its store entry until it ends, so
    the store GC cannot delete what the running interpreter and its children still read.

    cancel: the request's release arbiter; once its cancel() ran (the request was cancelled
    while this worker thread runs), the payload is never released."""
    entry_hold = script_store.hold(seal.store_path) if seal is not None else None
    try:
        return _execute(
            command=command,
            cwd=cwd,
            timeout_s=timeout_s,
            env_passthrough=env_passthrough,
            truncate_threshold=truncate_threshold,
            overflow_dir=overflow_dir,
            pin_guard=pin_guard,
            epoch_guard=epoch_guard,
            seal=seal,
            on_pin_trip=on_pin_trip,
            cancel=cancel,
        )
    finally:
        if entry_hold is not None:
            entry_hold.release()


def _execute(
    *,
    command: str,
    cwd: str,
    timeout_s: int,
    env_passthrough: list[str] | None,
    truncate_threshold: int,
    overflow_dir: str,
    pin_guard: Callable[[], bool] | None,
    epoch_guard: Callable[[], bool] | None,
    seal: SealPlan | None,
    on_pin_trip: Callable[[], None] | None,
    cancel: job_scope.ReleaseGate | None = None,
) -> ExecutionResult:
    """Run command via /bin/bash with cwd jail, env stripping, timeout, output truncation.

    pin_guard (approve_script runs): called right after the spawn and again once the command
    finished; False means a pinned file changed since it was hashed. The child is then
    killed (first call) and the result is failed with PIN_CHANGED_EXIT.

    seal (approve_script, issues #158/#160): after the pre-spawn guard, the stored copy of the
    script is verified (re-created from a matching original when missing), read once into a
    sealed memfd and re-hashed there, and the interpreter runs that in-memory copy instead of
    `bash -c command`. An original that no longer matches is a pin trip (never spawned, exit
    PIN_CHANGED_EXIT, on_pin_trip called); a tampered or unavailable copy (or no memfd
    sealing) refuses the run the same way without on_pin_trip.

    epoch_guard (persistent-rule runs, issue #156): checked before the spawn and, for the
    final decision, at the gate release (a RevocationGuard, serialized against revocations);
    False means the approving rule was revoked. Same outcome, with a message saying so.
    """
    resolved, cwd_error = resolve_cwd(cwd)
    if cwd_error is not None:
        return ExecutionResult(
            exit_code=-3,
            stdout="",
            stderr=cwd_error,
            stdout_full_path=None,
            stderr_full_path=None,
            duration_ms=0,
            timed_out=False,
        )

    # Build restricted environment
    env = _build_env(env_passthrough)

    if seal is not None and pin_guard is None:
        raise ValueError("a seal plan requires a pin_guard (the original must still be checked)")

    def _stopped(message: str) -> ExecutionResult:
        return ExecutionResult(
            exit_code=PIN_CHANGED_EXIT,
            stdout="",
            stderr=message,
            stdout_full_path=None,
            stderr_full_path=None,
            duration_ms=0,
            timed_out=False,
            rule_revoked=message == RULE_REVOKED_MESSAGE,
            pin_changed=message == PIN_CHANGED_MESSAGE,
        )

    stop_message = _guard_stop_message(pin_guard, epoch_guard)
    if stop_message is not None:
        # swapped, rewritten or revoked between the approval check and here: never spawn it
        return _stopped(stop_message)

    try:
        spawn = _prepare_spawn(command, seal)
    except SealError as exc:
        mismatch = isinstance(exc, SealMismatchError)
        if mismatch:
            logger.warning("approve_script run refused: %s", exc)
            _notify_trip(on_pin_trip)
        return ExecutionResult(
            exit_code=PIN_CHANGED_EXIT,
            stdout="",
            stderr=PIN_CHANGED_MESSAGE if mismatch else _seal_refusal(exc),
            stdout_full_path=None,
            stderr_full_path=None,
            duration_ms=0,
            timed_out=False,
            pin_changed=mismatch,
        )

    if seal is not None:
        # preparing the copy can take a while: a revocation or edit that landed meanwhile must
        # stop the run before the interpreter starts, not after its first side effects
        try:
            stop_message = _guard_stop_message(pin_guard, epoch_guard)
        except BaseException:
            spawn.close()
            raise
        if stop_message is not None:
            spawn.close()
            return _stopped(stop_message)

    t0 = time.monotonic()
    timed_out = False
    pin_changed = False
    sealed = False

    try:
        proc, launch = _popen_inline(spawn, str(resolved), env, cancel)
    except Exception as exc:  # noqa: BLE001
        exit_code = -2
        raw_stdout = b""
        raw_stderr = str(exc).encode()
    else:
        sealed = spawn.sealed  # a sealed child exists now
        unit = launch.unit  # the launch's own scope, passed to every cleanup below
        try:
            # the payload starts only after the scope is registered and the guards (re-)passed;
            # every start is gated, so the release below is the last word on a revocation (a
            # run that won the barrier is never stopped by a later guard)
            registered = launch.unit is None or _wait_scope_sync(proc, launch.unit)
            if not registered:
                stop_message = _guard_stop_message(pin_guard, epoch_guard)
            elif pin_guard is not None and not pin_guard():
                stop_message = PIN_CHANGED_MESSAGE
            else:  # the epoch check and the release, serialized against revocations
                stop_message = _release_guarded(launch, epoch_guard)
            if stop_message is not None:
                raise _PinChangedError(stop_message)
            if not registered:
                raise _ScopeStartError
            raw_stdout, raw_stderr = proc.communicate(timeout=min(timeout_s, MAX_TIMEOUT_S))
            exit_code = proc.returncode
        except _PinChangedError:
            pin_changed = True
            launch.abandon()
            _terminate_group_sync(proc, unit)
            raw_stdout, raw_stderr = _drain_bounded(proc)
            exit_code = PIN_CHANGED_EXIT
        except _ScopeStartError:
            # the gate never opened: the command did not run
            launch.abandon()
            _terminate_group_sync(proc, unit)
            _, launcher_err = _drain_bounded(proc)
            exit_code = -2
            raw_stdout = b""
            raw_stderr = SCOPE_START_MESSAGE.encode() + launcher_err
            job_scope.verify_launcher()
        except subprocess.TimeoutExpired:
            timed_out = True
            exit_code = -1
            logger.info(
                "Inline command hit its executor timeout (%ss); "
                "terminating SIGTERM->grace->SIGKILL",
                min(timeout_s, MAX_TIMEOUT_S),
            )
            _terminate_group_sync(proc, unit)
            raw_stdout, raw_stderr = _drain_bounded(proc)
        except Exception as exc:  # noqa: BLE001
            exit_code = -2
            raw_stdout = b""
            raw_stderr = str(exc).encode()
            _terminate_group_sync(proc, unit)
            _drain_bounded(proc)
        except BaseException:
            _terminate_group_sync(proc, unit)
            _drain_bounded(proc)
            raise
        finally:
            launch.abandon()
        if pin_guard is not None and not pin_changed and not pin_guard():
            pin_changed = True  # rewritten while it ran: what ran is not what was approved
            stop_message = PIN_CHANGED_MESSAGE
        if pin_changed:
            exit_code = PIN_CHANGED_EXIT
            raw_stderr = (stop_message or PIN_CHANGED_MESSAGE).encode() + raw_stderr

    duration_ms = int((time.monotonic() - t0) * 1000)

    # Determine overflow paths only if output exceeds threshold
    overflow = Path(overflow_dir)
    run_id = str(uuid.uuid4())

    needs_overflow_out = len(raw_stdout) > truncate_threshold
    needs_overflow_err = len(raw_stderr) > truncate_threshold

    if needs_overflow_out or needs_overflow_err:
        overflow.mkdir(parents=True, exist_ok=True)

    stdout_overflow = overflow / f"{run_id}.out" if needs_overflow_out else None
    stderr_overflow = overflow / f"{run_id}.err" if needs_overflow_err else None

    stdout, stdout_full_path = _truncate_output(
        raw_stdout, OUTPUT_HEAD_BYTES, OUTPUT_TAIL_BYTES, stdout_overflow
    )
    stderr, stderr_full_path = _truncate_output(
        raw_stderr, OUTPUT_HEAD_BYTES, OUTPUT_TAIL_BYTES, stderr_overflow
    )

    return ExecutionResult(
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        stdout_full_path=stdout_full_path,
        stderr_full_path=stderr_full_path,
        duration_ms=duration_ms,
        timed_out=timed_out,
        rule_revoked=pin_changed and stop_message == RULE_REVOKED_MESSAGE,
        pin_changed=pin_changed and stop_message == PIN_CHANGED_MESSAGE,
        sealed=sealed,
    )


class _ScopeStartError(Exception):
    """The scope was not registered (launcher exited or too slow) before the gate."""


SCOPE_START_MESSAGE = "job scope could not be started; the command did not run\n"
_DRAIN_TIMEOUT_S = 5.0  # final pipe drain after a kill: a stray descendant must not hang the call
_SCOPE_POLL_S = 0.005


def _wait_scope_sync(proc: subprocess.Popen[bytes], unit: str) -> bool:
    """True once proc joined its scope; False if the launcher exited first or the bounded
    startup wait (separate from the job timeout) ran out."""
    deadline = time.monotonic() + job_scope.SCOPE_START_TIMEOUT_S
    while not job_scope.scope_registered(proc.pid, unit):
        if proc.poll() is not None or time.monotonic() >= deadline:
            return False
        time.sleep(_SCOPE_POLL_S)
    return True


async def _wait_scope_async(proc: asyncio.subprocess.Process, unit: str) -> bool:
    deadline = time.monotonic() + job_scope.SCOPE_START_TIMEOUT_S
    while not job_scope.scope_registered(proc.pid, unit):
        if proc.returncode is not None or time.monotonic() >= deadline:
            return False
        await asyncio.sleep(_SCOPE_POLL_S)
    return True


def _drain_bounded(proc: subprocess.Popen[bytes]) -> tuple[bytes, bytes]:
    """Collect the output left after a kill, but give up after _DRAIN_TIMEOUT_S: a descendant
    that escaped the kill and still holds the pipes open must not hang the call."""
    try:
        out, err = proc.communicate(timeout=_DRAIN_TIMEOUT_S)
    except subprocess.TimeoutExpired as exc:
        logger.warning("pipes of pid %d still open %.0fs after kill", proc.pid, _DRAIN_TIMEOUT_S)
        out, err = exc.stdout or b"", exc.stderr or b""
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                with contextlib.suppress(Exception):
                    pipe.close()
    except Exception:  # noqa: BLE001
        return b"", b""
    return out or b"", err or b""


def _popen_inline(
    spawn: _Spawn,
    cwd: str,
    env: dict[str, str],
    gate: job_scope.ReleaseGate | None = None,
) -> tuple[subprocess.Popen[bytes], job_scope.Launch]:
    """Start the inline child, held at its gate, in its own session; the parent's copy of the
    sealed fd is closed as soon as the child exists (or the spawn failed). The gate execs the
    payload in place (`systemd-run --scope` never forks either), so proc.pid and its pgid are
    the payload's. Nothing here holds the database lock: the release is a separate step."""
    launch = job_scope.Launch(spawn.argv)
    try:
        launch = job_scope.plan(spawn.argv, uuid.uuid4().hex, env, gate)
        try:
            proc = _popen_argv(launch.argv, spawn, cwd, launch.env or env, launch.pass_fds)
        except FileNotFoundError as exc:
            # Runtime fallback (#270): only a missing systemd-run binary is retried unscoped.
            # No exec happened, so the command cannot run twice. Mode is never taken from the
            # job's output; a launcher that fails later is checked by verify_launcher().
            if not launch.wrapped or exc.filename != launch.argv[0]:
                raise
            launch.abandon()
            job_scope.mark_fallback("systemd-run vanished")
            launch = job_scope.plan(spawn.argv, uuid.uuid4().hex, env, gate)
            proc = _popen_argv(launch.argv, spawn, cwd, launch.env or env, launch.pass_fds)
        launch.spawned()
        return proc, launch
    except BaseException:
        launch.abandon()
        raise
    finally:
        spawn.close()


def _popen_argv(
    argv: list[str], spawn: _Spawn, cwd: str, env: dict[str, str], extra_fds: tuple[int, ...]
) -> subprocess.Popen[bytes]:
    return subprocess.Popen(  # noqa: S603
        argv,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        pass_fds=(*spawn.pass_fds, *extra_fds),
    )


async def _spawn_background(
    argv: list[str],
    spawn: _Spawn,
    cwd: Path,
    env: dict[str, str],
    stdout_file: IO[bytes],
    stderr_file: IO[bytes],
    extra_fds: tuple[int, ...] = (),
) -> asyncio.subprocess.Process:
    return await asyncio.create_subprocess_exec(
        *argv,
        cwd=str(cwd),
        stdout=stdout_file,
        stderr=stderr_file,
        env=env,
        start_new_session=True,
        pass_fds=(*spawn.pass_fds, *extra_fds),
    )


def _job_dir_base() -> Path:
    default = str(Path.home() / ".local/share/shell-runner/jobs")
    return Path(os.environ.get("SHELL_RUNNER_JOB_DIR", default))


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


_job_completion: dict[str, asyncio.Event] = {}

# Strong references to pending background watcher tasks (see execute_background).
_background_tasks: set[asyncio.Task[None]] = set()


def _job_is_terminal(persistence: Persistence, job_id: str) -> bool:
    """True if the persisted job status is anything other than 'running'.

    Used by _watch() to avoid clobbering a terminal status (e.g. 'killed',
    set concurrently by shell_kill) with its own 'completed'/'failed'/
    'timed_out' outcome. Any exception reading the row is treated as
    non-terminal so the watcher still records its own outcome rather than
    getting stuck.
    """
    try:
        row = persistence.get_job(job_id)
    except Exception:
        logger.exception(
            "Failed to read job %s status before update; proceeding with watcher's own status",
            job_id,
        )
        return False
    return row is not None and row.get("status") != "running"


# Injectable seam: tests replace this with a fake so no systemd-run is ever spawned.
_unit_backend: UnitBackend = SystemdBackend()


async def execute_detached(
    db: Persistence,
    job_id: str,
    command: str,
    cwd: str,
    env_passthrough: list[str] | None,
    backend: UnitBackend | None = None,
    *,
    telemetry_id: str,
    agent_id: str,
) -> Path:
    """Start command as a transient systemd unit and record a kind='unit' job row.

    The sandbox matches execute_background(): cwd goes through resolve_cwd() and
    the unit's environment is exactly _build_env()'s output. The row is written
    only after the unit started, so a failed start leaves no row and no job dir.
    Returns the job dir (stdout.log / stderr.log / result live there).
    """
    resolved, cwd_error = resolve_cwd(cwd)
    if cwd_error is not None or resolved is None:
        raise ValueError(cwd_error)
    unit_name(job_id)  # validates job_id before it is used as a path component

    chosen = backend if backend is not None else _unit_backend
    job_dir = _job_dir_base() / job_id
    runtime_max_s = resolve_runtime_max_s()
    # Built before the job dir exists: a rejected cwd/job_dir (ValueError) leaves nothing behind.
    argv = build_unit_argv(
        job_id,
        command,
        str(resolved),
        _build_env(env_passthrough),
        str(job_dir.resolve()),
        resolve_memory_max(),
        runtime_max_s,
    )
    job_dir.mkdir(parents=True, exist_ok=True)

    async def start_and_record() -> None:
        try:
            await chosen.start(argv)
        except BaseException:
            shutil.rmtree(job_dir, ignore_errors=True)
            raise
        try:
            await asyncio.to_thread(
                db.create_job,
                job_id=job_id,
                telemetry_id=telemetry_id,
                raw_cmd=command,
                cwd=cwd,
                agent_id=agent_id,
                timeout_s=runtime_max_s,
                stdout_path=str(job_dir / "stdout.log"),
                stderr_path=str(job_dir / "stderr.log"),
                pid=None,
                kind="unit",
            )
        except BaseException:
            logger.exception("Failed to persist job row for unit job %s; stopping its unit", job_id)
            try:
                await chosen.kill(job_id)
            except Exception:
                logger.exception("Error stopping orphaned unit for job %s", job_id)
            shutil.rmtree(job_dir, ignore_errors=True)
            raise

    # start and registration run in an owned task: a cancelled caller cannot leave the unit
    # accepted by systemd while its files are deleted and no job row exists
    task = asyncio.ensure_future(start_and_record())
    try:
        await asyncio.shield(task)
    except asyncio.CancelledError:
        await _settle_cancelled_start(db, chosen, job_id, task)
        raise
    return job_dir


async def _settle_cancelled_start(
    db: Persistence, backend: UnitBackend, job_id: str, task: asyncio.Future[None]
) -> None:
    """A detached start whose caller was cancelled: wait until the start and the job row settled
    (never tear anything down under them), then, if the unit is up, stop it and close its row.
    The job dir stays: its logs belong to that row."""
    with contextlib.suppress(BaseException):
        await asyncio.shield(task)
    if not task.done() or task.cancelled() or task.exception() is not None:
        return  # the start failed and cleaned up after itself, or is still settling
    with contextlib.suppress(Exception):
        await asyncio.shield(backend.kill(job_id))
    with contextlib.suppress(Exception):
        await asyncio.shield(
            asyncio.to_thread(
                db.update_job_status,
                job_id,
                status="killed",
                finished_at=_now_iso(),
                only_if_running=True,
            )
        )


def _unit_exit_code(result: UnitResult) -> int | None:
    """The numeric $EXIT_STATUS, or None when systemd reported a signal name."""
    status = result.exit_status
    return int(status) if status.isascii() and status.isdigit() else None


def _unit_terminal_status(result: UnitResult) -> str:
    if result.service_result == "timeout":
        return "timed_out"
    return "completed" if result.exit_status == "0" else "failed"


def _unit_duration_ms(job: dict) -> int:
    try:
        started = datetime.fromisoformat(job["started_at"])
    except (KeyError, TypeError, ValueError):
        return 0
    if started.tzinfo is None:
        started = started.replace(tzinfo=UTC)
    return max(0, int((datetime.now(UTC) - started).total_seconds() * 1000))


def finalize_unit_job(
    db: Persistence, job: dict, *, status: str, exit_code: int | None = None
) -> None:
    """Move a running kind='unit' row to a terminal status and finalize its telemetry call.

    Both writes are only_if_running: a row already terminal (e.g. 'killed') is
    never overwritten, whichever of kill / refresh / reconcile gets there first.
    """
    db.update_job_status(
        job["job_id"],
        status=status,
        exit_code=exit_code,
        finished_at=_now_iso(),
        only_if_running=True,
    )
    db.finalize_call(
        job["telemetry_id"],
        decision="executed",  # the command did run, even if killed / lost
        exit_code=exit_code,
        stdout_bytes=_log_size_bytes(job.get("stdout_path")),
        stderr_bytes=_log_size_bytes(job.get("stderr_path")),
        duration_ms=_unit_duration_ms(job),
        decision_path=None,
        only_if_running=True,
    )


def refresh_unit_job(
    db: Persistence, job: dict, active: set[str] | None, backend: UnitBackend | None = None
) -> dict:
    """If job is a running kind='unit' row whose unit is gone and whose result file
    exists, record the outcome.

    *active* is the backend's set of active unit job ids, or None when it could not
    be queried. The result file is written by the job's own user, so it is trusted
    ONLY once the unit is confirmed inactive (ExecStopPost then replaces any spoofed
    file with the real one). While the unit is active, or when *active* is None, the
    row is left as it is. Returns the (possibly updated) row.
    """
    if job["kind"] != "unit" or job["status"] != "running" or not job.get("stdout_path"):
        return job
    if active is None or job["job_id"] in active:
        return job
    chosen = backend if backend is not None else _unit_backend
    result = chosen.read_result(Path(job["stdout_path"]).parent)
    if result is None:
        return job
    _finalize_from_result(db, job, result)
    return db.get_job(job["job_id"]) or job


def _finalize_from_result(db: Persistence, job: dict, result: UnitResult) -> None:
    if result == UNPARSEABLE_RESULT:
        logger.warning("unit job %s: result_unparseable; marking failed", job["job_id"])
    finalize_unit_job(
        db, job, status=_unit_terminal_status(result), exit_code=_unit_exit_code(result)
    )


def _settle_gone_unit(db: Persistence, job: dict, backend: UnitBackend) -> None:
    """A running unit row whose unit is no longer active: take the outcome from the
    result file, or mark it 'unit_missing' (the existing terminal status for a unit
    that vanished without recording a result)."""
    result = backend.read_result(Path(job["stdout_path"]).parent) if job["stdout_path"] else None
    if result is None:
        finalize_unit_job(db, job, status="unit_missing")
    else:
        _finalize_from_result(db, job, result)


def reconcile_process_jobs(db: Persistence) -> int:
    """Startup: close out background process jobs left 'running' by a previous server process
    (their watcher died with it) and kill any scope that is still alive (best effort)."""
    orphans = db.kill_orphaned_process_jobs()
    for job in orphans:
        try:
            if job_scope.mode() != "off":  # a scope of the previous process may still be alive
                job_scope.stop_scope(job_scope.unit_name(job["job_id"]))
            db.finalize_call(
                job["telemetry_id"],
                decision="executed",  # the command did run, even if killed / lost
                exit_code=None,
                stdout_bytes=_log_size_bytes(job.get("stdout_path")),
                stderr_bytes=_log_size_bytes(job.get("stderr_path")),
                duration_ms=_unit_duration_ms(job),
                decision_path=None,
                only_if_running=True,
            )
        except Exception:
            logger.exception("Failed to reconcile orphaned process job %s", job["job_id"])
    return len(orphans)


async def reconcile_units(db: Persistence, backend: UnitBackend | None = None) -> int:
    """Settle running kind='unit' rows against systemd; returns how many were changed.

    Active unit: left running. Gone unit: terminal from its result file, else
    'unit_missing'. If the backend cannot be queried NOTHING is changed (a failed
    query is not evidence that units are gone); the next tick retries.
    """
    chosen = backend if backend is not None else _unit_backend
    # Rows are read BEFORE the active set: a row is only written after its unit
    # started, so every row read here has a unit that exists in the later snapshot
    # if it is still alive. The reverse order could mark a just-started job missing.
    rows = [j for j in await asyncio.to_thread(db.list_running_jobs) if j["kind"] == "unit"]
    if not rows:
        return 0
    try:
        active = await chosen.active_units()
    except Exception as exc:
        logger.warning("unit reconcile skipped: cannot query systemd (%s); will retry", exc)
        return 0
    changed = 0
    for job in rows:
        if job["job_id"] in active:
            continue
        try:
            await asyncio.to_thread(_settle_gone_unit, db, job, chosen)
            changed += 1
        except Exception:
            logger.exception("Failed to reconcile unit job %s", job["job_id"])
    return changed


async def _discard_cancelled_job(
    persistence: Persistence,
    job_id: str,
    launch: job_scope.Launch,
    proc: asyncio.subprocess.Process,
    step: asyncio.Future[Any] | None,
    telemetry_id: str,
    started: float,
) -> None:
    """A launch cancelled between the spawn and its watcher is abandoned, never released:
    forbid the release first (a worker-thread release still queued or waiting for the barrier
    then writes nothing), wait out the worker step (it may still be inserting the row), close
    the gate, kill the group and close the rows a finished insert left as running (the job
    and its prewritten shell_calls audit row: no watcher will ever finalize them)."""
    launch.cancel()
    if step is not None:
        with contextlib.suppress(BaseException):
            await asyncio.shield(step)
    launch.abandon()
    await asyncio.shield(_terminate_group_async(proc, launch.unit))
    _forget_job(job_id)
    await _finalize_cancelled_call(persistence, telemetry_id, started)
    with contextlib.suppress(Exception):
        await asyncio.shield(
            asyncio.to_thread(
                persistence.update_job_status,
                job_id,
                status="failed",
                exit_code=PIN_CHANGED_EXIT,
                finished_at=_now_iso(),
                only_if_running=True,
            )
        )


async def _finalize_cancelled_call(
    persistence: Persistence, telemetry_id: str, started: float
) -> None:
    """Close the shell_calls row a cancelled launch pre-wrote as "running" (shielded: the
    cancellation must not drop the write; a no-op if something reconciled it already)."""
    with contextlib.suppress(Exception):
        await asyncio.shield(
            asyncio.to_thread(
                persistence.finalize_call,
                telemetry_id,
                decision="executed",  # refused at the gate or killed: same as a refused job
                exit_code=PIN_CHANGED_EXIT,
                stdout_bytes=0,
                stderr_bytes=0,
                duration_ms=int((time.monotonic() - started) * 1000),
                decision_path=None,
                only_if_running=True,
            )
        )


async def _finalize_unstarted_call(
    persistence: Persistence, telemetry_id: str, started: float
) -> None:
    """Close the shell_calls row of a start that failed or was cancelled before a watcher
    owned it (shielded; a no-op when something closed it already: only_if_running)."""
    with contextlib.suppress(Exception):
        await asyncio.shield(
            asyncio.to_thread(
                persistence.finalize_call,
                telemetry_id,
                decision="failed",
                exit_code=None,
                stdout_bytes=0,
                stderr_bytes=0,
                duration_ms=int((time.monotonic() - started) * 1000),
                decision_path=None,
                only_if_running=True,
                append_path=("start_failed",),
            )
        )


async def _pin_guard_changed(pin_guard: Callable[[], bool] | None) -> bool:
    """Run the (re-hashing) pin guard off the event loop; an error counts as changed."""
    if pin_guard is None:
        return False
    try:
        return not await asyncio.to_thread(pin_guard)
    except Exception:
        logger.exception("pin guard failed; treating the pinned script as changed")
        return True


async def _guard_stop_message_async(
    pin_guard: Callable[[], bool] | None, epoch_guard: Callable[[], bool] | None
) -> str | None:
    """_guard_stop_message with both guards run off the event loop (errors count as stop).

    An epoch_guard error fails closed but is reported as a failed check, not as a revocation.
    """
    if epoch_guard is not None:
        try:
            allowed = await asyncio.to_thread(epoch_guard)
        except Exception:
            logger.exception("rule epoch guard failed; stopping the run (fail closed)")
            return GUARD_ERROR_MESSAGE
        if not allowed:
            return RULE_REVOKED_MESSAGE
    if await _pin_guard_changed(pin_guard):
        return PIN_CHANGED_MESSAGE
    return None


# Jobs that ran a sealed script copy, so job_result can say so (process-local like
# _kill_requested; bounded: the oldest entries are dropped).
_SEALED_JOBS_MAX = 512
_sealed_jobs: dict[str, None] = {}


def _remember_sealed(job_id: str) -> None:
    _sealed_jobs[job_id] = None
    while len(_sealed_jobs) > _SEALED_JOBS_MAX:
        del _sealed_jobs[next(iter(_sealed_jobs))]


def _end_markers(markers: list[str], *, revoked: bool) -> tuple[str, ...] | None:
    """The decision_path steps to append to a finished job's audit row (None: nothing)."""
    steps = (*markers, RULE_REVOKED_MARKER) if revoked else tuple(markers)
    return steps or None


async def execute_background(
    *,
    command: str,
    cwd: str,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    telemetry_id: str,
    agent_id: str,
    persistence: Persistence,
    env_passthrough: list[str] | None = None,
    track_completion: bool = False,
    pin_guard: Callable[[], bool] | None = None,
    epoch_guard: Callable[[], bool] | None = None,
    seal: SealPlan | None = None,
    on_pin_trip: Callable[[], None] | None = None,
) -> str:
    """Spawn command in background (see _execute_background). A stored-copy job holds its
    store entry until its process ends (the watcher releases it); a failure before that
    releases it here, so the store GC never deletes an entry a running job still reads."""
    entry_hold = script_store.hold(seal.store_path) if seal is not None else None
    started = time.monotonic()
    try:
        return await _execute_background(
            command=command,
            cwd=cwd,
            timeout_s=timeout_s,
            telemetry_id=telemetry_id,
            agent_id=agent_id,
            persistence=persistence,
            env_passthrough=env_passthrough,
            track_completion=track_completion,
            pin_guard=pin_guard,
            epoch_guard=epoch_guard,
            seal=seal,
            on_pin_trip=on_pin_trip,
            entry_hold=entry_hold,
        )
    except BaseException:
        if entry_hold is not None:
            entry_hold.release()
        # the audit row was pre-written as running and no watcher will ever close it: whatever
        # stopped the start (a cancellation included) must, unless a cleanup already did
        await _finalize_unstarted_call(persistence, telemetry_id, started)
        raise


async def _execute_background(
    *,
    command: str,
    cwd: str,
    timeout_s: int,
    telemetry_id: str,
    agent_id: str,
    persistence: Persistence,
    env_passthrough: list[str] | None,
    track_completion: bool,
    pin_guard: Callable[[], bool] | None,
    epoch_guard: Callable[[], bool] | None,
    seal: SealPlan | None,
    on_pin_trip: Callable[[], None] | None,
    entry_hold: script_store.EntryHold | None,
) -> str:
    """Spawn command in background, persist a jobs row, return job_id immediately.

    pin_guard (approve_script runs): checked right after the spawn (False kills the job) and
    again when it exits; a change fails the job with PIN_CHANGED_EXIT and a note on stderr.
    seal / on_pin_trip: as for execute(); a sealing digest mismatch fails the job the same way.
    epoch_guard (persistent-rule runs, issue #156): checked before and right after the spawn
    only; False (the approving rule was revoked) fails the job the same way, with its own note.

    The asyncio watcher task handles timeout and final status update.
    Foreground execution path is completely unchanged.

    If track_completion is True, an asyncio.Event is registered for job_id
    before the watcher task is scheduled, so a caller (e.g. the inline path
    diverting per issue #46) can await wait_for_job(job_id, ...) for it.
    Callers that pass track_completion=True MUST call discard_job_tracking()
    in a finally block to keep the tracking dict bounded.
    """
    if seal is not None and pin_guard is None:
        raise ValueError("a seal plan requires a pin_guard (the original must still be checked)")

    # Validate cwd — same logic as foreground execute()
    resolved, cwd_error = resolve_cwd(cwd)
    if cwd_error is not None or resolved is None:
        raise ValueError(cwd_error)

    job_id = str(uuid.uuid4())
    job_dir = _job_dir_base() / job_id
    job_dir.mkdir(parents=True, exist_ok=True)

    stdout_path = job_dir / "stdout.log"
    stderr_path = job_dir / "stderr.log"

    env = _build_env(env_passthrough)

    effective_timeout = min(timeout_s, MAX_TIMEOUT_S)

    # swapped or rewritten between the approval check and here: spawn a no-op instead of the
    # command; the job then fails with PIN_CHANGED_EXIT (see _watch)
    stop_message = await _guard_stop_message_async(pin_guard, epoch_guard)
    pin_changed = stop_message is not None

    spawn = _Spawn(["/bin/bash", "-c", ":"])
    if not pin_changed:
        try:
            spawn = await _prepare_spawn_async(command, seal)
        except SealMismatchError as exc:
            logger.warning("approve_script job refused: %s", exc)
            await asyncio.to_thread(_notify_trip, on_pin_trip)
            stop_message = PIN_CHANGED_MESSAGE
            pin_changed = True
        except SealError as exc:  # tampered / unavailable store copy: refused, rule kept
            stop_message = _seal_refusal(exc)
            pin_changed = True
        else:
            if seal is not None:
                # the copy took a while to prepare: re-check before the interpreter starts
                try:
                    stop_message = await _guard_stop_message_async(pin_guard, epoch_guard)
                except BaseException:
                    spawn.close()
                    raise
                if stop_message is not None:
                    spawn.close()
                    spawn = _Spawn(["/bin/bash", "-c", ":"])
                    pin_changed = True

    try:
        stdout_file = stdout_path.open("wb")
        try:
            stderr_file = stderr_path.open("wb")
        except BaseException:
            stdout_file.close()
            raise
    except BaseException:
        spawn.close()  # the sealed copy's fd must not leak when the log files cannot be opened
        raise

    # Captured before spawn so _watch() can compute a real duration_ms when it
    # reconciles the shell_calls row (issue #49).
    spawn_started_at = time.monotonic()

    launch = job_scope.Launch(spawn.argv)
    try:
        if not pin_changed:  # the no-op stand-in for a refused job needs no gate
            launch = job_scope.plan(spawn.argv, job_id, env)
        try:
            proc = await _spawn_background(
                launch.argv,
                spawn,
                resolved,
                launch.env or env,
                stdout_file,
                stderr_file,
                launch.pass_fds,
            )
        except FileNotFoundError as exc:
            # missing systemd-run binary: nothing exec'd, so one unscoped retry is safe (#270)
            if not launch.wrapped or exc.filename != launch.argv[0]:
                raise
            launch.abandon()
            job_scope.mark_fallback("systemd-run vanished")
            launch = job_scope.plan(spawn.argv, job_id, env)
            proc = await _spawn_background(
                launch.argv,
                spawn,
                resolved,
                launch.env or env,
                stdout_file,
                stderr_file,
                launch.pass_fds,
            )
        launch.spawned()
    except BaseException:
        launch.abandon()
        stdout_file.close()
        stderr_file.close()
        raise
    finally:
        spawn.close()

    stdout_file.close()
    stderr_file.close()
    _register_job(job_id, proc.pid, launch.unit)
    # the audit-row markers the watcher appends when the job ends (the row is pre-written)
    end_markers = [SEALED_MARKER] if spawn.sealed else []

    try:
        # the payload starts only after the scope is registered and the guards (re-)passed
        registered = launch.unit is None or await _wait_scope_async(proc, launch.unit)
        if not pin_changed:
            stop_message = await _guard_stop_message_async(pin_guard, epoch_guard)
            if stop_message is not None:
                pin_changed = True  # changed between the pre-spawn check and the spawn: stop it
                launch.abandon()
                await _terminate_group_async(proc, launch.unit)
        if not registered and not pin_changed:
            # the gate never opened: the command did not run
            launch.abandon()
            await _terminate_group_async(proc, launch.unit)
            await asyncio.to_thread(job_scope.verify_launcher)
            _forget_job(job_id)
            raise RuntimeError(SCOPE_START_MESSAGE.strip())
    except asyncio.CancelledError:
        # Cancelled during the awaited re-hash: the child is not tracked yet, so kill it here.
        launch.abandon()
        await asyncio.shield(_terminate_group_async(proc, launch.unit))
        _forget_job(job_id)
        await _finalize_cancelled_call(persistence, telemetry_id, spawn_started_at)
        raise
    except BaseException:
        launch.abandon()
        _forget_job(job_id)
        raise
    if stop_message == PIN_CHANGED_MESSAGE:
        end_markers.append(PIN_CHANGED_MARKER)  # known now: the watcher may be closed unrun

    step: asyncio.Future[Any] | None = None  # the worker-thread step a cancellation may orphan
    try:
        step = asyncio.ensure_future(
            asyncio.to_thread(
                persistence.create_job,
                job_id=job_id,
                telemetry_id=telemetry_id,
                raw_cmd=command,
                cwd=cwd,
                agent_id=agent_id,
                timeout_s=timeout_s,
                stdout_path=str(stdout_path),
                stderr_path=str(stderr_path),
                pid=proc.pid,
                kind="process",
            )
        )
        try:
            await asyncio.shield(step)
        except Exception:
            logger.exception(
                "Failed to persist job row for job %s; killing orphaned process (pid %d)",
                job_id,
                proc.pid,
            )
            launch.abandon()
            await _terminate_group_async(proc, launch.unit)
            _forget_job(job_id)
            try:
                await proc.wait()
            except Exception:
                logger.exception("Error reaping killed process for job %s", job_id)
            raise

        if not pin_changed and launch.gated:  # a refused job's no-op stand-in has no gate
            # a revocation can land during the insert await above: re-check before the gate
            # opens. The epoch check and the release share one worker-thread step under the
            # revocation barrier, so no revocation can commit between them.
            if await _pin_guard_changed(pin_guard):
                stop_message = PIN_CHANGED_MESSAGE
            else:
                step = asyncio.ensure_future(
                    asyncio.to_thread(_release_guarded, launch, epoch_guard)
                )
                stop_message = await asyncio.shield(step)
            if stop_message is not None:
                pin_changed = True  # the watcher records the terminal row (gate exits 126)
                if stop_message == PIN_CHANGED_MESSAGE:
                    end_markers.append(PIN_CHANGED_MARKER)
    except asyncio.CancelledError:
        await _discard_cancelled_job(
            persistence, job_id, launch, proc, step, telemetry_id, spawn_started_at
        )
        raise
    launch.abandon()  # released already, or refused: close whatever is left
    if track_completion:
        _job_completion[job_id] = asyncio.Event()
    if spawn.sealed:
        _remember_sealed(job_id)

    async def _watch() -> None:
        closing = False
        try:
            try:
                await asyncio.wait_for(proc.wait(), timeout=effective_timeout)
                rc = proc.returncode
                changed = pin_changed or await _pin_guard_changed(pin_guard)
                if changed:
                    rc = PIN_CHANGED_EXIT
                    note = stop_message or PIN_CHANGED_MESSAGE
                    if note == PIN_CHANGED_MESSAGE and PIN_CHANGED_MARKER not in end_markers:
                        end_markers.append(PIN_CHANGED_MARKER)  # found at exit
                    with contextlib.suppress(OSError), stderr_path.open("ab") as fh:
                        fh.write(note.encode())
                status = "completed" if rc == 0 else "failed"
                if job_id in _kill_requested:
                    # shell_kill signalled this job (issue #46): record "killed",
                    # keeping exit_code. Whichever of this write and the route's
                    # conditional write lands first wins; the other is a no-op.
                    status = "killed"
                logger.debug("Background job %s exited on its own (exit_code=%s)", job_id, rc)
                if _job_is_terminal(persistence, job_id):
                    return
                await asyncio.to_thread(
                    persistence.update_job_status,
                    job_id,
                    status=status,
                    exit_code=rc,
                    finished_at=_now_iso(),
                    only_if_running=True,
                )
            except TimeoutError:
                logger.info(
                    "Background job %s hit its executor timeout (%ss); "
                    "terminating SIGTERM->grace->SIGKILL",
                    job_id,
                    effective_timeout,
                )
                await _terminate_group_async(proc, launch.unit)
                await proc.wait()
                if _job_is_terminal(persistence, job_id):
                    return
                await asyncio.to_thread(
                    persistence.update_job_status,
                    job_id,
                    status="timed_out",
                    exit_code=proc.returncode,
                    finished_at=_now_iso(),
                    only_if_running=True,
                )
            except Exception:
                logger.exception("Unexpected error in background watcher for job %s", job_id)
        except GeneratorExit:
            # The coroutine is being close()d (typically by GC after its event
            # loop died with this task still pending), not cancelled.
            closing = True
            raise
        finally:
            _forget_job(job_id)
            # Reconcile the shell_calls row pre-written as decision="running"
            # (issue #49): every dispatch through execute_background() writes
            # that row up front — jobs.telemetry_id has an immediate FK on
            # shell_calls(id) and Persistence opens every connection with
            # PRAGMA foreign_keys=ON — but nothing used to update it once the
            # job actually finished, so a completed job stayed recorded as
            # "running" forever, corrupting health_stats() denominators and
            # issue #41's decision-aware retention.
            #
            # This MUST run before event.set() below. For a job that finishes
            # within the inline budget, server.py's own unconditional
            # finalize_call runs (via _run_with_inline_budget) only after
            # wait_for_job() observes event.set() — so reconciling here first
            # means the watcher's write always lands before the server's, and
            # only_if_running=True makes the watcher's write a safe no-op in
            # that case: the server's unconditional write deterministically
            # wins. Reversing this ordering would let the watcher's write win
            # instead, silently dropping the server's more specific
            # decision_path (e.g. "inline_budget_divert").
            try:
                job_row = persistence.get_job(job_id)
                if job_row is not None:
                    duration_ms = int((time.monotonic() - spawn_started_at) * 1000)

                    def _finalize() -> None:
                        persistence.finalize_call(
                            telemetry_id,
                            decision="executed",  # the command did run, even if timed_out/killed
                            exit_code=job_row.get("exit_code"),
                            stdout_bytes=_log_size_bytes(job_row.get("stdout_path")),
                            stderr_bytes=_log_size_bytes(job_row.get("stderr_path")),
                            duration_ms=duration_ms,
                            decision_path=None,  # preserve the prewritten path
                            only_if_running=True,
                            append_path=_end_markers(
                                end_markers, revoked=stop_message == RULE_REVOKED_MESSAGE
                            ),
                        )

                    if closing:
                        # Never await while the coroutine is being closed. GC
                        # can run coro.close() on any thread, including one
                        # already inside ThreadPoolExecutor.submit holding the
                        # executor's non-reentrant _shutdown_lock;
                        # asyncio.to_thread -> run_in_executor -> submit would
                        # re-acquire it on the same thread (self-deadlock) and
                        # block every other thread on the global shutdown lock.
                        _finalize()
                    else:
                        await asyncio.to_thread(_finalize)
            except Exception:
                logger.exception(
                    "Failed to reconcile shell_calls row for job %s (telemetry_id=%s)",
                    job_id,
                    telemetry_id,
                )
            if entry_hold is not None:
                # the process has ended: its store entry may now be collected (before event.set
                # so a waiter that sees the job finished also sees the sweep done)
                if closing:
                    entry_hold.release()
                else:
                    await asyncio.shield(asyncio.to_thread(entry_hold.release))
            event = _job_completion.get(job_id)
            if event is not None:
                event.set()

    # Hold a strong reference: the loop only keeps weak refs to tasks, so a
    # pending watcher could otherwise be garbage collected mid-flight. This
    # does not help when the loop itself dies with the task pending; the
    # GeneratorExit handling in _watch() still covers that case.
    task = asyncio.create_task(_watch(), name=f"bg-watch-{job_id}")
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)
    if entry_hold is not None:
        # a watcher cancelled before it ever ran never reaches its finally; release is idempotent
        task.add_done_callback(lambda _t: entry_hold.release())

    return job_id


async def wait_for_job(job_id: str, timeout_s: float) -> bool:
    """Await terminal state for a job registered via execute_background(...,
    track_completion=True).

    Returns True if the job reached a terminal state within timeout_s, False
    on timeout or if job_id was never tracked (issue #46: lets the inline
    execute() path divert a slow command to the background job path and
    still get a fast result if it finishes quickly after all).
    """
    event = _job_completion.get(job_id)
    if event is None:
        return False
    try:
        await asyncio.wait_for(event.wait(), timeout=timeout_s)
    except TimeoutError:
        return False
    return True


def discard_job_tracking(job_id: str) -> None:
    """Remove job_id's completion Event, if any.

    Callers that pass track_completion=True to execute_background() MUST
    call this in a finally block so _job_completion stays bounded.
    """
    _job_completion.pop(job_id, None)


def _log_size_bytes(path: str | None) -> int:
    """Best-effort byte count of a job log file via stat(), 0 on OSError.

    Deliberately does NOT read the file into memory the way _read_log_bytes()
    does for the inline job_result() path — a background job may have run
    for an hour and produced a very large log, so reconciling shell_calls
    (see _watch()) must stay O(1) in log size. st_size is also the more
    accurate figure for the output_bytes_stdout/output_bytes_stderr columns:
    it is the bytes actually produced, whereas the inline path records
    len(exec_result.stdout), the length of the (possibly truncated) decoded
    string.
    """
    if not path:
        return 0
    try:
        return Path(path).stat().st_size
    except OSError:
        return 0


def _read_log_bytes(path: str | None) -> bytes:
    """Best-effort read of a job log file.

    Missing/unreadable files are treated as empty rather than raising, since
    job_result() must not fail just because a log file was cleaned up or
    never flushed.
    """
    if not path:
        return b""
    try:
        return Path(path).read_bytes()
    except OSError:
        return b""


def job_result(*, job_id: str, persistence: Persistence) -> ExecutionResult | None:
    """Build an ExecutionResult for a finished background job.

    Reads the jobs row and the persisted stdout/stderr log files, applying
    the exact same truncation rule and marker text as execute() (via
    _build_truncated) so callers cannot tell inline and diverted-background
    results apart by their output formatting.

    Returns None if the job row does not exist or is still running.
    stdout_full_path/stderr_full_path point at the existing job log file
    (never a fresh overflow file — the log already holds the full output)
    and are set only when that stream was actually truncated, matching
    execute()'s contract. duration_ms is always 0; the server computes its
    own from job timestamps.
    """
    row = persistence.get_job(job_id)
    if row is None or row.get("status") == "running":
        return None

    raw_stdout = _read_log_bytes(row.get("stdout_path"))
    raw_stderr = _read_log_bytes(row.get("stderr_path"))

    stdout, stdout_truncated = _build_truncated(raw_stdout, OUTPUT_HEAD_BYTES, OUTPUT_TAIL_BYTES)
    stderr, stderr_truncated = _build_truncated(raw_stderr, OUTPUT_HEAD_BYTES, OUTPUT_TAIL_BYTES)

    exit_code = row.get("exit_code")

    return ExecutionResult(
        exit_code=exit_code if exit_code is not None else -1,
        stdout=stdout,
        stderr=stderr,
        stdout_full_path=row.get("stdout_path") if stdout_truncated else None,
        stderr_full_path=row.get("stderr_path") if stderr_truncated else None,
        duration_ms=0,
        timed_out=row.get("status") == "timed_out",
        # the watcher appends the revoked note after the command's own stderr (issue #156)
        rule_revoked=exit_code == PIN_CHANGED_EXIT
        and raw_stderr.endswith(RULE_REVOKED_MESSAGE.encode()),
        pin_changed=exit_code == PIN_CHANGED_EXIT
        and raw_stderr.endswith(PIN_CHANGED_MESSAGE.encode()),
        sealed=job_id in _sealed_jobs,
    )
