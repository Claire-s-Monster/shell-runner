"""Persistent store of approved script copies (approve_script, issues #158 / #160).

approve_script writes the verified bytes of the script a sealable run executes (see
script_pin.seal_plan) into a server-owned directory next to the database, and every later run
executes that copy instead of letting the interpreter open the original by path. Entries are
named by the sha256 of their bytes (the digest the rule pins) plus the original's extension,
so two rules pinning the same bytes share one entry. Files are written atomically (temporary
file in the store, fsync, re-hash, chmod 0400, rename, fsync of the directory) from bytes
already checked against the pin, never from a re-read of the original after hashing.

The store lives inside the server's writable state directory, so commands that run as the
server's uid can write to it too. Each run reads its entry once into a sealed memfd and
re-hashes it there (a mismatch refuses the run), and the main process executes that immutable
copy; Python spawn / forkserver children still re-read the entry by path, so the store is
tamper-evident, not tamper-proof.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import logging
import os
import posixpath
import re
import stat
import tempfile
import threading
import time
from collections.abc import Callable

logger = logging.getLogger(__name__)

STORE_DIRNAME = "script-store"
DIR_MODE = 0o700
ENTRY_MODE = 0o400  # read by the interpreter, never executed directly
MAX_ENTRY_BYTES = 64 << 20  # script_pin.MAX_SCRIPT_BYTES: a larger file is never pinned
_TMP_PREFIX = ".tmp-"
_TMP_MAX_AGE_S = 3600  # an older temporary file is a leftover of a crashed write
_DIGEST_LEN = 64
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")
_EXT_RE = re.compile(r"\.[A-Za-z0-9_-]{1,16}")


class EntryTamperedError(Exception):
    """A store entry exists but is not the bytes its name says (or not a plain file)."""


def store_dir_for(db_path: str | os.PathLike[str]) -> str:
    """The store directory that belongs to the database at `db_path` (its sibling)."""
    return posixpath.join(posixpath.dirname(os.path.abspath(db_path)), STORE_DIRNAME)


def entry_path(store_dir: str, digest: str, original: str) -> str:
    """Path of the entry holding the bytes `digest`, keeping the extension of `original`."""
    if not _DIGEST_RE.fullmatch(digest):
        raise ValueError(f"not a sha256 digest: {digest!r}")
    ext = posixpath.splitext(original)[1]
    return posixpath.join(store_dir, digest + (ext if _EXT_RE.fullmatch(ext) else ""))


def _fd_sha256(fd: int) -> str:
    digest = hashlib.sha256()
    offset = 0
    while chunk := os.pread(fd, 1 << 20, offset):
        offset += len(chunk)
        if offset > MAX_ENTRY_BYTES:
            raise EntryTamperedError("store entry is larger than any pinned script")
        digest.update(chunk)
    return digest.hexdigest()


def verify_entry(path: str, digest: str) -> None:
    """Check that the entry at `path` is a regular file whose bytes hash to `digest`.

    FileNotFoundError: there is no entry. EntryTamperedError: it is a symlink, not a regular
    file, or other bytes. Any other OSError (EIO, EACCES, ...) propagates.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise EntryTamperedError(f"store entry {path} is a symlink") from exc
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise EntryTamperedError(f"store entry {path} is not a regular file")
        if _fd_sha256(fd) != digest:
            raise EntryTamperedError(f"store entry {path} does not hash to its name")
    finally:
        os.close(fd)


def _ensure_dir(store_dir: str) -> None:
    """Create the store directory (0700) or check that it is a directory owned by this uid."""
    os.makedirs(store_dir, mode=DIR_MODE, exist_ok=True)
    st = os.lstat(store_dir)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise OSError(errno.ENOTDIR, "not a directory owned by the server uid", store_dir)
    if stat.S_IMODE(st.st_mode) != DIR_MODE:
        os.chmod(store_dir, DIR_MODE)


def _fsync_dir(directory: str) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_entry(path: str, data: bytes, digest: str) -> None:
    """Atomically write `data` (which must hash to `digest`) as the store entry `path`.

    A temporary file in the store is written, fsynced, re-hashed from offset 0, made 0400 and
    renamed over `path`; the directory is fsynced after the rename. OSError on any failure
    (the temporary file is removed).
    """
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("the bytes do not hash to the digest they are stored under")
    store_dir = posixpath.dirname(path)
    _ensure_dir(store_dir)
    fd, tmp = tempfile.mkstemp(prefix=_TMP_PREFIX, dir=store_dir)
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view) :]
            os.fsync(fd)
            if _fd_sha256(fd) != digest:
                raise OSError(errno.EIO, "the written copy does not verify", tmp)
            os.fchmod(fd, ENTRY_MODE)
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    _fsync_dir(store_dir)


def _keep(name: str, full: str, referenced: set[str], now: float) -> bool:
    if name.startswith(_TMP_PREFIX):
        try:
            return now - os.lstat(full).st_mtime < _TMP_MAX_AGE_S  # maybe a write in progress
        except OSError:
            return True
    stem = name[:_DIGEST_LEN]
    return _DIGEST_RE.fullmatch(stem) is not None and stem in referenced


# Entries a running job executes from (a Python job's __main__.__file__ is its entry, and spawn /
# forkserver children re-run it by path). In-memory refcount by entry path; guarded by _lock,
# which collect_garbage holds for its whole sweep so a hold and a deletion never interleave.
_lock = threading.Lock()
_in_use: dict[str, int] = {}
_idle_hook: Callable[[], None] | None = None


def set_idle_hook(hook: Callable[[], None] | None) -> None:
    """Register what runs when an entry's last running job ends (the server's store GC)."""
    global _idle_hook  # noqa: PLW0603
    _idle_hook = hook


class EntryHold:
    """One running job's claim on a store entry; release() is idempotent."""

    def __init__(self, path: str) -> None:
        self._path = path
        self._released = False

    def release(self) -> None:
        """Drop the claim; when it was the last one, run the idle hook (never raises)."""
        with _lock:
            if self._released:
                return
            self._released = True
            left = _in_use.get(self._path, 0) - 1
            if left > 0:
                _in_use[self._path] = left
                return
            _in_use.pop(self._path, None)
        hook = _idle_hook
        if hook is not None:
            try:
                hook()
            except Exception:  # noqa: BLE001 - a failed sweep must not break the finished run
                logger.exception("script store sweep after the last run of %s failed", self._path)


def hold(path: str) -> EntryHold:
    """Mark the entry `path` as in use by a run until the returned hold is released."""
    with _lock:
        _in_use[path] = _in_use.get(path, 0) + 1
    return EntryHold(path)


def in_use_count(path: str) -> int:
    """How many running jobs currently hold the entry `path`."""
    with _lock:
        return _in_use.get(path, 0)


def collect_garbage(store_dir: str, referenced: set[str]) -> int:
    """Delete the entries whose digest is not in `referenced`, and stale temporary files.

    An entry held by a running job (see hold) is kept even when unreferenced. Returns how many
    files were removed. A missing store is empty; a file that cannot be removed (a directory,
    a permission error) is skipped.
    """
    try:
        names = os.listdir(store_dir)
    except FileNotFoundError:
        return 0
    now = time.time()
    removed = 0
    with _lock:
        for name in names:
            full = posixpath.join(store_dir, name)
            if _in_use.get(full, 0) > 0 or _keep(name, full, referenced, now):
                continue
            try:
                os.unlink(full)
            except OSError:
                continue
            removed += 1
    return removed
