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
import os
import posixpath
import re
import stat
import tempfile
import time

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


def collect_garbage(store_dir: str, referenced: set[str]) -> int:
    """Delete the entries whose digest is not in `referenced`, and stale temporary files.

    Returns how many files were removed. A missing store is empty; a file that cannot be
    removed (a directory, a permission error) is skipped.
    """
    try:
        names = os.listdir(store_dir)
    except FileNotFoundError:
        return 0
    now = time.time()
    removed = 0
    for name in names:
        full = posixpath.join(store_dir, name)
        if _keep(name, full, referenced, now):
            continue
        try:
            os.unlink(full)
        except OSError:
            continue
        removed += 1
    return removed
