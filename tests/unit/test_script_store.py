"""script_store: the persistent store of approved script copies (issues #158 / #160)."""

from __future__ import annotations

import hashlib
import os
import stat
import time
from pathlib import Path
from typing import Any

import pytest

from shell_runner import script_store


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _store(tmp_path: Path) -> str:
    return str(tmp_path / "state" / script_store.STORE_DIRNAME)


def test_the_store_is_a_sibling_of_the_database(tmp_path: Path) -> None:
    db = tmp_path / "data" / "telemetry.sqlite3"
    assert script_store.store_dir_for(db) == str(tmp_path / "data" / "script-store")


@pytest.mark.parametrize(
    ("original", "suffix"),
    [("/x/job.py", ".py"), ("/x/job.sh", ".sh"), ("/x/tool", ""), ("/x/a.b c", ""), ("/x/.rc", "")],
)
def test_entries_are_named_by_digest_and_keep_a_plain_extension(original: str, suffix: str) -> None:
    digest = _sha(b"x")
    assert script_store.entry_path("/s", digest, original) == f"/s/{digest}{suffix}"


def test_an_entry_name_must_be_a_digest() -> None:
    with pytest.raises(ValueError, match="sha256"):
        script_store.entry_path("/s", "../../etc/passwd", "/x/a.sh")


def test_write_is_atomic_verified_and_read_only(tmp_path: Path) -> None:
    data = b"print('hi')\n"
    path = script_store.entry_path(_store(tmp_path), _sha(data), "/x/a.py")
    script_store.write_entry(path, data, _sha(data))
    store = Path(path).parent
    assert Path(path).read_bytes() == data
    assert stat.S_IMODE(os.stat(path).st_mode) == script_store.ENTRY_MODE
    assert stat.S_IMODE(os.stat(store).st_mode) == script_store.DIR_MODE
    assert os.listdir(store) == [Path(path).name]  # no temporary file left behind
    script_store.verify_entry(path, _sha(data))
    script_store.write_entry(path, data, _sha(data))  # rewriting the same digest is harmless
    assert os.listdir(store) == [Path(path).name]


def test_write_refuses_bytes_that_do_not_match_the_digest(tmp_path: Path) -> None:
    path = script_store.entry_path(_store(tmp_path), _sha(b"a"), "/x/a.sh")
    with pytest.raises(ValueError, match="hash"):
        script_store.write_entry(path, b"b", _sha(b"a"))
    assert not Path(path).exists()


def test_a_failed_write_leaves_no_entry_and_no_temporary_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = b"echo hi\n"
    path = script_store.entry_path(_store(tmp_path), _sha(data), "/x/a.sh")

    def full_disk(*_args: Any) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(script_store.os, "fsync", full_disk)
    with pytest.raises(OSError, match="No space"):
        script_store.write_entry(path, data, _sha(data))
    monkeypatch.undo()
    assert os.listdir(Path(path).parent) == []


def test_an_existing_store_directory_is_tightened_and_a_foreign_one_refused(
    tmp_path: Path,
) -> None:
    data = b"x\n"
    store = Path(_store(tmp_path))
    store.mkdir(parents=True, mode=0o755)
    store.chmod(0o755)
    path = script_store.entry_path(str(store), _sha(data), "/x/a.sh")
    script_store.write_entry(path, data, _sha(data))
    assert stat.S_IMODE(store.stat().st_mode) == script_store.DIR_MODE

    other = tmp_path / "other"
    other.mkdir()
    linked = tmp_path / "linked-store"
    linked.symlink_to(other)  # a symlink is not the server's directory
    with pytest.raises(OSError, match="not a directory"):
        script_store.write_entry(
            script_store.entry_path(str(linked), _sha(data), "/x/a.sh"), data, _sha(data)
        )


def test_verify_tells_missing_from_tampered(tmp_path: Path) -> None:
    data = b"echo hi\n"
    path = script_store.entry_path(_store(tmp_path), _sha(data), "/x/a.sh")
    with pytest.raises(FileNotFoundError):
        script_store.verify_entry(path, _sha(data))
    script_store.write_entry(path, data, _sha(data))
    os.chmod(path, 0o600)
    Path(path).write_bytes(b"echo ho\n")
    with pytest.raises(script_store.EntryTamperedError):
        script_store.verify_entry(path, _sha(data))
    os.unlink(path)
    os.mkdir(path)
    with pytest.raises(script_store.EntryTamperedError):
        script_store.verify_entry(path, _sha(data))


def _entry(store: str, data: bytes, original: str = "/x/a.sh") -> Path:
    path = script_store.entry_path(store, _sha(data), original)
    script_store.write_entry(path, data, _sha(data))
    return Path(path)


def test_gc_removes_unreferenced_entries_and_keeps_shared_ones(tmp_path: Path) -> None:
    store = _store(tmp_path)
    shared_sh = _entry(store, b"shared\n")
    shared_py = _entry(store, b"shared\n", "/y/b.py")  # same digest, another extension
    dropped = _entry(store, b"dropped\n")
    stray = Path(store) / "not-an-entry"
    stray.write_text("x")

    removed = script_store.collect_garbage(store, {_sha(b"shared\n"), "unrelated"})

    assert removed == 2
    assert shared_sh.exists()
    assert shared_py.exists()
    assert not dropped.exists()
    assert not stray.exists()


@pytest.fixture
def idle_calls(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Isolated refcounts; the idle hook records each call."""
    calls: list[int] = []
    monkeypatch.setattr(script_store, "_in_use", {})
    monkeypatch.setattr(script_store, "_idle_hook", lambda: calls.append(1))
    return calls


def test_gc_keeps_an_unreferenced_entry_while_it_is_held(
    tmp_path: Path, idle_calls: list[int]
) -> None:
    store = _store(tmp_path)
    used = _entry(store, b"used\n")
    other = _entry(store, b"other\n")
    held = script_store.hold(str(used))

    assert script_store.collect_garbage(store, set()) == 1
    assert used.exists()
    assert not other.exists()

    held.release()
    assert idle_calls == [1]  # the last holder ended: the hook sweeps
    assert script_store.collect_garbage(store, set()) == 1
    assert not used.exists()


def test_an_entry_is_idle_only_when_every_holder_released(idle_calls: list[int]) -> None:
    first = script_store.hold("/s/e.sh")
    second = script_store.hold("/s/e.sh")
    assert script_store.in_use_count("/s/e.sh") == 2

    first.release()
    assert (script_store.in_use_count("/s/e.sh"), idle_calls) == (1, [])
    second.release()
    assert (script_store.in_use_count("/s/e.sh"), idle_calls) == (0, [1])


def test_releasing_twice_releases_once(idle_calls: list[int]) -> None:
    first = script_store.hold("/s/e.sh")
    second = script_store.hold("/s/e.sh")
    first.release()
    first.release()
    assert script_store.in_use_count("/s/e.sh") == 1
    second.release()
    assert idle_calls == [1]


def test_a_failing_idle_hook_does_not_break_the_release(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> None:
        raise RuntimeError("sweep failed")

    monkeypatch.setattr(script_store, "_in_use", {})
    monkeypatch.setattr(script_store, "_idle_hook", boom)
    script_store.hold("/s/e.sh").release()
    assert script_store.in_use_count("/s/e.sh") == 0


def test_gc_spares_a_fresh_temporary_file_and_removes_a_stale_one(tmp_path: Path) -> None:
    store = Path(_store(tmp_path))
    store.mkdir(parents=True)
    fresh = store / ".tmp-fresh"
    stale = store / ".tmp-stale"
    fresh.write_text("x")
    stale.write_text("x")
    old = time.time() - 2 * 3600
    os.utime(stale, (old, old))
    assert script_store.collect_garbage(str(store), set()) == 1
    assert fresh.exists()
    assert not stale.exists()


def test_gc_of_a_missing_store_does_nothing(tmp_path: Path) -> None:
    assert script_store.collect_garbage(str(tmp_path / "absent"), set()) == 0
