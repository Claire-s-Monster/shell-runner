"""executor.prepare_store_entry / store_script: which failures are a pin trip (the original no
longer matches: the rule is revoked) and which only refuse the run (the stored copy is
tampered or unavailable: the rule is kept). Issues #158 / #160."""

from __future__ import annotations

import errno
import gc
import hashlib
import os
from pathlib import Path
from typing import Any

import pytest

from shell_runner import executor, script_store


@pytest.fixture(autouse=True)
def _any_cwd(monkeypatch: pytest.MonkeyPatch) -> None:
    """tmp_path is a valid cwd whatever the developer's cwd-roots config says."""
    monkeypatch.setattr(executor, "_CWD_ROOTS", [Path("/")])
    monkeypatch.setattr(executor, "_CWD_ROOTS_ERROR", None)


def _plan(tmp_path: Path, text: str = "echo hi\n") -> executor.SealPlan:
    script = tmp_path / "x.sh"
    script.write_text(text)
    digest = hashlib.sha256(script.read_bytes()).hexdigest()
    store = str(tmp_path / "state" / script_store.STORE_DIRNAME)
    return executor.SealPlan(
        kind="shell",
        argv_prefix=("/bin/bash",),
        script_path=str(script),
        real_path=str(script),
        sha256=digest,
        store_path=script_store.entry_path(store, digest, str(script)),
    )


def test_a_missing_entry_is_re_created_from_a_matching_original(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    executor.prepare_store_entry(plan)
    assert Path(plan.store_path).read_bytes() == b"echo hi\n"
    assert plan.store_path.endswith(f"{plan.sha256}.sh")


def test_a_missing_entry_with_a_changed_original_is_a_mismatch(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    Path(plan.real_path).write_text("echo other\n")
    with pytest.raises(executor.SealMismatchError):
        executor.prepare_store_entry(plan)
    assert not Path(plan.store_path).exists()


def test_a_missing_entry_with_a_missing_original_is_a_mismatch(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    Path(plan.real_path).unlink()
    with pytest.raises(executor.SealMismatchError):
        executor.prepare_store_entry(plan)


def test_a_tampered_entry_is_refused_even_when_the_original_matches(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    executor.store_script(plan)
    entry = Path(plan.store_path)
    entry.chmod(0o600)
    entry.write_text("echo tampered\n")
    with pytest.raises(executor.SealTamperedError):
        executor.prepare_store_entry(plan)
    assert entry.read_text() == "echo tampered\n"  # left for inspection, not silently repaired


def test_a_symlinked_entry_is_tampered(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    Path(plan.store_path).parent.mkdir(parents=True)
    Path(plan.store_path).symlink_to(plan.real_path)  # same bytes, but not a plain file
    with pytest.raises(executor.SealTamperedError):
        executor.prepare_store_entry(plan)


@pytest.mark.parametrize("err", [errno.EIO, errno.EINTR])
def test_a_transient_error_reading_the_original_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, err: int
) -> None:
    plan = _plan(tmp_path)

    def failing_read(*_args: Any) -> bytes:
        raise OSError(err, os.strerror(err))

    monkeypatch.setattr(executor.os, "read", failing_read)
    with pytest.raises(executor.SealUnavailableError):
        executor.prepare_store_entry(plan)


@pytest.mark.parametrize("err", [errno.EIO, errno.EINTR])
def test_a_transient_error_reading_the_entry_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, err: int
) -> None:
    plan = _plan(tmp_path)
    executor.store_script(plan)

    def failing_verify(*_args: Any) -> None:
        raise OSError(err, os.strerror(err))

    monkeypatch.setattr(script_store, "verify_entry", failing_verify)
    with pytest.raises(executor.SealUnavailableError):
        executor.prepare_store_entry(plan)


def test_any_unexpected_failure_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plan = _plan(tmp_path)

    def broken(*_args: Any) -> None:
        raise ValueError("not an OSError")

    monkeypatch.setattr(script_store, "write_entry", broken)
    with pytest.raises(executor.SealUnavailableError):
        executor.prepare_store_entry(plan)


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permission bits")
def test_an_unwritable_store_is_unavailable(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    state = Path(plan.store_path).parent.parent
    state.mkdir()
    state.chmod(0o500)  # the store directory cannot be created
    try:
        with pytest.raises(executor.SealUnavailableError):
            executor.store_script(plan)
        with pytest.raises(executor.SealUnavailableError):
            executor.prepare_store_entry(plan)
    finally:
        state.chmod(0o700)


def test_store_script_replaces_a_broken_entry_with_the_verified_bytes(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    entry = Path(plan.store_path)
    entry.parent.mkdir(parents=True)
    entry.write_text("echo junk\n")
    executor.store_script(plan)
    assert entry.read_bytes() == b"echo hi\n"
    executor.prepare_store_entry(plan)  # verifies


def _open_fds() -> int:
    return len(os.listdir("/proc/self/fd"))


def test_the_sealed_copy_holds_the_entry_and_cannot_be_written(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    executor.store_script(plan)
    fd = executor._entry_copy(plan)
    try:
        assert os.pread(fd, 100, 0) == b"echo hi\n"
        with pytest.raises(PermissionError):
            os.pwrite(fd, b"X", 0)
        with pytest.raises(PermissionError):
            os.ftruncate(fd, 0)
    finally:
        os.close(fd)


def test_an_entry_rewritten_between_the_check_and_the_copy_is_tampered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plan = _plan(tmp_path)
    executor.store_script(plan)
    real = executor.prepare_store_entry

    def verified_then_rewritten(p: executor.SealPlan) -> None:
        real(p)
        entry = Path(p.store_path)
        entry.chmod(0o600)
        entry.write_text("echo rewritten\n")

    monkeypatch.setattr(executor, "prepare_store_entry", verified_then_rewritten)
    gc.collect()  # fds leaked by earlier tests must not be reclaimed inside the window
    fds_before = _open_fds()
    with pytest.raises(executor.SealTamperedError):
        executor._prepare_spawn("bash ./x.sh", plan)
    assert _open_fds() == fds_before


@pytest.mark.parametrize("err", [errno.EIO, errno.EINTR])
def test_a_transient_error_reading_the_entry_for_the_copy_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, err: int
) -> None:
    plan = _plan(tmp_path)
    executor.store_script(plan)

    def failing_read(*_args: Any) -> bytes:
        raise OSError(err, os.strerror(err))

    monkeypatch.setattr(executor.os, "read", failing_read)  # verify_entry uses pread
    with pytest.raises(executor.SealUnavailableError):
        executor._prepare_spawn("bash ./x.sh", plan)


def test_no_memfd_refuses_the_run_without_a_trip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = tmp_path / "ran"
    plan = _plan(tmp_path, f"touch {marker}\n")
    executor.store_script(plan)

    def no_memfd(*_args: Any) -> int:
        raise OSError(errno.ENOSYS, "memfd_create is not available")

    monkeypatch.setattr(executor, "_memfd_create", no_memfd)
    tripped: list[int] = []
    result = executor.execute(
        command="bash ./x.sh",
        cwd=str(tmp_path),
        seal=plan,
        pin_guard=lambda: True,
        on_pin_trip=lambda: tripped.append(1),
    )
    assert result.exit_code == executor.PIN_CHANGED_EXIT
    assert (result.pin_changed, result.sealed) == (False, False)
    assert "script store could not be used" in result.stderr
    assert tripped == []
    assert not marker.exists()


@pytest.mark.parametrize("err", [errno.EIO, errno.EINTR, errno.EPERM])
def test_a_sealing_failure_is_unavailable_and_closes_the_memfd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, err: int
) -> None:
    plan = _plan(tmp_path)
    executor.store_script(plan)
    created: list[int] = []
    real_create = executor._memfd_create

    def recording_create(name: str, flags: int) -> int:
        fd = real_create(name, flags)
        created.append(fd)
        return fd

    def failing_fcntl(*_args: Any) -> int:
        raise OSError(err, os.strerror(err))

    monkeypatch.setattr(executor, "_memfd_create", recording_create)
    monkeypatch.setattr(executor.fcntl, "fcntl", failing_fcntl)
    gc.collect()  # fds leaked by earlier tests must not be reclaimed inside the window
    fds_before = _open_fds()
    with pytest.raises(executor.SealUnavailableError):
        executor._prepare_spawn("bash ./x.sh", plan)
    assert created
    assert _open_fds() == fds_before


def test_the_inline_run_closes_the_memfd_when_the_spawn_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plan = _plan(tmp_path)
    executor.store_script(plan)

    def failing_popen(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError(errno.EAGAIN, "fork failed")

    monkeypatch.setattr(executor.subprocess, "Popen", failing_popen)
    gc.collect()  # fds leaked by earlier tests must not be reclaimed inside the window
    fds_before = _open_fds()
    result = executor.execute(
        command="bash ./x.sh", cwd=str(tmp_path), seal=plan, pin_guard=lambda: True
    )
    assert result.exit_code == -2
    assert not result.sealed  # no child started, so nothing ran from the stored copy
    assert _open_fds() == fds_before


def test_store_script_refuses_an_original_that_no_longer_matches(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    Path(plan.real_path).write_text("echo other\n")
    with pytest.raises(executor.SealMismatchError):
        executor.store_script(plan)
    assert not Path(plan.store_path).exists()
