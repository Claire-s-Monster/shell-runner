"""executor.seal_script / _sealed_copy: which failures mean 'detect-only' and which a trip."""

from __future__ import annotations

import errno
import hashlib
import os
from pathlib import Path
from typing import Any

import pytest

from shell_runner import executor


def _plan(tmp_path: Path) -> executor.SealPlan:
    script = tmp_path / "x.sh"
    script.write_text("echo hi\n")
    return executor.SealPlan(
        kind="shell",
        argv_prefix=("/bin/bash",),
        script_path=str(script),
        real_path=str(script),
        sha256=hashlib.sha256(script.read_bytes()).hexdigest(),
    )


@pytest.mark.parametrize("err", [errno.EIO, errno.EINTR])
def test_a_transient_read_error_is_unavailable_not_a_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, err: int
) -> None:
    plan = _plan(tmp_path)

    def failing_read(*_args: Any) -> bytes:
        raise OSError(err, os.strerror(err))

    monkeypatch.setattr(executor.os, "read", failing_read)
    with pytest.raises(executor.SealUnavailableError):
        executor.seal_script(plan)


def test_a_missing_original_is_still_a_mismatch(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    Path(plan.real_path).unlink()
    with pytest.raises(executor.SealMismatchError):
        executor.seal_script(plan)


def test_any_failure_while_sealing_is_unavailable_and_closes_the_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plan = _plan(tmp_path)

    def broken(*_args: Any) -> Any:
        raise ValueError("not an OSError")

    monkeypatch.setattr(executor.fcntl, "fcntl", broken)
    fds_before = len(os.listdir("/proc/self/fd"))
    with pytest.raises(executor.SealUnavailableError):
        executor.seal_script(plan)
    assert len(os.listdir("/proc/self/fd")) == fds_before


def test_a_digest_mismatch_stays_a_mismatch_and_closes_the_fd(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    fds_before = len(os.listdir("/proc/self/fd"))
    with pytest.raises(executor.SealMismatchError):
        executor._sealed_copy(b"other\n", plan.sha256)
    assert len(os.listdir("/proc/self/fd")) == fds_before
