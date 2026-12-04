"""The sealed-copy fd of execute_background is closed on every early exit (#158/#160)."""

from __future__ import annotations

import asyncio
import hashlib
import os
import threading
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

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


def _run(tmp_path: Path, plan: executor.SealPlan) -> Any:
    return executor.execute_background(
        command="bash ./x.sh",
        cwd=str(tmp_path),
        telemetry_id="t",
        agent_id="a",
        persistence=MagicMock(),
        seal=plan,
    )


@pytest.mark.asyncio
async def test_the_sealed_fd_is_closed_when_the_log_files_cannot_be_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    real_open = Path.open

    def failing_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self.name == "stderr.log":
            raise OSError("disk full")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", failing_open)
    plan = _plan(tmp_path)
    fds_before = len(os.listdir("/proc/self/fd"))

    with pytest.raises(OSError, match="disk full"):
        await _run(tmp_path, plan)

    assert len(os.listdir("/proc/self/fd")) == fds_before


@pytest.mark.asyncio
async def test_the_sealed_fd_is_closed_when_the_run_is_cancelled_while_sealing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    plan = _plan(tmp_path)
    real_prepare = executor._prepare_spawn
    entered = threading.Event()
    release = threading.Event()
    finished = threading.Event()

    def slow_prepare(command: str, seal: Any) -> Any:
        entered.set()
        release.wait(10)
        try:
            return real_prepare(command, seal)
        finally:
            finished.set()

    monkeypatch.setattr(executor, "_prepare_spawn", slow_prepare)
    fds_before = len(os.listdir("/proc/self/fd"))
    task = asyncio.create_task(_run(tmp_path, plan))
    for _ in range(500):
        if entered.is_set():
            break
        await asyncio.sleep(0.01)
    assert entered.is_set()

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    release.set()
    for _ in range(500):  # the thread finishes and its late result is closed by the callback
        if finished.is_set() and len(os.listdir("/proc/self/fd")) == fds_before:
            break
        await asyncio.sleep(0.01)

    assert len(os.listdir("/proc/self/fd")) == fds_before
