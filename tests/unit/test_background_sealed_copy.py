"""execute_background with a stored-copy plan (#158/#160): a run cancelled while the sealed copy
is prepared spawns nothing and leaks no fd, the fd is closed when the log files cannot be
opened, and a refused copy never spawns the script."""

from __future__ import annotations

import asyncio
import hashlib
import os
import threading
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from shell_runner import executor, script_store


@pytest.fixture(autouse=True)
def _any_cwd(monkeypatch: pytest.MonkeyPatch) -> None:
    """tmp_path is a valid cwd whatever the developer's cwd-roots config says."""
    monkeypatch.setattr(executor, "_CWD_ROOTS", [Path("/")])
    monkeypatch.setattr(executor, "_CWD_ROOTS_ERROR", None)


def _plan(tmp_path: Path) -> executor.SealPlan:
    script = tmp_path / "x.sh"
    script.write_text("echo hi\n")
    digest = hashlib.sha256(script.read_bytes()).hexdigest()
    store = str(tmp_path / script_store.STORE_DIRNAME)
    return executor.SealPlan(
        kind="shell",
        argv_prefix=("/bin/bash",),
        script_path=str(script),
        real_path=str(script),
        sha256=digest,
        store_path=script_store.entry_path(store, digest, str(script)),
    )


def _run(tmp_path: Path, plan: executor.SealPlan) -> Any:
    return executor.execute_background(
        command="bash ./x.sh",
        cwd=str(tmp_path),
        telemetry_id="t",
        agent_id="a",
        persistence=MagicMock(),
        seal=plan,
        pin_guard=lambda: True,
    )


def _open_fds() -> int:
    return len(os.listdir("/proc/self/fd"))


@pytest.mark.asyncio
async def test_a_run_cancelled_while_the_copy_is_prepared_spawns_nothing_and_closes_the_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    plan = _plan(tmp_path)
    executor.store_script(plan)
    real_prepare = executor._prepare_spawn
    entered = threading.Event()
    release = threading.Event()
    prepared: list[Any] = []
    spawned: list[Any] = []

    def slow_prepare(command: str, seal: Any) -> Any:
        entered.set()
        release.wait(10)
        spawn = real_prepare(command, seal)
        prepared.append(spawn)
        return spawn

    async def spy(*args: Any, **kwargs: Any) -> Any:
        spawned.append(args)
        raise AssertionError("nothing may be spawned")

    monkeypatch.setattr(executor, "_prepare_spawn", slow_prepare)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spy)
    fds_before = _open_fds()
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
    for _ in range(500):  # the thread finishes; the late callback closes its sealed fd
        if prepared and prepared[0].fd is None:
            break
        await asyncio.sleep(0.01)

    assert spawned == []
    assert prepared
    assert prepared[0].sealed
    assert prepared[0].fd is None
    assert _open_fds() == fds_before


@pytest.mark.asyncio
async def test_the_sealed_fd_is_closed_when_the_log_files_cannot_be_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    plan = _plan(tmp_path)
    executor.store_script(plan)
    real_open = Path.open
    real_prepare = executor._prepare_spawn
    prepared: list[Any] = []

    def failing_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self.name == "stderr.log":
            raise OSError("disk full")
        return real_open(self, *args, **kwargs)

    def recording_prepare(command: str, seal: Any) -> Any:
        spawn = real_prepare(command, seal)
        prepared.append(spawn)
        return spawn

    monkeypatch.setattr(Path, "open", failing_open)
    monkeypatch.setattr(executor, "_prepare_spawn", recording_prepare)
    fds_before = _open_fds()

    with pytest.raises(OSError, match="disk full"):
        await _run(tmp_path, plan)

    assert prepared
    assert prepared[0].sealed
    assert prepared[0].fd is None
    assert _open_fds() == fds_before


@pytest.mark.asyncio
async def test_a_tampered_copy_spawns_a_no_op_and_keeps_the_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    plan = _plan(tmp_path)
    executor.store_script(plan)
    entry = Path(plan.store_path)
    entry.chmod(0o600)
    entry.write_text("echo tampered\n")
    spawned: list[tuple[Any, ...]] = []
    real_spawn = asyncio.create_subprocess_exec

    async def spy(*args: Any, **kwargs: Any) -> Any:
        spawned.append(args)
        return await real_spawn(*args, **kwargs)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spy)
    tripped: list[int] = []
    persistence = MagicMock()
    persistence.get_job.return_value = {"status": "running"}
    job_id = await executor.execute_background(
        command="bash ./x.sh",
        cwd=str(tmp_path),
        telemetry_id="t",
        agent_id="a",
        persistence=persistence,
        seal=plan,
        pin_guard=lambda: True,
        track_completion=True,
        on_pin_trip=lambda: tripped.append(1),
    )
    try:
        assert await executor.wait_for_job(job_id, 10)
    finally:
        executor.discard_job_tracking(job_id)
    assert spawned == [("/bin/bash", "-c", ":")]
    assert tripped == []
    # the caller sees a refusal, not a success
    persistence.update_job_status.assert_called_once()
    assert persistence.update_job_status.call_args.kwargs["status"] == "failed"
    assert persistence.update_job_status.call_args.kwargs["exit_code"] == executor.PIN_CHANGED_EXIT
    stderr = (tmp_path / "jobs" / job_id / "stderr.log").read_text()
    assert "could not be used" in stderr
    assert "did not start" in stderr


@pytest.mark.asyncio
async def test_a_revocation_during_the_copy_preparation_spawns_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    plan = _plan(tmp_path)
    executor.store_script(plan)
    revoked = [False]
    real_prepare = executor._prepare_spawn

    def prepare_then_revoke(command: str, seal: Any) -> Any:
        spawn = real_prepare(command, seal)
        revoked[0] = True  # the rule is revoked while the copy is being prepared
        return spawn

    spawned: list[tuple[Any, ...]] = []
    real_spawn = asyncio.create_subprocess_exec

    async def spy(*args: Any, **kwargs: Any) -> Any:
        spawned.append(args)
        return await real_spawn(*args, **kwargs)

    monkeypatch.setattr(executor, "_prepare_spawn", prepare_then_revoke)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spy)
    fds_before = _open_fds()
    persistence = MagicMock()
    persistence.get_job.return_value = {"status": "running"}
    job_id = await executor.execute_background(
        command="bash ./x.sh",
        cwd=str(tmp_path),
        telemetry_id="t",
        agent_id="a",
        persistence=persistence,
        seal=plan,
        pin_guard=lambda: True,
        epoch_guard=lambda: not revoked[0],
        track_completion=True,
    )
    try:
        assert await executor.wait_for_job(job_id, 10)
    finally:
        executor.discard_job_tracking(job_id)
    assert spawned == [("/bin/bash", "-c", ":")]
    assert _open_fds() == fds_before


def test_a_seal_plan_without_a_pin_guard_is_refused(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    with pytest.raises(ValueError, match="pin_guard"):
        executor.execute(command="bash ./x.sh", cwd=str(tmp_path), seal=plan)
