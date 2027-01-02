"""Cancelling execute_background during the post-spawn pin re-hash must not orphan the child."""

from __future__ import annotations

import asyncio
import hashlib
import os
import threading
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from shell_runner import executor, job_scope, script_store


@pytest.fixture(autouse=True)
def _any_cwd(monkeypatch: pytest.MonkeyPatch) -> None:
    """tmp_path is a valid cwd whatever the developer's cwd-roots config says."""
    monkeypatch.setattr(executor, "_CWD_ROOTS", [Path("/")])
    monkeypatch.setattr(executor, "_CWD_ROOTS_ERROR", None)


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:
        return Path(f"/proc/{pid}/stat").read_text().split()[2] != "Z"
    except OSError:
        return False


@pytest.mark.asyncio
async def test_cancel_during_post_spawn_guard_kills_the_child(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    spawned: list[Any] = []
    real_spawn = asyncio.create_subprocess_exec

    async def spy(*args: Any, **kwargs: Any) -> Any:
        proc = await real_spawn(*args, **kwargs)
        spawned.append(proc)
        return proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spy)

    calls = 0
    in_second = threading.Event()
    release = threading.Event()

    def guard() -> bool:
        nonlocal calls
        calls += 1
        if calls == 1:
            return True  # pre-spawn check passes
        in_second.set()
        release.wait(10)  # the post-spawn re-hash is slow
        return True

    persistence = MagicMock()
    task = asyncio.create_task(
        executor.execute_background(
            command="sleep 30",
            cwd=str(tmp_path),
            telemetry_id="t",
            agent_id="a",
            persistence=persistence,
            pin_guard=guard,
        )
    )
    try:
        for _ in range(500):
            if in_second.is_set():
                break
            await asyncio.sleep(0.01)
        assert in_second.is_set()
        assert len(spawned) == 1
        pid = spawned[0].pid
        assert _alive(pid)

        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    finally:
        release.set()

    await asyncio.wait_for(spawned[0].wait(), timeout=10)
    assert not _alive(pid)
    persistence.create_job.assert_not_called()


@pytest.mark.asyncio
async def test_cancel_during_post_spawn_guard_kills_a_child_run_from_the_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    script = tmp_path / "slow.sh"
    script.write_text("sleep 30\n")
    digest = hashlib.sha256(script.read_bytes()).hexdigest()
    plan = executor.SealPlan(
        kind="shell",
        argv_prefix=("/bin/bash",),
        script_path=str(script),
        real_path=str(script),
        sha256=digest,
        store_path=script_store.entry_path(
            str(tmp_path / script_store.STORE_DIRNAME), digest, str(script)
        ),
    )
    spawned: list[Any] = []
    real_spawn = asyncio.create_subprocess_exec

    async def spy(*args: Any, **kwargs: Any) -> Any:
        proc = await real_spawn(*args, **kwargs)
        spawned.append((proc, args, kwargs))
        return proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spy)
    planned: list[list[str]] = []
    real_plan = job_scope.plan

    def plan_spy(argv: list[str], ident: str, env: Any) -> job_scope.Launch:
        planned.append(argv)
        return real_plan(argv, ident, env)

    monkeypatch.setattr(job_scope, "plan", plan_spy)

    calls = 0
    in_second = threading.Event()
    release = threading.Event()

    def guard() -> bool:
        nonlocal calls
        calls += 1
        if calls <= 2:  # pre-spawn check, and the re-check after the copy is prepared
            return True
        in_second.set()
        release.wait(10)
        return True

    task = asyncio.create_task(
        executor.execute_background(
            command="bash ./slow.sh",
            cwd=str(tmp_path),
            telemetry_id="t",
            agent_id="a",
            persistence=MagicMock(),
            pin_guard=guard,
            seal=plan,
        )
    )
    try:
        for _ in range(500):
            if in_second.is_set():
                break
            await asyncio.sleep(0.01)
        assert in_second.is_set()
        [(proc, args, kwargs)] = spawned
        # it runs the sealed copy of the store entry, not `bash -c`: the gated payload argv
        # (sent through the gate pipe) names the sealed fd, which the spawn passes on
        assert planned[0][1] == f"/dev/fd/{kwargs['pass_fds'][0]}"
        pid = proc.pid
        assert _alive(pid)

        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    finally:
        release.set()

    await asyncio.wait_for(proc.wait(), timeout=10)
    assert not _alive(pid)
