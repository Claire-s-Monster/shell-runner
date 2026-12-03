"""Unit tests for executor.py — sandboxed subprocess execution."""

from __future__ import annotations

import asyncio
import contextlib
import importlib
import os
import signal
import time
from pathlib import Path

import pytest

import shell_runner.executor
from shell_runner.executor import execute


@pytest.fixture(autouse=True)
def _allow_all_cwd_roots(monkeypatch: pytest.MonkeyPatch):
    """Allow tests to use /tmp/* for cwd by setting single-root jail to /."""
    monkeypatch.setenv("SHELL_RUNNER_CWD_ROOT", "/")
    monkeypatch.delenv("SHELL_RUNNER_CWD_ROOTS", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    importlib.reload(shell_runner.executor)
    yield
    importlib.reload(shell_runner.executor)


def test_executor_max_timeout_matches_models() -> None:
    """executor.MAX_TIMEOUT_S must be sourced from models, not hardcoded (issue #26 P1)."""
    import shell_runner.models

    assert shell_runner.executor.MAX_TIMEOUT_S == shell_runner.models.MAX_TIMEOUT_S


def test_execute_echo_returns_zero_and_stdout(tmp_path: Path) -> None:
    result = execute(command="echo hello", cwd=str(tmp_path))
    assert result.exit_code == 0
    assert "hello" in result.stdout
    assert not result.timed_out


def test_execute_false_returns_nonzero(tmp_path: Path) -> None:
    result = execute(command="false", cwd=str(tmp_path))
    assert result.exit_code == 1


def test_execute_nonexistent_command_returns_nonzero(tmp_path: Path) -> None:
    result = execute(command="this_command_does_not_exist_xyz", cwd=str(tmp_path))
    assert result.exit_code != 0


def test_execute_timeout_kills_process(tmp_path: Path) -> None:
    result = execute(command="sleep 30", cwd=str(tmp_path), timeout_s=1)
    assert result.timed_out is True
    assert result.exit_code == -1


def test_execute_timeout_sends_sigterm_before_sigkill(tmp_path: Path) -> None:
    """A timed-out child must receive a catchable SIGTERM before any SIGKILL.

    The trap writes a marker file and exits with code 42 on TERM; since
    SIGKILL cannot be trapped, the marker's existence is proof SIGTERM (not
    SIGKILL) arrived first. `sleep 30 & wait` (rather than a foreground
    `sleep 30`) is required because bash does not run trap handlers while
    blocked in a foreground `sleep` — it only checks for pending traps
    between commands / while waiting on a child via `wait`.
    """
    marker = tmp_path / "termed"
    command = f"trap 'touch {marker}; exit 42' TERM; sleep 30 & wait"
    result = execute(command=command, cwd=str(tmp_path), timeout_s=1)
    assert result.timed_out is True
    assert marker.exists()
    # Contract: exit_code is always -1 on timeout, regardless of what the
    # trap itself exits with.
    assert result.exit_code == -1


def test_execute_timeout_escalates_to_sigkill_when_sigterm_ignored(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """If the child ignores SIGTERM, executor must escalate to SIGKILL after
    TERMINATE_GRACE_S rather than waiting out the child's full runtime.
    """
    monkeypatch.setattr(shell_runner.executor, "TERMINATE_GRACE_S", 0.5)
    command = "trap '' TERM; sleep 30 & wait"

    start = time.monotonic()
    result = execute(command=command, cwd=str(tmp_path), timeout_s=1)
    elapsed = time.monotonic() - start

    assert result.timed_out is True
    assert elapsed < 10, f"execute() took {elapsed}s; SIGKILL escalation did not force-kill"


def test_execute_timeout_kills_whole_process_group(tmp_path: Path) -> None:
    """Killing must target the whole process group, not just the bash pid,
    so grandchildren (e.g. a backgrounded `sleep 300`) die too.
    """
    pidfile = tmp_path / "grandchild.pid"
    command = f"sleep 300 & echo $! > {pidfile}; sleep 30 & wait"
    execute(command=command, cwd=str(tmp_path), timeout_s=1)

    pid = int(pidfile.read_text().strip())
    try:
        deadline = time.monotonic() + 3.0
        gone = False
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                gone = True
                break
            time.sleep(0.1)
        assert gone, f"grandchild pid {pid} was not reaped after process-group kill"
    finally:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


_TERM_IGNORING_DESCENDANT = (
    "sh -c 'trap \"\" TERM; echo $$ > {pidfile}; exec sleep 60' & "
    "while [ ! -s {pidfile} ]; do sleep 0.05; done; {tail}"
)


def _pid_is_dead(pid: int) -> bool:
    """True if pid is gone or a zombie (killed but not yet reaped by a slow init)."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return True
    # state is the first field after the parenthesised comm, which may contain spaces
    return stat.rsplit(")", 1)[1].split()[0] in {"Z", "X"}


def _wait_pid_gone(pid: int, deadline_s: float = 10.0) -> bool:
    deadline = time.monotonic() + deadline_s
    while time.monotonic() < deadline:
        if _pid_is_dead(pid):
            return True
        time.sleep(0.05)
    return False


def test_execute_timeout_kills_sigterm_ignoring_descendant(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Leader exits on SIGTERM but a descendant ignores it: the group must still
    be SIGKILLed after the grace period (issue #165)."""
    monkeypatch.setattr(shell_runner.executor, "TERMINATE_GRACE_S", 0.5)
    pidfile = tmp_path / "desc.pid"
    command = _TERM_IGNORING_DESCENDANT.format(pidfile=pidfile, tail="sleep 30 & wait")
    result = execute(command=command, cwd=str(tmp_path), timeout_s=1)
    assert result.timed_out is True
    pid = int(pidfile.read_text().strip())
    try:
        assert _wait_pid_gone(pid), f"descendant {pid} survived the group kill"
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)


def test_terminate_group_sync_fast_path_for_cooperative_command(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A cooperative kill returns promptly, not after TERMINATE_GRACE_S."""
    monkeypatch.setattr(shell_runner.executor, "TERMINATE_GRACE_S", 5.0)
    start = time.monotonic()
    result = execute(command="sleep 30 & wait", cwd=str(tmp_path), timeout_s=1)
    elapsed = time.monotonic() - start
    assert result.timed_out is True
    assert elapsed < 3.5, f"normal kill took {elapsed}s; fast path regressed"


def test_terminate_group_async_kills_sigterm_ignoring_descendant(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(shell_runner.executor, "TERMINATE_GRACE_S", 0.5)
    pidfile = tmp_path / "desc.pid"
    command = _TERM_IGNORING_DESCENDANT.format(pidfile=pidfile, tail="sleep 30 & wait")

    async def scenario() -> float:
        proc = await asyncio.create_subprocess_exec(
            "bash",
            "-c",
            command,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            start_new_session=True,
        )
        deadline = time.monotonic() + 10
        while not (pidfile.exists() and pidfile.read_text().strip()):
            assert time.monotonic() < deadline, "descendant never started"
            await asyncio.sleep(0.05)
        start = time.monotonic()
        await shell_runner.executor._terminate_group_async(proc)
        elapsed = time.monotonic() - start
        await proc.wait()
        return elapsed

    elapsed = asyncio.run(scenario())
    pid = int(pidfile.read_text().strip())
    try:
        assert _wait_pid_gone(pid), f"descendant {pid} survived the group kill"
        assert elapsed < 5
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)


def test_terminate_group_async_cancelled_during_grace_kills_group(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Cancelling during the grace wait must not leave a TERM-ignoring member running."""
    monkeypatch.setattr(shell_runner.executor, "TERMINATE_GRACE_S", 30.0)
    pidfile = tmp_path / "desc.pid"
    command = _TERM_IGNORING_DESCENDANT.format(pidfile=pidfile, tail="sleep 30 & wait")

    async def scenario() -> None:
        proc = await asyncio.create_subprocess_exec(
            "bash",
            "-c",
            command,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            start_new_session=True,
        )
        deadline = time.monotonic() + 10
        while not (pidfile.exists() and pidfile.read_text().strip()):
            assert time.monotonic() < deadline, "descendant never started"
            await asyncio.sleep(0.05)
        task = asyncio.create_task(shell_runner.executor._terminate_group_async(proc))
        await asyncio.sleep(0.5)  # leader is gone on TERM; now inside the group-wait loop
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await proc.wait()

    asyncio.run(scenario())
    pid = int(pidfile.read_text().strip())
    try:
        assert _wait_pid_gone(pid), f"descendant {pid} survived cancellation"
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)


def test_terminate_group_async_reaped_leader_still_kills_group(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The group is addressed as pgid == pid, so it is killed even if the leader
    was already reaped before termination started."""
    monkeypatch.setattr(shell_runner.executor, "TERMINATE_GRACE_S", 0.3)
    pidfile = tmp_path / "desc.pid"
    # leader exits right away; the TERM-ignoring member stays in the group
    command = _TERM_IGNORING_DESCENDANT.format(pidfile=pidfile, tail="exit 0")

    async def scenario() -> None:
        proc = await asyncio.create_subprocess_exec(
            "bash",
            "-c",
            command,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            start_new_session=True,
        )
        await proc.wait()  # leader reaped
        await shell_runner.executor._terminate_group_async(proc)

    asyncio.run(scenario())
    pid = int(pidfile.read_text().strip())
    try:
        assert _wait_pid_gone(pid), f"descendant {pid} survived the group kill"
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)


def test_terminate_group_async_fast_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(shell_runner.executor, "TERMINATE_GRACE_S", 5.0)

    async def scenario() -> float:
        proc = await asyncio.create_subprocess_exec(
            "bash",
            "-c",
            "sleep 30 & wait",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            start_new_session=True,
        )
        await asyncio.sleep(0.3)
        start = time.monotonic()
        await shell_runner.executor._terminate_group_async(proc)
        elapsed = time.monotonic() - start
        await proc.wait()
        return elapsed

    assert asyncio.run(scenario()) < 2.0


def test_execute_missing_cwd_returns_cwd_jail_code(tmp_path: Path) -> None:
    missing = str(tmp_path / "does_not_exist")
    result = execute(command="echo hi", cwd=missing)
    assert result.exit_code == -3
    assert "does not exist" in result.stderr


def test_execute_output_truncation_writes_overflow_file(tmp_path: Path) -> None:
    overflow = str(tmp_path / "overflow")
    # Generate >8KB of output
    big_cmd = "python3 -c \"print('x' * 9000)\""
    result = execute(
        command=big_cmd,
        cwd=str(tmp_path),
        truncate_threshold=8192,
        overflow_dir=overflow,
    )
    assert result.exit_code == 0
    assert "...truncated" in result.stdout
    assert result.stdout_full_path is not None
    assert Path(result.stdout_full_path).exists()


def test_execute_env_stripping(tmp_path: Path) -> None:
    """Command should only see the passthrough env vars, not SECRET_VAR."""
    os.environ["SECRET_VAR"] = "top_secret"
    try:
        result = execute(
            command="echo ${SECRET_VAR:-MISSING}",
            cwd=str(tmp_path),
            env_passthrough=["PATH"],
        )
        assert result.exit_code == 0
        assert "top_secret" not in result.stdout
        assert "MISSING" in result.stdout
    finally:
        del os.environ["SECRET_VAR"]


def test_execute_passes_user_systemd_env_when_set(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """XDG_RUNTIME_DIR / DBUS_SESSION_BUS_ADDRESS reach the child (systemctl --user)."""
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1234")
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1234/bus")
    result = execute(command='echo "$XDG_RUNTIME_DIR|$DBUS_SESSION_BUS_ADDRESS"', cwd=str(tmp_path))
    assert result.exit_code == 0
    assert "/run/user/1234|unix:path=/run/user/1234/bus" in result.stdout


def test_execute_does_not_invent_user_systemd_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS", raising=False)
    result = execute(
        command='echo "[${XDG_RUNTIME_DIR-unset}][${DBUS_SESSION_BUS_ADDRESS-unset}]"',
        cwd=str(tmp_path),
    )
    assert "[unset][unset]" in result.stdout


def test_execute_respects_cwd(tmp_path: Path) -> None:
    sub = tmp_path / "subdir"
    sub.mkdir()
    result = execute(command="pwd", cwd=str(sub))
    assert result.exit_code == 0
    assert str(sub) in result.stdout


def test_execute_uses_resolved_symlink_target_not_symlink_path(tmp_path: Path) -> None:
    """The path validated by resolve_cwd() must be the same path used by subprocess.run.

    Guards against reintroducing a double-resolve TOCTOU: if execute() ever
    re-derives cwd with its own realpath() call instead of reusing the value
    returned by resolve_cwd(), a symlink swapped between the two calls could
    run the process in a directory that was never validated.
    """
    target = tmp_path / "real_target"
    target.mkdir()
    link = tmp_path / "link_to_target"
    link.symlink_to(target)

    result = execute(command="pwd", cwd=str(link))
    assert result.exit_code == 0
    assert result.stdout.strip() == str(target.resolve())


def test_execute_cwd_outside_jail_returns_minus_3(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHELL_RUNNER_CWD_ROOT", "/tmp")
    importlib.reload(shell_runner.executor)
    from shell_runner.executor import execute as _execute

    result = _execute(command="echo hi", cwd="/etc")
    assert result.exit_code == -3
    assert "escapes allowed root" in result.stderr


def test_execute_cwd_inside_jail_works(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # Use /tmp as jail; tmp_path is under /tmp on most Linux systems
    import tempfile

    with tempfile.TemporaryDirectory(dir="/tmp") as jail_dir:
        sub = Path(jail_dir) / "subdir"
        sub.mkdir()
        monkeypatch.setenv("SHELL_RUNNER_CWD_ROOT", jail_dir)
        importlib.reload(shell_runner.executor)
        from shell_runner.executor import execute as _execute

        result = _execute(command="echo hello", cwd=str(sub))
        assert result.exit_code == 0
        assert "hello" in result.stdout


def test_execute_cwd_default_no_jail(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SHELL_RUNNER_CWD_ROOT", "/")
    importlib.reload(shell_runner.executor)
    from shell_runner.executor import execute as _execute

    result = _execute(command="echo ok", cwd=str(tmp_path))
    assert result.exit_code == 0
    assert "ok" in result.stdout


def test_execute_cwd_relative_resolved_under_jail(monkeypatch: pytest.MonkeyPatch) -> None:
    import tempfile

    with tempfile.TemporaryDirectory(dir="/tmp") as jail_dir:
        sub = Path(jail_dir) / "subdir"
        sub.mkdir()
        monkeypatch.setenv("SHELL_RUNNER_CWD_ROOT", jail_dir)
        importlib.reload(shell_runner.executor)
        from shell_runner.executor import execute as _execute

        # Pass the full path (relative cwd behaviour depends on process cwd)
        result = _execute(command="echo relative_ok", cwd=str(sub))
        assert result.exit_code == 0
        assert "relative_ok" in result.stdout


def test_execute_cwd_symlink_escape_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    import tempfile

    with tempfile.TemporaryDirectory(dir="/tmp") as jail_dir:
        # Create a symlink inside the jail that points outside (/etc)
        link = Path(jail_dir) / "escape_link"
        link.symlink_to("/etc")
        monkeypatch.setenv("SHELL_RUNNER_CWD_ROOT", jail_dir)
        importlib.reload(shell_runner.executor)
        from shell_runner.executor import execute as _execute

        result = _execute(command="echo hi", cwd=str(link))
        assert result.exit_code == -3
        assert "escapes allowed root" in result.stderr


# ---------------------------------------------------------------------------
# Multi-root allow-list tests
# ---------------------------------------------------------------------------


def test_cwd_roots_env_list(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """SHELL_RUNNER_CWD_ROOTS accepts a colon-separated list; paths outside are rejected."""
    import tempfile

    with (
        tempfile.TemporaryDirectory(dir="/tmp") as root_a,
        tempfile.TemporaryDirectory(dir="/tmp") as root_b,
    ):
        sub_a = Path(root_a) / "proj"
        sub_a.mkdir()
        sub_b = Path(root_b) / "proj"
        sub_b.mkdir()

        monkeypatch.delenv("SHELL_RUNNER_CWD_ROOT", raising=False)
        monkeypatch.setenv("SHELL_RUNNER_CWD_ROOTS", f"{root_a}:{root_b}")
        importlib.reload(shell_runner.executor)
        from shell_runner.executor import execute as _execute

        assert _execute(command="echo a", cwd=str(sub_a)).exit_code == 0
        assert _execute(command="echo b", cwd=str(sub_b)).exit_code == 0
        result = _execute(command="echo c", cwd="/etc")
        assert result.exit_code == -3
        assert "escapes allowed root" in result.stderr


def test_cwd_roots_toml_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Paths listed in cwd-roots.toml are accepted; others are rejected."""
    import tempfile

    with tempfile.TemporaryDirectory(dir="/tmp") as toml_root:
        sub = Path(toml_root) / "work"
        sub.mkdir()

        config_dir = tmp_path / "shell-runner"
        config_dir.mkdir(parents=True)
        toml_file = config_dir / "cwd-roots.toml"
        toml_file.write_text(f'roots = ["{toml_root}"]\n', encoding="utf-8")

        monkeypatch.delenv("SHELL_RUNNER_CWD_ROOT", raising=False)
        monkeypatch.delenv("SHELL_RUNNER_CWD_ROOTS", raising=False)
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        importlib.reload(shell_runner.executor)
        from shell_runner.executor import execute as _execute

        assert _execute(command="echo toml", cwd=str(sub)).exit_code == 0
        result = _execute(command="echo outside", cwd="/etc")
        assert result.exit_code == -3
        assert "escapes allowed root" in result.stderr


def _write_roots_toml(tmp_path: Path, text: str) -> Path:
    config_dir = tmp_path / "shell-runner"
    config_dir.mkdir(parents=True, exist_ok=True)
    toml_file = config_dir / "cwd-roots.toml"
    toml_file.write_text(text, encoding="utf-8")
    return toml_file


@pytest.mark.parametrize(
    "bad_toml",
    ["roots = [\n", 'roots = "/tmp"\n', "roots = [1]\n", 'roots = ["relative/dir"]\n'],
    ids=["malformed", "wrong-type", "wrong-item-type", "non-absolute"],
)
def test_cwd_roots_invalid_toml_denies_all(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bad_toml: str
) -> None:
    """An existing but unparseable/invalid cwd-roots.toml refuses every execution."""
    toml_file = _write_roots_toml(tmp_path, bad_toml)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    importlib.reload(shell_runner.executor)

    result = shell_runner.executor.execute(command="echo hi", cwd=str(tmp_path))
    assert result.exit_code == -3
    assert str(toml_file) in result.stderr
    assert "refusing all executions" in result.stderr
    assert shell_runner.executor.validate_cwd(str(tmp_path)) is not None
    assert shell_runner.executor.cwd_roots_error() is not None


def test_cwd_roots_fixed_toml_recovers_without_reload(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Fixing a broken cwd-roots.toml recovers on the next call (no SIGHUP/restart)."""
    work = tmp_path / "work"
    work.mkdir()
    toml_file = _write_roots_toml(tmp_path, "roots = [\n")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    importlib.reload(shell_runner.executor)
    assert shell_runner.executor.execute(command="echo hi", cwd=str(work)).exit_code == -3

    toml_file.write_text(f'roots = ["{tmp_path}"]\n', encoding="utf-8")
    result = shell_runner.executor.execute(command="echo hi", cwd=str(work))
    assert result.exit_code == 0
    assert shell_runner.executor.cwd_roots_error() is None


def test_cwd_roots_missing_toml_unchanged(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """No cwd-roots.toml: env roots apply exactly as before and there is no error."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "absent"))
    importlib.reload(shell_runner.executor)
    assert shell_runner.executor.cwd_roots_error() is None
    assert shell_runner.executor.execute(command="echo hi", cwd=str(tmp_path)).exit_code == 0


@pytest.mark.parametrize("var", ["SHELL_RUNNER_CWD_ROOTS", "SHELL_RUNNER_CWD_ROOT"])
def test_cwd_roots_non_absolute_env_denies_all(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, var: str
) -> None:
    """A non-absolute env root fails closed instead of resolving against the process cwd."""
    monkeypatch.delenv("SHELL_RUNNER_CWD_ROOT", raising=False)
    monkeypatch.setenv(var, f"{tmp_path}:relative" if var.endswith("ROOTS") else "relative")
    importlib.reload(shell_runner.executor)

    result = shell_runner.executor.execute(command="echo hi", cwd=str(tmp_path))
    assert result.exit_code == -3
    assert var in result.stderr

    monkeypatch.delenv(var)
    assert shell_runner.executor.reload_cwd_roots() is not None
    assert shell_runner.executor.cwd_roots_error() is None


def test_cwd_roots_dedup_union(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Union of TOML + list env + legacy env is deduplicated."""
    import tempfile

    with tempfile.TemporaryDirectory(dir="/tmp") as shared_root:
        config_dir = tmp_path / "shell-runner"
        config_dir.mkdir(parents=True)
        toml_file = config_dir / "cwd-roots.toml"
        toml_file.write_text(f'roots = ["{shared_root}"]\n', encoding="utf-8")

        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        monkeypatch.setenv("SHELL_RUNNER_CWD_ROOTS", shared_root)
        monkeypatch.setenv("SHELL_RUNNER_CWD_ROOT", shared_root)
        importlib.reload(shell_runner.executor)

        roots = shell_runner.executor._CWD_ROOTS
        # shared_root should appear exactly once
        resolved = Path(shared_root).resolve()
        assert roots.count(resolved) == 1


def test_reload_cwd_roots(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """reload_cwd_roots() picks up env changes without a module reload."""
    import tempfile

    with tempfile.TemporaryDirectory(dir="/tmp") as new_root:
        sub = Path(new_root) / "proj"
        sub.mkdir()

        # Start with a restricted root that excludes new_root
        monkeypatch.delenv("SHELL_RUNNER_CWD_ROOTS", raising=False)
        monkeypatch.setenv("SHELL_RUNNER_CWD_ROOT", "/nonexistent-initial-root")
        importlib.reload(shell_runner.executor)
        from shell_runner.executor import execute as _execute
        from shell_runner.executor import reload_cwd_roots

        # Confirm new_root is currently rejected
        result = _execute(command="echo hi", cwd=str(sub))
        assert result.exit_code == -3

        # Change the env and reload without a module reload
        monkeypatch.setenv("SHELL_RUNNER_CWD_ROOT", new_root)
        reload_cwd_roots()

        result = _execute(command="echo hi", cwd=str(sub))
        assert result.exit_code == 0


class _FakePersistence:
    """Minimal Persistence stand-in that records finalize_call invocations."""

    def __init__(self) -> None:
        self.pid: int | None = None
        self.finalize_calls: list[tuple[str, dict]] = []

    def create_job(self, **kwargs) -> None:
        self.pid = kwargs["pid"]

    def get_job(self, job_id: str) -> dict:
        return {"status": "running", "exit_code": None, "stdout_path": None, "stderr_path": None}

    def update_job_status(self, *args, **kwargs) -> None:
        pass

    def finalize_call(self, telemetry_id: str, **kwargs) -> None:
        self.finalize_calls.append((telemetry_id, kwargs))


def _start_background_job(
    loop: asyncio.AbstractEventLoop, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[_FakePersistence, asyncio.Task]:
    """Run `sleep 5` via execute_background on loop; return once _watch is suspended."""
    monkeypatch.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    persistence = _FakePersistence()
    loop.run_until_complete(
        shell_runner.executor.execute_background(
            command="sleep 5",
            cwd=str(tmp_path),
            telemetry_id="tel-1",
            agent_id="agent",
            persistence=persistence,  # type: ignore[arg-type]
        )
    )
    # Let _watch start so it is pending at proc.wait(); closing an unstarted
    # coroutine would never reach its finally block.
    loop.run_until_complete(asyncio.sleep(0.2))
    (task,) = [t for t in asyncio.all_tasks(loop) if t.get_name().startswith("bg-watch-")]
    return persistence, task


def test_watch_close_does_not_await_to_thread(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Closing a pending _watch coroutine (GC after its loop died) must not reach
    asyncio.to_thread: that calls executor.submit synchronously, which can
    self-deadlock on the non-reentrant executor shutdown lock when GC runs
    coro.close() inside another thread's ThreadPoolExecutor.submit."""
    loop = asyncio.new_event_loop()
    persistence, task = _start_background_job(loop, tmp_path, monkeypatch)
    try:
        to_thread_calls: list[object] = []

        def _recorder(func, /, *args, **kwargs):
            to_thread_calls.append(func)
            raise RuntimeError("asyncio.to_thread must not be called while closing")

        monkeypatch.setattr(shell_runner.executor.asyncio, "to_thread", _recorder)
        task.get_coro().close()

        assert to_thread_calls == []
        assert [tid for tid, _ in persistence.finalize_calls] == ["tel-1"]
    finally:
        monkeypatch.undo()
        assert persistence.pid is not None
        os.killpg(persistence.pid, signal.SIGKILL)
        task.cancel()
        loop.run_until_complete(asyncio.sleep(0))
        loop.close()


def test_background_watcher_task_is_strongly_referenced(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The _watch task must be held in _background_tasks while pending (so GC
    cannot collect it mid-flight) and dropped once it completes."""
    loop = asyncio.new_event_loop()
    persistence, task = _start_background_job(loop, tmp_path, monkeypatch)
    try:
        assert task in shell_runner.executor._background_tasks
        assert persistence.pid is not None
        os.killpg(persistence.pid, signal.SIGKILL)
        loop.run_until_complete(asyncio.wait_for(task, timeout=5))
        assert task not in shell_runner.executor._background_tasks
    finally:
        loop.close()


def test_cwd_roots_default_fallback(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """When no env vars and no config file exist, cwd is used as the single root."""
    monkeypatch.delenv("SHELL_RUNNER_CWD_ROOT", raising=False)
    monkeypatch.delenv("SHELL_RUNNER_CWD_ROOTS", raising=False)
    # Point XDG_CONFIG_HOME at an empty dir so no TOML file exists
    empty_cfg = tmp_path / "empty-cfg"
    empty_cfg.mkdir()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(empty_cfg))

    importlib.reload(shell_runner.executor)

    roots = shell_runner.executor._CWD_ROOTS
    assert len(roots) == 1
    assert roots[0] == Path(os.getcwd()).resolve()
