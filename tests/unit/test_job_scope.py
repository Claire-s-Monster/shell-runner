"""Job cgroup scope wrapper (#270): config, mode detection, argv wrapping, spawn wiring."""

from __future__ import annotations

import logging
import socket
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from shell_runner import executor, job_scope

pytestmark = pytest.mark.job_scope

SD_RUN = "/usr/bin/systemd-run"


@pytest.fixture
def scope_env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    """Scope enabled, systemd-run resolvable and a user bus address present."""
    for var in ("SHELL_RUNNER_JOB_SCOPE", "SHELL_RUNNER_JOB_SLICE", "SHELL_RUNNER_DETACHED_SLICE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(job_scope.shutil, "which", lambda name: SD_RUN)
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
    return monkeypatch


def test_defaults(scope_env: pytest.MonkeyPatch) -> None:
    assert job_scope.job_slice() == "sr-jobs.slice"
    assert job_scope.detached_slice() == "sr-detached.slice"
    assert job_scope.mode() == "on"


def test_slice_env_override(scope_env: pytest.MonkeyPatch) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_SLICE", "x-jobs.slice")
    scope_env.setenv("SHELL_RUNNER_DETACHED_SLICE", "x-det.slice")
    assert job_scope.health() == {
        "mode": "on",
        "job_slice": "x-jobs.slice",
        "detached_slice": "x-det.slice",
    }


@pytest.mark.parametrize(
    "bad", ["jobs", "../x.slice", "a/b.slice", "-x.slice", "a b.slice", ".slice", "x.service"]
)
def test_invalid_slice_falls_back_with_warning(
    scope_env: pytest.MonkeyPatch, bad: str, caplog: pytest.LogCaptureFixture
) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_SLICE", bad)
    with caplog.at_level(logging.WARNING, logger="shell_runner.job_scope"):
        assert job_scope.job_slice() == "sr-jobs.slice"
    assert "not a valid slice name" in caplog.text


def test_mode_off_by_env(scope_env: pytest.MonkeyPatch) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_SCOPE", "0")
    assert job_scope.mode() == "off"
    assert job_scope.wrap_argv(["ls"]) == ["ls"]


def test_mode_fallback_without_systemd_run(
    scope_env: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    scope_env.setattr(job_scope.shutil, "which", lambda name: None)
    with caplog.at_level(logging.WARNING, logger="shell_runner.job_scope"):
        assert job_scope.mode() == "fallback"
        assert job_scope.mode() == "fallback"
    assert caplog.text.count("job scope unavailable") == 1
    assert job_scope.wrap_argv(["ls"]) == ["ls"]


def test_mode_fallback_without_bus(scope_env: pytest.MonkeyPatch, tmp_path: Path) -> None:
    scope_env.delenv("DBUS_SESSION_BUS_ADDRESS")
    scope_env.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    assert job_scope.mode() == "fallback"


def test_bus_socket_in_runtime_dir(scope_env: pytest.MonkeyPatch, tmp_path: Path) -> None:
    scope_env.delenv("DBUS_SESSION_BUS_ADDRESS")
    scope_env.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    (tmp_path / "bus").write_text("not a socket")
    assert job_scope.mode() == "fallback"
    job_scope.reset_for_tests()
    (tmp_path / "bus").unlink()
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(tmp_path / "bus"))
        assert job_scope.mode() == "on"


def test_wrap_argv(scope_env: pytest.MonkeyPatch) -> None:
    argv = ["/bin/bash", "-c", "echo 'a b'"]
    assert job_scope.wrap_argv(argv) == [
        SD_RUN,
        "--user",
        "--scope",
        "--quiet",
        "--collect",
        "--slice=sr-jobs.slice",
        "--",
        *argv,
    ]
    assert argv == ["/bin/bash", "-c", "echo 'a b'"]
    assert job_scope.is_wrapped(job_scope.wrap_argv(argv))
    assert not job_scope.is_wrapped(argv)


def test_mode_is_cached_until_reset(scope_env: pytest.MonkeyPatch) -> None:
    assert job_scope.mode() == "on"
    scope_env.setenv("SHELL_RUNNER_JOB_SCOPE", "0")
    assert job_scope.mode() == "on"
    job_scope.reset_for_tests()
    assert job_scope.mode() == "off"


def test_mark_fallback_stops_wrapping(scope_env: pytest.MonkeyPatch) -> None:
    assert job_scope.mode() == "on"
    job_scope.mark_fallback("test")
    assert job_scope.mode() == "fallback"
    assert job_scope.wrap_argv(["ls"]) == ["ls"]


def test_scope_failed_detection() -> None:
    err = b"Failed to start transient scope unit: Access denied\n"
    assert job_scope.scope_failed(1, err)
    assert not job_scope.scope_failed(0, err)
    assert not job_scope.scope_failed(1, b"ls: cannot access\n")
    assert not job_scope.scope_failed(1, b"mytool: Failed to start transient scope unit")


# ---- spawn wiring -------------------------------------------------------------------------


class _FakeProc:
    def __init__(self, argv: list[str]) -> None:
        self.args = argv
        self.returncode = 0
        self.pid = 1

    def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
        return b"out", b""


def test_inline_spawns_wrapped_argv_when_on(scope_env: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen: list[list[str]] = []

    def fake_popen(argv: list[str], **kwargs: Any) -> _FakeProc:
        seen.append(argv)
        assert kwargs["start_new_session"] is True
        return _FakeProc(argv)

    scope_env.setattr(subprocess, "Popen", fake_popen)
    result = executor.execute(command="echo hi", cwd=str(tmp_path))
    assert result.exit_code == 0
    assert seen[0][:7] == [
        SD_RUN,
        "--user",
        "--scope",
        "--quiet",
        "--collect",
        "--slice=sr-jobs.slice",
        "--",
    ]
    assert seen[0][7:] == ["/bin/bash", "-c", "echo hi"]


def test_inline_spawns_original_argv_when_off(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_SCOPE", "0")
    seen: list[list[str]] = []

    def fake_popen(argv: list[str], **kwargs: Any) -> _FakeProc:
        seen.append(argv)
        return _FakeProc(argv)

    scope_env.setattr(subprocess, "Popen", fake_popen)
    executor.execute(command="echo hi", cwd=str(tmp_path))
    assert seen == [["/bin/bash", "-c", "echo hi"]]


def test_inline_retries_unwrapped_when_systemd_run_missing(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: list[list[str]] = []

    def fake_popen(argv: list[str], **kwargs: Any) -> _FakeProc:
        seen.append(argv)
        if argv[0] == SD_RUN:
            raise FileNotFoundError(2, "No such file", SD_RUN)
        return _FakeProc(argv)

    scope_env.setattr(subprocess, "Popen", fake_popen)
    result = executor.execute(command="echo hi", cwd=str(tmp_path))
    assert result.exit_code == 0
    assert [a[0] for a in seen] == [SD_RUN, "/bin/bash"]
    assert job_scope.mode() == "fallback"


def test_inline_missing_cwd_is_not_retried(scope_env: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def fake_popen(argv: list[str], **kwargs: Any) -> _FakeProc:
        calls.append(argv)
        raise FileNotFoundError(2, "No such file", "/some/cwd")

    scope_env.setattr(subprocess, "Popen", fake_popen)
    result = executor.execute(command="echo hi", cwd=str(tmp_path))
    assert result.exit_code == -2
    assert len(calls) == 1
    assert job_scope.mode() == "on"


def test_inline_scope_failure_marks_fallback_without_rerun(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[list[str]] = []

    class Failing(_FakeProc):
        def __init__(self, argv: list[str]) -> None:
            super().__init__(argv)
            self.returncode = 1

        def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
            return b"", b"Failed to start transient scope unit: boom\n"

    def fake_popen(argv: list[str], **kwargs: Any) -> Failing:
        calls.append(argv)
        return Failing(argv)

    scope_env.setattr(subprocess, "Popen", fake_popen)
    result = executor.execute(command="echo hi", cwd=str(tmp_path))
    assert result.exit_code == 1
    assert "Failed to start transient scope unit" in result.stderr
    assert len(calls) == 1
    assert job_scope.mode() == "fallback"


@pytest.mark.parametrize(("env_scope", "wrapped"), [("1", True), ("0", False)])
async def test_background_spawn_and_records_keep_original_command(
    scope_env: pytest.MonkeyPatch, tmp_path: Path, env_scope: str, wrapped: bool
) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_SCOPE", env_scope)
    scope_env.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    seen: list[list[str]] = []
    real = executor._spawn_background

    async def spy(argv: list[str], spawn: Any, *args: Any) -> Any:
        seen.append(argv)
        return await real(["/bin/true"], spawn, *args)

    scope_env.setattr(executor, "_spawn_background", spy)
    persistence = MagicMock()
    persistence.get_job.return_value = {"status": "running"}
    job_id = await executor.execute_background(
        command="echo hi",
        cwd=str(tmp_path),
        telemetry_id="t",
        agent_id="a",
        persistence=persistence,
    )
    assert job_id
    assert (seen[0][0] == SD_RUN) is wrapped
    if wrapped:
        assert seen[0][1:] == [
            "--user",
            "--scope",
            "--quiet",
            "--collect",
            "--slice=sr-jobs.slice",
            "--",
            "/bin/bash",
            "-c",
            "echo hi",
        ]
    else:
        assert seen[0] == ["/bin/bash", "-c", "echo hi"]
    assert persistence.create_job.call_args.kwargs["raw_cmd"] == "echo hi"


def test_health_reports_job_scope(scope_env: pytest.MonkeyPatch) -> None:
    from shell_runner.models import HealthResponse

    resp = HealthResponse(
        status="ok",
        total_calls_24h=0,
        observed_24h=0,
        denied_rate_24h=0.0,
        prompt_rate_24h=0.0,
        p50_latency_ms=0,
        p99_latency_ms=0,
        catalog_size=0,
        pending_prompts=0,
        sandbox="absent",
        job_scope=job_scope.health(),
    )
    assert resp.model_dump()["job_scope"]["mode"] == "on"
