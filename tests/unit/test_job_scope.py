"""Job cgroup scope wrapper (#270): config, mode detection, argv, gate, spawn wiring."""

from __future__ import annotations

import dataclasses
import logging
import os
import subprocess
import types
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from shell_runner import executor, job_scope

pytestmark = pytest.mark.job_scope

SD_RUN = "/usr/bin/systemd-run"
SD_CTL = "/usr/bin/systemctl"
BASE_ENV = {"PATH": "/usr/bin:/bin"}


@pytest.fixture
def scope_env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    """Scope enabled: trusted launcher resolvable, probe ok, scope registers at once."""
    for var in (
        "SHELL_RUNNER_JOB_SCOPE",
        "SHELL_RUNNER_JOB_SLICE",
        "SHELL_RUNNER_DETACHED_SLICE",
        "SHELL_RUNNER_SERVER_UNIT",
    ):
        monkeypatch.delenv(var, raising=False)
    paths = {"systemd-run": SD_RUN, "systemctl": SD_CTL}
    monkeypatch.setattr(job_scope, "_resolve_trusted", paths.get)
    monkeypatch.setattr(job_scope, "_probe", lambda launcher: True)
    monkeypatch.setattr(job_scope, "_launcher_version", lambda launcher: 252)
    monkeypatch.setattr(job_scope, "server_unit", lambda: None)
    monkeypatch.setattr(job_scope, "scope_registered", lambda pid, unit: True)
    return monkeypatch


def _clock(monkeypatch: pytest.MonkeyPatch, start: float) -> list[float]:
    now = [start]
    monkeypatch.setattr(job_scope, "time", types.SimpleNamespace(monotonic=lambda: now[0]))
    return now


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


def test_detached_slice_uses_supplied_mapping(scope_env: pytest.MonkeyPatch) -> None:
    scope_env.setenv("SHELL_RUNNER_DETACHED_SLICE", "process.slice")
    assert job_scope.detached_slice({"SHELL_RUNNER_DETACHED_SLICE": "given.slice"}) == "given.slice"
    assert job_scope.detached_slice({}) == "sr-detached.slice"
    assert job_scope.detached_slice() == "process.slice"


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


def test_mode_fallback_without_trusted_systemd_run(
    scope_env: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    scope_env.setattr(job_scope, "_resolve_trusted", lambda name: None)
    with caplog.at_level(logging.WARNING, logger="shell_runner.job_scope"):
        assert job_scope.mode() == "fallback"
        assert job_scope.mode() == "fallback"
    assert caplog.text.count("job scope unavailable") == 1
    assert job_scope.wrap_argv(["ls"]) == ["ls"]


def test_mode_fallback_when_probe_fails(scope_env: pytest.MonkeyPatch) -> None:
    scope_env.setattr(job_scope, "_probe", lambda launcher: False)
    assert job_scope.mode() == "fallback"


def test_probe_is_bounded_trusted_true_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        seen.update(argv=argv, **kwargs)
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert job_scope._probe(SD_RUN) is True
    assert seen["argv"][0] == SD_RUN
    assert seen["argv"][-2:] == ["--", "/bin/true"]
    assert "--scope" in seen["argv"]
    assert seen["timeout"] == job_scope.PROBE_TIMEOUT_S
    assert "env" not in seen  # the server's own environment: the same bus the launcher uses

    def timeout(argv: list[str], **kwargs: Any) -> None:
        raise subprocess.TimeoutExpired(argv, 5)

    monkeypatch.setattr(subprocess, "run", timeout)
    assert job_scope._probe(SD_RUN) is False


def test_mode_is_cached_until_reset(scope_env: pytest.MonkeyPatch) -> None:
    assert job_scope.mode() == "on"
    scope_env.setenv("SHELL_RUNNER_JOB_SCOPE", "0")
    assert job_scope.mode() == "on"
    job_scope.reset_for_tests()
    assert job_scope.mode() == "off"


def test_state_is_one_immutable_object_swapped_atomically(scope_env: pytest.MonkeyPatch) -> None:
    assert job_scope.mode() == "on"
    before = job_scope._state
    assert before is not None
    assert before.launcher == SD_RUN
    with pytest.raises(dataclasses.FrozenInstanceError):
        before.mode = "fallback"  # type: ignore[misc]
    job_scope.mark_fallback("test")
    after = job_scope._state
    assert after is not before
    assert before.mode == "on"  # a reader holding the old snapshot sees a consistent pair
    assert after is not None
    assert after.mode == "fallback"
    assert job_scope.wrap_argv(["ls"]) == ["ls"]


def test_mark_fallback_stops_wrapping(scope_env: pytest.MonkeyPatch) -> None:
    assert job_scope.mode() == "on"
    job_scope.mark_fallback("test")
    assert job_scope.mode() == "fallback"
    assert job_scope.wrap_argv(["ls"]) == ["ls"]


# ---- trust of the launcher --------------------------------------------------------------


def _exe(path: Path, mode: int) -> str:
    path.write_text("#!/bin/sh\n")
    path.chmod(mode)
    return str(path)


def test_trusted_executable_requires_owner_and_no_group_world_write(tmp_path: Path) -> None:
    me = os.getuid()
    good = _exe(tmp_path / "good", 0o755)
    assert job_scope._trusted_executable(good, root_uid=me)
    assert not job_scope._trusted_executable(good)  # owned by the test user, not root
    assert not job_scope._trusted_executable(_exe(tmp_path / "gw", 0o775), root_uid=me)
    assert not job_scope._trusted_executable(_exe(tmp_path / "ow", 0o757), root_uid=me)
    assert not job_scope._trusted_executable(_exe(tmp_path / "noexec", 0o644), root_uid=me)
    assert not job_scope._trusted_executable(str(tmp_path / "missing"), root_uid=me)
    assert not job_scope._trusted_executable(str(tmp_path), root_uid=me)  # not a regular file


def test_resolve_trusted_searches_only_trusted_dirs_never_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _exe(tmp_path / "systemd-run", 0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(job_scope, "_TRUSTED_DIRS", ("/nonexistent-trusted-dir",))
    assert job_scope._resolve_trusted("systemd-run") is None  # PATH is not consulted
    monkeypatch.setattr(job_scope, "_TRUSTED_DIRS", (str(tmp_path),))
    assert job_scope._resolve_trusted("systemd-run") is None  # present, but not root-owned
    monkeypatch.setattr(job_scope, "_trusted_executable", lambda path, root_uid=0: True)
    assert job_scope._resolve_trusted("systemd-run") == str(tmp_path / "systemd-run")


def test_mode_fallback_when_launcher_is_untrusted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("SHELL_RUNNER_JOB_SCOPE", raising=False)
    monkeypatch.setattr(job_scope, "_TRUSTED_DIRS", (str(tmp_path),))
    _exe(tmp_path / "systemd-run", 0o777)
    monkeypatch.setattr(job_scope, "_probe", lambda launcher: True)
    assert job_scope.mode() == "fallback"


# ---- argv -------------------------------------------------------------------------------


def test_wrap_argv_plain(scope_env: pytest.MonkeyPatch) -> None:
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


@pytest.mark.parametrize(
    ("version", "flag"), [(252, False), (253, False), (254, True), (258, True)]
)
def test_wrap_argv_disables_expansion_only_where_supported(
    scope_env: pytest.MonkeyPatch, version: int, flag: bool
) -> None:
    scope_env.setattr(job_scope, "_launcher_version", lambda launcher: version)
    wrapped = job_scope.wrap_argv(["echo", "$HOME"], unit="sr-run-1.scope")
    assert ("--expand-environment=no" in wrapped) is flag
    if flag:
        assert wrapped.index("--expand-environment=no") < wrapped.index("--")


def test_unknown_systemd_version_falls_back_unwrapped(scope_env: pytest.MonkeyPatch) -> None:
    scope_env.setattr(job_scope, "_launcher_version", lambda launcher: None)
    assert job_scope.mode() == "fallback"
    assert job_scope.wrap_argv(["echo", "$HOME"]) == ["echo", "$HOME"]


def test_launcher_version_parses_systemd_run_output(monkeypatch: pytest.MonkeyPatch) -> None:
    out = ["systemd 252 (252.31-1~deb12u1)\n+PAM"]
    code = [0]

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert argv == [SD_RUN, "--version"]
        assert kwargs["timeout"] == job_scope.PROBE_TIMEOUT_S
        return subprocess.CompletedProcess(argv, code[0], stdout=out[0])

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert job_scope._launcher_version(SD_RUN) == 252
    out[0] = "garbage"
    assert job_scope._launcher_version(SD_RUN) is None
    out[0], code[0] = "systemd 258 (258)", 1
    assert job_scope._launcher_version(SD_RUN) is None


def test_wrap_argv_unit_description_and_gate(scope_env: pytest.MonkeyPatch) -> None:
    unit = job_scope.unit_name("abc-123")
    assert unit == "sr-run-abc-123.scope"
    wrapped = job_scope.wrap_argv(["secret-tool", "--token=hunter2"], unit=unit, gate_fd=9)
    assert f"--unit={unit}" in wrapped
    assert "--description=shell-runner job abc-123" in wrapped
    assert not any(a.startswith("--description=") and "hunter2" in a for a in wrapped)
    assert wrapped[wrapped.index("--") + 1 :][:2] == ["/bin/bash", "-c"]
    assert wrapped[-2:] == ["secret-tool", "--token=hunter2"]
    with pytest.raises(ValueError, match="invalid scope id"):
        job_scope.unit_name("../x")


def test_wrap_argv_binds_scope_to_server_unit(scope_env: pytest.MonkeyPatch) -> None:
    scope_env.setattr(job_scope, "server_unit", lambda: "shell-runner.service")
    wrapped = job_scope.wrap_argv(["ls"], unit="sr-run-1.scope")
    assert wrapped[wrapped.index("BindsTo=shell-runner.service") - 1] == "-p"
    assert wrapped[wrapped.index("After=shell-runner.service") - 1] == "-p"
    assert wrapped.index("BindsTo=shell-runner.service") < wrapped.index("--")


def test_wrap_argv_omits_binding_without_server_unit(
    scope_env: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="shell_runner.job_scope"):
        wrapped = job_scope.wrap_argv(["ls"], unit="sr-run-1.scope")
        job_scope.wrap_argv(["ls"], unit="sr-run-2.scope")
    assert not any("BindsTo" in a or "After=" in a for a in wrapped)
    assert caplog.text.count("server unit not detected") == 1  # once, at detection


def test_server_unit_detection(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("SHELL_RUNNER_SERVER_UNIT", raising=False)
    cg = tmp_path / "cgroup"
    monkeypatch.setattr(job_scope, "Path", lambda p: cg)

    def read(content: str) -> str | None:
        cg.write_text(content)
        return job_scope.server_unit()

    user = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/shell-runner.service\n"
    assert read(user) == "shell-runner.service"
    assert read("0::/user.slice/user-1000.slice/session-3.scope\n") is None
    assert read("0::/system.slice/sshd.service\n") is None  # a system unit is not a user unit
    assert read("") is None
    monkeypatch.setenv("SHELL_RUNNER_SERVER_UNIT", "other.service")
    assert read(user) == "other.service"
    monkeypatch.setenv("SHELL_RUNNER_SERVER_UNIT", "../bad")
    assert read(user) == "shell-runner.service"  # invalid override ignored


# ---- gate -------------------------------------------------------------------------------


def _run_gate(
    launch: job_scope.Launch, env: dict[str, str], *, release: bool
) -> subprocess.CompletedProcess[bytes]:
    gate_cmd = launch.argv[launch.argv.index("--") + 1 :]
    proc = subprocess.Popen(  # noqa: S603
        gate_cmd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        pass_fds=launch.pass_fds,
    )
    launch.spawned()
    if release:
        launch.release()
    else:
        launch.abandon()
    out, err = proc.communicate(timeout=10)
    return subprocess.CompletedProcess(gate_cmd, proc.returncode, out, err)


def _env_names(done: subprocess.CompletedProcess[bytes]) -> dict[bytes, bytes]:
    return dict(line.split(b"=", 1) for line in done.stdout.splitlines() if b"=" in line)


def test_plan_unwrapped_when_not_on(scope_env: pytest.MonkeyPatch) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_SCOPE", "0")
    launch = job_scope.plan(["ls"], "x", {})
    assert launch.argv == ["ls"]
    assert launch.unit is None
    assert launch.pass_fds == ()
    launch.release()
    launch.abandon()


def test_gate_runs_payload_after_release_and_drops_scope_variable(
    scope_env: pytest.MonkeyPatch,
) -> None:
    launch = job_scope.plan(["/usr/bin/env"], "run1", BASE_ENV)
    assert launch.unit == "sr-run-run1.scope"
    assert len(launch.pass_fds) == 1
    # only the in-scope gate part is run here, with the variable the scope would add
    done = _run_gate(launch, {**BASE_ENV, "INVOCATION_ID": "deadbeef"}, release=True)
    assert done.returncode == 0
    names = _env_names(done)
    assert b"INVOCATION_ID" not in names
    assert names[b"PATH"] == b"/usr/bin:/bin"


def test_gate_does_not_start_payload_without_go_ahead(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    marker = tmp_path / "ran"
    launch = job_scope.plan(["/usr/bin/touch", str(marker)], "run2", {})
    done = _run_gate(launch, BASE_ENV, release=False)
    assert done.returncode == 126
    assert not marker.exists()


def test_gate_keeps_variable_the_caller_allowlisted(scope_env: pytest.MonkeyPatch) -> None:
    launch = job_scope.plan(["/usr/bin/env"], "run3", {"INVOCATION_ID": "mine"})
    gate = launch.argv[launch.argv.index("--") + 1 :]
    assert "INVOCATION_ID" not in gate[4].split()
    assert "PWD" in gate[4].split()
    launch.abandon()


def test_launcher_gets_bus_vars_but_payload_only_if_allowed(
    scope_env: pytest.MonkeyPatch,
) -> None:
    scope_env.setenv("XDG_RUNTIME_DIR", "/run/user/1")
    scope_env.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1/bus")
    # job env without them: launcher sees them, the gate removes them before the payload
    hidden = job_scope.plan(["/usr/bin/env"], "s1", BASE_ENV)
    assert hidden.env is not None
    assert hidden.env["XDG_RUNTIME_DIR"] == "/run/user/1"
    assert hidden.env["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=/run/user/1/bus"
    names = _env_names(_run_gate(hidden, hidden.env, release=True))
    assert b"XDG_RUNTIME_DIR" not in names
    assert b"DBUS_SESSION_BUS_ADDRESS" not in names
    assert b"PATH" in names
    # job env that allows XDG_RUNTIME_DIR keeps its own value, and only that variable
    kept = job_scope.plan(["/usr/bin/env"], "s2", {**BASE_ENV, "XDG_RUNTIME_DIR": "/mine"})
    assert kept.env is not None
    assert kept.env["XDG_RUNTIME_DIR"] == "/mine"
    names = _env_names(_run_gate(kept, kept.env, release=True))
    assert names[b"XDG_RUNTIME_DIR"] == b"/mine"
    assert b"DBUS_SESSION_BUS_ADDRESS" not in names


# ---- verify / kill ----------------------------------------------------------------------


def test_verify_launcher_falls_back_only_when_probe_fails(scope_env: pytest.MonkeyPatch) -> None:
    now = _clock(scope_env, 1000.0)
    assert job_scope.mode() == "on"
    probes: list[str] = []
    scope_env.setattr(job_scope, "_probe", lambda launcher: probes.append(launcher) or False)
    assert job_scope.verify_launcher() is True  # within 60 s of the last probe: none, mode kept
    assert probes == []
    now[0] = 1061.0
    assert job_scope.verify_launcher() is False
    assert probes == [SD_RUN]
    assert job_scope.mode() == "fallback"


def test_verify_launcher_rate_limited_and_keeps_mode_when_probe_passes(
    scope_env: pytest.MonkeyPatch,
) -> None:
    now = _clock(scope_env, 1000.0)
    assert job_scope.mode() == "on"
    calls: list[int] = []
    scope_env.setattr(job_scope, "_probe", lambda launcher: calls.append(1) or True)
    now[0] = 1100.0
    assert job_scope.verify_launcher() is True
    now[0] = 1110.0
    assert job_scope.verify_launcher() is True  # rate limited
    assert calls == [1]
    assert job_scope.mode() == "on"


def test_kill_and_stop_scope_run_trusted_bounded_systemctl(scope_env: pytest.MonkeyPatch) -> None:
    seen: list[dict[str, Any]] = []

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        seen.append({"argv": argv, **kwargs})
        return subprocess.CompletedProcess(argv, 0)

    assert job_scope.mode() == "on"
    scope_env.setattr(subprocess, "run", fake_run)
    job_scope.kill_scope("sr-run-1.scope")
    job_scope.stop_scope("sr-run-1.scope")
    assert seen[0]["argv"] == [SD_CTL, "--user", "kill", "--signal=SIGKILL", "sr-run-1.scope"]
    assert seen[1]["argv"] == [SD_CTL, "--user", "stop", "sr-run-1.scope"]
    assert all(s["timeout"] == job_scope.KILL_TIMEOUT_S for s in seen)


def test_scope_registered_reads_proc_cgroup() -> None:
    assert not job_scope.scope_registered(os.getpid(), "sr-run-nope.scope")
    assert not job_scope.scope_registered(2**22 + 5, "sr-run-nope.scope")


# ---- spawn wiring -----------------------------------------------------------------------


class _FakeProc:
    def __init__(self, argv: list[str]) -> None:
        self.args = argv
        self.returncode = 0
        self.pid = 1
        self.stdout = None
        self.stderr = None

    def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
        return b"out", b""

    def poll(self) -> int | None:
        return self.returncode


PREFIX = [SD_RUN, "--user", "--scope", "--quiet", "--collect", "--slice=sr-jobs.slice"]


def test_inline_spawns_wrapped_gated_argv_when_on(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: list[list[str]] = []
    fds: list[tuple[int, ...]] = []

    def fake_popen(argv: list[str], **kwargs: Any) -> _FakeProc:
        seen.append(argv)
        fds.append(tuple(kwargs["pass_fds"]))
        assert kwargs["start_new_session"] is True
        return _FakeProc(argv)

    scope_env.setattr(subprocess, "Popen", fake_popen)
    result = executor.execute(command="echo hi", cwd=str(tmp_path))
    assert result.exit_code == 0
    argv = seen[0]
    assert argv[:6] == PREFIX
    assert any(a.startswith("--unit=sr-run-") and a.endswith(".scope") for a in argv)
    assert any(a.startswith("--description=shell-runner job ") for a in argv)
    assert argv[-3:] == ["/bin/bash", "-c", "echo hi"]
    assert len(fds[0]) == 1  # the gate's read end
    assert executor._scope_units == {}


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


def test_inline_launcher_gets_bus_vars_when_job_env_excludes_them(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scope_env.setenv("XDG_RUNTIME_DIR", "/run/user/7")
    envs: list[dict[str, str]] = []

    def fake_popen(argv: list[str], **kwargs: Any) -> _FakeProc:
        envs.append(kwargs["env"])
        return _FakeProc(argv)

    scope_env.setattr(subprocess, "Popen", fake_popen)
    executor.execute(command="echo hi", cwd=str(tmp_path), env_passthrough=["PATH"])
    assert envs[0]["XDG_RUNTIME_DIR"] == "/run/user/7"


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


def test_job_output_cannot_flip_the_mode(scope_env: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A job that prints systemd-run's failure text and exits 1 must not disable scoping."""
    probes: list[str] = []

    class Spoof(_FakeProc):
        def __init__(self, argv: list[str]) -> None:
            super().__init__(argv)
            self.returncode = 1

        def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
            return b"", b"Failed to start transient scope unit: boom\n"

    assert job_scope.mode() == "on"  # detected before the probe is made to fail
    scope_env.setattr(subprocess, "Popen", lambda argv, **kw: Spoof(argv))
    scope_env.setattr(job_scope, "_probe", lambda launcher: probes.append(launcher) or False)
    result = executor.execute(command="echo hi", cwd=str(tmp_path))
    assert result.exit_code == 1
    assert "Failed to start transient scope unit" in result.stderr
    assert job_scope.mode() == "on"
    assert probes == []


def test_unregistered_scope_never_opens_gate_and_probes(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    now = _clock(scope_env, 1000.0)
    assert job_scope.mode() == "on"
    now[0] = 5000.0  # past the probe rate limit
    released: list[bool] = []
    probes: list[str] = []
    scope_env.setattr(job_scope, "scope_registered", lambda pid, unit: False)
    scope_env.setattr(job_scope.Launch, "release", lambda self: released.append(True))
    scope_env.setattr(executor, "_terminate_group_sync", lambda proc: None)
    scope_env.setattr(subprocess, "Popen", lambda argv, **kw: _FakeProc(argv))
    scope_env.setattr(job_scope, "_probe", lambda launcher: probes.append(launcher) or False)
    result = executor.execute(command="touch /nope", cwd=str(tmp_path))
    assert result.exit_code == -2
    assert "did not run" in result.stderr
    assert released == []
    assert probes == [SD_RUN]
    assert job_scope.mode() == "fallback"


def test_revoked_approval_after_registration_never_releases_payload(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    released: list[bool] = []
    order: list[str] = []
    scope_env.setattr(job_scope.Launch, "release", lambda self: released.append(True))
    scope_env.setattr(
        job_scope, "scope_registered", lambda pid, unit: order.append("registered") or True
    )
    scope_env.setattr(executor, "_terminate_group_sync", lambda proc: order.append("killed"))
    scope_env.setattr(subprocess, "Popen", lambda argv, **kw: _FakeProc(argv))
    answers = iter([True, False])  # allowed pre-spawn, revoked while the scope registers

    def epoch_guard() -> bool:
        order.append("guard")
        return next(answers)

    result = executor.execute(command="touch /nope", cwd=str(tmp_path), epoch_guard=epoch_guard)
    assert result.rule_revoked
    assert released == []
    assert order == ["guard", "registered", "guard", "killed"]


def test_timeout_kills_the_whole_scope_and_drain_is_bounded(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    killed: list[str] = []
    scope_env.setattr(job_scope, "kill_scope", killed.append)
    scope_env.setattr(executor, "_terminate_pgid_sync", lambda proc: None)

    class Hung(_FakeProc):
        calls = 0

        def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
            Hung.calls += 1
            if Hung.calls == 1:
                raise subprocess.TimeoutExpired("x", 1)
            raise subprocess.TimeoutExpired("x", 5, output=b"partial", stderr=b"e")

    scope_env.setattr(subprocess, "Popen", lambda argv, **kw: Hung(argv))
    result = executor.execute(command="sleep 9", cwd=str(tmp_path), timeout_s=1)
    assert result.timed_out
    assert result.stdout == "partial"
    assert len(killed) == 1
    assert killed[0].startswith("sr-run-")
    assert executor._scope_units == {}


def test_drain_bounded_closes_pipes_when_a_descendant_holds_them() -> None:
    proc = MagicMock()
    proc.pid = 5
    proc.communicate.side_effect = subprocess.TimeoutExpired("x", 5, output=b"o", stderr=None)
    assert executor._drain_bounded(proc) == (b"o", b"")
    proc.communicate.assert_called_once_with(timeout=executor._DRAIN_TIMEOUT_S)
    proc.stdout.close.assert_called_once()
    proc.stderr.close.assert_called_once()


async def _no_escalation(pgid: int, sig: int) -> bool:
    return False


async def test_shell_kill_also_kills_the_scope(scope_env: pytest.MonkeyPatch) -> None:
    killed: list[str] = []
    scope_env.setattr(job_scope, "kill_scope", killed.append)
    scope_env.setattr(executor, "_terminate_pgid_async", _no_escalation)
    scope_env.setitem(executor._scope_units, 4242, "sr-run-job.scope")
    assert await executor.kill_job_process(4242, 15) is False
    assert killed == ["sr-run-job.scope"]


async def _spy_spawn_factory(seen: list[list[str]]) -> Any:
    real = executor._spawn_background

    async def spy(
        argv: list[str], spawn: Any, cwd: Any, env: Any, out: Any, err: Any, *rest: Any
    ) -> Any:
        seen.append(argv)
        return await real(["/bin/true"], spawn, cwd, env, out, err)

    return spy


@pytest.mark.parametrize(("env_scope", "wrapped"), [("1", True), ("0", False)])
async def test_background_spawn_and_records_keep_original_command(
    scope_env: pytest.MonkeyPatch, tmp_path: Path, env_scope: str, wrapped: bool
) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_SCOPE", env_scope)
    scope_env.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    seen: list[list[str]] = []
    scope_env.setattr(executor, "_spawn_background", await _spy_spawn_factory(seen))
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
        assert seen[0][:6] == PREFIX
        assert f"--unit=sr-run-{job_id}.scope" in seen[0]
        assert seen[0][-3:] == ["/bin/bash", "-c", "echo hi"]
    else:
        assert seen[0] == ["/bin/bash", "-c", "echo hi"]
    assert persistence.create_job.call_args.kwargs["raw_cmd"] == "echo hi"


async def test_background_revoked_approval_never_releases_payload(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    released: list[bool] = []
    scope_env.setattr(job_scope.Launch, "release", lambda self: released.append(True))
    scope_env.setattr(executor, "_spawn_background", await _spy_spawn_factory([]))
    persistence = MagicMock()
    persistence.get_job.return_value = {"status": "running"}
    answers = iter([True, False])
    await executor.execute_background(
        command="echo hi",
        cwd=str(tmp_path),
        telemetry_id="t",
        agent_id="a",
        persistence=persistence,
        epoch_guard=lambda: next(answers),
    )
    assert released == []


async def test_background_revocation_during_row_insert_never_releases_payload(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    released: list[bool] = []
    closed: list[bool] = []
    real_abandon = job_scope.Launch.abandon

    def abandon(self: job_scope.Launch) -> None:
        write_fd = self._write_fd
        real_abandon(self)
        assert write_fd is not None
        with pytest.raises(OSError):
            os.fstat(write_fd)  # the gate's write end is really closed
        closed.append(True)

    scope_env.setattr(job_scope.Launch, "release", lambda self: released.append(True))
    scope_env.setattr(job_scope.Launch, "abandon", abandon)
    scope_env.setattr(executor, "_spawn_background", await _spy_spawn_factory([]))
    revoked = [False]
    persistence = MagicMock()
    persistence.get_job.return_value = {"status": "running"}
    persistence.create_job.side_effect = lambda **kw: revoked.__setitem__(0, True)
    job_id = await executor.execute_background(
        command="echo hi",
        cwd=str(tmp_path),
        telemetry_id="t",
        agent_id="a",
        persistence=persistence,
        epoch_guard=lambda: not revoked[0],
        track_completion=True,
    )
    try:
        await executor.wait_for_job(job_id, 10)
    finally:
        executor.discard_job_tracking(job_id)
    assert persistence.create_job.called
    assert released == []  # the payload never ran
    assert closed  # gate pipe closed unreleased: the gate exits 126
    status = persistence.update_job_status.call_args.kwargs["status"]
    assert status == "failed"  # the watcher closes the row (exit PIN_CHANGED_EXIT)


async def test_background_revocation_during_pin_check_never_releases_payload(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    released: list[bool] = []
    scope_env.setattr(job_scope.Launch, "release", lambda self: released.append(True))
    scope_env.setattr(executor, "_spawn_background", await _spy_spawn_factory([]))
    revoked = [False]
    persistence = MagicMock()
    persistence.get_job.return_value = {"status": "running"}

    def pin_guard() -> bool:
        if persistence.create_job.called:  # the post-insert pin check: revoke while it runs
            revoked[0] = True
        return True

    await executor.execute_background(
        command="echo hi",
        cwd=str(tmp_path),
        telemetry_id="t",
        agent_id="a",
        persistence=persistence,
        pin_guard=pin_guard,
        epoch_guard=lambda: not revoked[0],
    )
    assert revoked[0]
    assert released == []


@pytest.mark.parametrize("fallback", [False, True])
async def test_background_ungated_revocation_after_spawn_is_not_a_refusal(
    scope_env: pytest.MonkeyPatch, tmp_path: Path, fallback: bool
) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    if fallback:
        scope_env.setattr(job_scope, "_launcher_version", lambda launcher: None)
    else:
        scope_env.setenv("SHELL_RUNNER_JOB_SCOPE", "0")
    scope_env.setattr(executor, "_spawn_background", await _spy_spawn_factory([]))
    revoked = [False]
    persistence = MagicMock()
    persistence.get_job.return_value = {"status": "running"}
    persistence.create_job.side_effect = lambda **kw: revoked.__setitem__(0, True)
    job_id = await executor.execute_background(
        command="echo hi",
        cwd=str(tmp_path),
        telemetry_id="t",
        agent_id="a",
        persistence=persistence,
        epoch_guard=lambda: not revoked[0],
        track_completion=True,
    )
    try:
        await executor.wait_for_job(job_id, 10)
    finally:
        executor.discard_job_tracking(job_id)
    assert job_scope.mode() != "on"
    # the command already ran: it is recorded as it ended, not as a refusal
    assert persistence.update_job_status.call_args.kwargs["status"] == "completed"


def test_launcher_identity_change_rereads_the_version(scope_env: pytest.MonkeyPatch) -> None:
    identity = [(1, 1, 1)]
    version = [252]
    reads: list[int] = []

    def read_version(launcher: str) -> int:
        reads.append(version[0])
        return version[0]

    scope_env.setattr(job_scope, "_launcher_identity", lambda launcher: identity[0])
    scope_env.setattr(job_scope, "_launcher_version", read_version)
    assert "--expand-environment=no" not in job_scope.wrap_argv(["echo"])
    assert reads == [252]
    job_scope.wrap_argv(["echo"])
    assert reads == [252]  # same launcher: no re-read
    identity[0], version[0] = (2, 2, 2), 258  # live systemd upgrade
    assert "--expand-environment=no" in job_scope.wrap_argv(["echo"])
    assert reads == [252, 258]
    job_scope.wrap_argv(["echo"])
    assert reads == [252, 258]
    identity[0], version[0] = (3, 3, 3), None  # unreadable version: fail closed
    assert job_scope.wrap_argv(["echo"]) == ["echo"]
    assert job_scope.mode() == "fallback"


def test_reconcile_process_jobs_marks_killed_and_stops_scope(
    scope_env: pytest.MonkeyPatch,
) -> None:
    stopped: list[str] = []
    scope_env.setattr(job_scope, "stop_scope", stopped.append)
    db = MagicMock()
    db.kill_orphaned_process_jobs.return_value = [
        {"job_id": "abc-1", "telemetry_id": "t1", "stdout_path": None, "stderr_path": None}
    ]
    assert executor.reconcile_process_jobs(db) == 1
    assert stopped == ["sr-run-abc-1.scope"]
    assert db.finalize_call.call_args.args[0] == "t1"


def test_health_reports_job_scope(scope_env: pytest.MonkeyPatch) -> None:
    from shell_runner.models import HealthResponse, JobScopeHealth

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
        job_scope=JobScopeHealth.model_validate(job_scope.health()),
    )
    assert resp.job_scope.mode == "on"
    assert resp.model_dump()["job_scope"]["job_slice"] == "sr-jobs.slice"
    with pytest.raises(ValueError, match="mode"):
        JobScopeHealth(mode="bogus", job_slice="a.slice", detached_slice="b.slice")  # type: ignore[arg-type]
