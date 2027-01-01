"""Job cgroup scope wrapper (#270): config, mode detection, argv, gate, spawn wiring."""

from __future__ import annotations

import contextlib
import dataclasses
import logging
import os
import sqlite3
import subprocess
import threading
import types
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from shell_runner import executor, job_scope
from shell_runner.persistence import Persistence

pytestmark = pytest.mark.job_scope

SD_RUN = "/usr/bin/systemd-run"
SD_CTL = "/usr/bin/systemctl"
BASE_ENV = {"PATH": "/usr/bin:/bin"}
TRICKY = "$HOME ${X} %n `id` $(id) 'q' \"d\"\n\ttab"
_REAL_PROBE = job_scope._probe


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
    monkeypatch.setattr(job_scope, "server_unit", lambda: None)
    monkeypatch.setattr(job_scope, "scope_registered", lambda pid, unit: True)
    return monkeypatch


def _unwrapped(argv: list[str]) -> bool:
    launch = job_scope.plan(argv, "x", {})
    return launch.argv == argv and launch.pass_fds == () and not launch.wrapped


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
    assert _unwrapped(["ls"])


def test_mode_fallback_without_trusted_systemd_run(
    scope_env: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    scope_env.setattr(job_scope, "_resolve_trusted", lambda name: None)
    with caplog.at_level(logging.WARNING, logger="shell_runner.job_scope"):
        assert job_scope.mode() == "fallback"
        assert job_scope.mode() == "fallback"
    assert caplog.text.count("job scope unavailable") == 1
    assert _unwrapped(["ls"])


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
    assert _unwrapped(["ls"])


def test_mark_fallback_stops_wrapping(scope_env: pytest.MonkeyPatch) -> None:
    assert job_scope.mode() == "on"
    job_scope.mark_fallback("test")
    assert job_scope.mode() == "fallback"
    assert _unwrapped(["ls"])


def test_detection_is_one_bounded_probe(scope_env: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0)

    scope_env.setattr(job_scope, "_probe", _REAL_PROBE)
    scope_env.setattr(subprocess, "run", fake_run)
    assert job_scope.mode() == "on"
    job_scope.plan(["echo"], "a", {}).abandon()
    assert calls == [[*PREFIX, "--", "/bin/true"]]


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


def _planned_argv(argv: list[str], ident: str = "1") -> list[str]:
    launch = job_scope.plan(argv, ident, {})
    launch.abandon()
    return launch.argv


def test_gated_argv_holds_only_fixed_trusted_strings(scope_env: pytest.MonkeyPatch) -> None:
    payload = ["/bin/bash", "-c", TRICKY, "--token=hunter2"]
    launch = job_scope.plan(payload, "abc-123", {})
    try:
        script_fd = launch.pass_fds[0]
        assert launch.argv == [
            *PREFIX,
            "--unit=sr-run-abc-123.scope",
            "--description=shell-runner job abc-123",
            "--",
            "/bin/bash",
            "-c",
            f"source /dev/fd/{script_fd}",
        ]
        # nothing systemd-run (>= 258) could expand, and no payload text at all
        assert not any(c in a for a in launch.argv for c in "$%`")
        assert not any("hunter2" in a or "bash -c" in a for a in launch.argv)
    finally:
        launch.abandon()
    with pytest.raises(ValueError, match="invalid scope id"):
        job_scope.unit_name("../x")


def test_frame_encoding_and_limits() -> None:
    assert job_scope.encode_frame(["PWD _", "/bin/ls", TRICKY]) == (
        b"3\0PWD _\0/bin/ls\0" + TRICKY.encode() + b"\0"
    )
    for bad in (["only-names"], ["", "a\0b"], ["", "x" * job_scope.GATE_MAX_FIELD_LEN]):
        with pytest.raises(ValueError, match="job payload"):
            job_scope.encode_frame(bad)


def test_gated_argv_binds_scope_to_server_unit(scope_env: pytest.MonkeyPatch) -> None:
    scope_env.setattr(job_scope, "server_unit", lambda: "shell-runner.service")
    wrapped = _planned_argv(["ls"])
    assert wrapped[wrapped.index("BindsTo=shell-runner.service") - 1] == "-p"
    assert wrapped[wrapped.index("After=shell-runner.service") - 1] == "-p"
    assert wrapped.index("BindsTo=shell-runner.service") < wrapped.index("--")


def test_gated_argv_omits_binding_without_server_unit(
    scope_env: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="shell_runner.job_scope"):
        wrapped = _planned_argv(["ls"], "1")
        _planned_argv(["ls"], "2")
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
    assert len(launch.pass_fds) == 2  # gate script pipe, payload pipe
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
    names = launch._frame.split(b"\0")[1].split()
    assert b"INVOCATION_ID" not in names
    assert b"PWD" in names
    launch.abandon()


def test_gate_passes_shell_syntax_through_literally(scope_env: pytest.MonkeyPatch) -> None:
    launch = job_scope.plan(["/usr/bin/printf", "%s", TRICKY], "lit", {})
    done = _run_gate(launch, BASE_ENV, release=True)
    assert done.returncode == 0, done.stderr
    assert done.stdout == TRICKY.encode()


def test_gate_delivers_payload_larger_than_the_pipe_buffer(scope_env: pytest.MonkeyPatch) -> None:
    big = "x" * 100_000 + TRICKY  # > 64 KiB: the write must wait for the gate to read
    launch = job_scope.plan(["/usr/bin/printf", "%s", big], "big", {})
    done = _run_gate(launch, BASE_ENV, release=True)
    assert done.returncode == 0, done.stderr
    assert done.stdout == big.encode()


class _SpyBarrier:
    """A revocation barrier that records every frame write and whether it was held then."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.held = False
        self.writes: list[tuple[int, bool]] = []
        real = job_scope._write_all

        def spy(fd: int, data: bytes, timeout: float, **kw: Any) -> None:
            self.writes.append((len(data), self.held))
            real(fd, data, timeout, **kw)

        monkeypatch.setattr(job_scope, "_write_all", spy)

    @contextlib.contextmanager
    def __call__(self) -> Iterator[None]:
        self.held = True
        try:
            yield
        finally:
            self.held = False


def _gated_release(
    launch: job_scope.Launch, guard: executor.RevocationGuard
) -> tuple[str | None, subprocess.CompletedProcess[bytes]]:
    gate_cmd = launch.argv[launch.argv.index("--") + 1 :]
    proc = subprocess.Popen(  # noqa: S603
        gate_cmd,
        env=BASE_ENV,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        pass_fds=launch.pass_fds,
    )
    launch.spawned()
    try:
        message = executor._release_guarded(launch, guard)
    finally:
        launch.abandon()  # as the callers do: a refused run closes without the terminator
    out, err = proc.communicate(timeout=10)
    return message, subprocess.CompletedProcess(gate_cmd, proc.returncode, out, err)


def test_only_the_terminator_is_written_under_the_barrier(scope_env: pytest.MonkeyPatch) -> None:
    barrier = _SpyBarrier(scope_env)
    big = "x" * 100_000 + TRICKY  # > 64 KiB: the pre-write waits for the gate to read
    launch = job_scope.plan(["/usr/bin/printf", "%s", big], "term", {})
    size = len(launch._frame)
    message, done = _gated_release(launch, executor.RevocationGuard(lambda: True, barrier))
    assert message is None
    assert barrier.writes == [(size - 1, False), (1, True)]
    assert done.returncode == 0, done.stderr
    assert done.stdout == big.encode()


def test_revocation_after_the_prewrite_leaves_the_gate_at_eof(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    barrier = _SpyBarrier(scope_env)
    marker = tmp_path / "ran"
    launch = job_scope.plan(["/usr/bin/touch", str(marker)], "rev", {})
    size = len(launch._frame)
    message, done = _gated_release(launch, executor.RevocationGuard(lambda: False, barrier))
    assert message == executor.RULE_REVOKED_MESSAGE
    assert barrier.writes == [(size - 1, False)]  # nothing written under the barrier
    assert done.returncode == 126
    assert not marker.exists()


def test_a_stalled_gate_times_out_before_the_barrier(scope_env: pytest.MonkeyPatch) -> None:
    scope_env.setattr(job_scope, "RELEASE_TIMEOUT_S", 0.2)
    barrier = _SpyBarrier(scope_env)
    launch = job_scope.plan(["/usr/bin/printf", "%s", "x" * 100_000], "stall", {})
    # the read ends stay open in this process and nobody reads them: a frozen gate
    try:
        message = executor._release_guarded(launch, executor.RevocationGuard(lambda: True, barrier))
    finally:
        launch.abandon()  # closes the read ends too
    assert launch.pass_fds == ()
    assert message is None  # the gate was abandoned: it exits 126, the run ends there
    assert [held for _, held in barrier.writes] == [False]  # the barrier never saw a write


def _frames(marker: Path) -> dict[str, bytes]:
    touch = b"/usr/bin/touch\0" + str(marker).encode() + b"\0"
    long_field = b"x" * job_scope.GATE_MAX_FIELD_LEN
    return {
        "short: a field missing": b"4\0\0" + touch,
        "short: cut inside a field": b"3\0\0/usr/bin/tou",
        "short: no count terminator": b"3",
        "count not a number": b"x\0\0" + touch,
        "count with leading zero": b"03\0\0" + touch,
        "count below two": b"1\0\0",
        "count over the limit": b"5000\0\0" + touch,
        "count too long": b"123456789\0\0" + touch,
        "oversize field": b"3\0\0/usr/bin/touch\0" + long_field + b"\0",
    }


@pytest.mark.parametrize("case", list(_frames(Path("/x"))))
def test_gate_refuses_short_or_malformed_frame(
    scope_env: pytest.MonkeyPatch, tmp_path: Path, case: str
) -> None:
    marker = tmp_path / "ran"
    launch = job_scope.plan(["/usr/bin/touch", str(marker)], "bad", {})
    launch._frame = _frames(marker)[case]  # the real release() writes it, then closes
    done = _run_gate(launch, BASE_ENV, release=True)
    assert done.returncode == 126
    assert not marker.exists()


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
    assert argv[-3:] == ["/bin/bash", "-c", f"source /dev/fd/{fds[0][0]}"]
    assert "echo hi" not in argv  # the command travels through the gate pipe
    assert len(fds[0]) == 2  # the gate's read ends (script, payload)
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
        assert seen[0][-3:-1] == ["/bin/bash", "-c"]
        assert seen[0][-1].startswith("source /dev/fd/")
        assert "echo hi" not in seen[0]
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
        if write_fd is not None:
            with pytest.raises(OSError, match="Bad file descriptor"):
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
        scope_env.setattr(job_scope, "_probe", lambda launcher: False)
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


# ---- revocation vs release (serialized by the db write lock) -----------------------------


@pytest.fixture
def rule_db(tmp_path: Path) -> Persistence:
    return Persistence(db_path=tmp_path / "rules.sqlite3")


def _revoke(db: Persistence) -> None:
    """Commit a revocation the way persistence does (a write transaction bumping the epoch)."""
    with db._write_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        Persistence._bump_rule_epoch(conn)
        conn.execute("COMMIT")


def _guard(db: Persistence) -> executor.RevocationGuard:
    epoch = db.rule_epoch()
    return executor.RevocationGuard(lambda: db.rule_epoch() == epoch, db.revocation_barrier)


class _RacingRelease:
    """A Launch.release stand-in that tries to revoke (from another connection, and from
    another thread of this process) while the release step holds the barrier."""

    def __init__(self, db: Persistence) -> None:
        self.db = db
        self.revoker = threading.Thread(target=_revoke, args=(db,))
        self.waited: bool | None = None

    def __call__(self) -> None:
        other = sqlite3.connect(self.db.db_path, timeout=0.05, isolation_level=None)
        try:
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                other.execute("BEGIN IMMEDIATE")  # another process could not commit either
        finally:
            other.close()
        self.revoker.start()
        self.revoker.join(0.2)
        self.waited = self.revoker.is_alive()

    def finish(self) -> bool | None:
        self.revoker.join(5)
        assert not self.revoker.is_alive()
        return self.waited


def test_inline_revocation_committed_before_final_guard_is_refused(
    scope_env: pytest.MonkeyPatch, tmp_path: Path, rule_db: Persistence
) -> None:
    released: list[bool] = []
    scope_env.setattr(job_scope.Launch, "release", lambda self: released.append(True))
    scope_env.setattr(executor, "_terminate_group_sync", lambda proc: None)
    scope_env.setattr(subprocess, "Popen", lambda argv, **kw: _FakeProc(argv))
    # committed while the scope registers, i.e. right before the final guard
    scope_env.setattr(job_scope, "scope_registered", lambda pid, unit: _revoke(rule_db) or True)
    result = executor.execute(command="touch /nope", cwd=str(tmp_path), epoch_guard=_guard(rule_db))
    assert result.rule_revoked
    assert released == []


def test_inline_revocation_waits_for_release_and_does_not_affect_it(
    scope_env: pytest.MonkeyPatch, tmp_path: Path, rule_db: Persistence
) -> None:
    race = _RacingRelease(rule_db)
    scope_env.setattr(job_scope.Launch, "release", race)
    scope_env.setattr(subprocess, "Popen", lambda argv, **kw: _FakeProc(argv))
    before = rule_db.rule_epoch()
    result = executor.execute(command="echo hi", cwd=str(tmp_path), epoch_guard=_guard(rule_db))
    assert race.finish() is True  # the revocation waited until the release step ended
    assert result.exit_code == 0
    assert not result.rule_revoked
    assert rule_db.rule_epoch() == before + 1  # committed, after the release


async def test_background_revocation_committed_before_final_guard_is_refused(
    scope_env: pytest.MonkeyPatch, tmp_path: Path, rule_db: Persistence
) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    released: list[bool] = []
    scope_env.setattr(job_scope.Launch, "release", lambda self: released.append(True))
    scope_env.setattr(executor, "_spawn_background", await _spy_spawn_factory([]))
    persistence = MagicMock()
    persistence.get_job.return_value = {"status": "running"}
    persistence.create_job.side_effect = lambda **kw: _revoke(rule_db)
    job_id = await executor.execute_background(
        command="echo hi",
        cwd=str(tmp_path),
        telemetry_id="t",
        agent_id="a",
        persistence=persistence,
        epoch_guard=_guard(rule_db),
        track_completion=True,
    )
    try:
        await executor.wait_for_job(job_id, 10)
    finally:
        executor.discard_job_tracking(job_id)
    assert released == []
    assert persistence.update_job_status.call_args.kwargs["status"] == "failed"


async def test_background_revocation_waits_for_release_and_does_not_affect_it(
    scope_env: pytest.MonkeyPatch, tmp_path: Path, rule_db: Persistence
) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    race = _RacingRelease(rule_db)
    scope_env.setattr(job_scope.Launch, "release", race)
    scope_env.setattr(executor, "_spawn_background", await _spy_spawn_factory([]))
    persistence = MagicMock()
    persistence.get_job.return_value = {"status": "running"}
    job_id = await executor.execute_background(
        command="echo hi",
        cwd=str(tmp_path),
        telemetry_id="t",
        agent_id="a",
        persistence=persistence,
        epoch_guard=_guard(rule_db),
        track_completion=True,
    )
    try:
        await executor.wait_for_job(job_id, 10)
    finally:
        executor.discard_job_tracking(job_id)
    assert race.finish() is True
    assert persistence.update_job_status.call_args.kwargs["status"] == "completed"


def test_barrier_failure_fails_closed(scope_env: pytest.MonkeyPatch) -> None:
    @contextlib.contextmanager
    def broken() -> Iterator[None]:
        raise sqlite3.OperationalError("database is locked")
        yield

    launch = job_scope.plan(["echo"], "b", {})
    released: list[bool] = []
    scope_env.setattr(job_scope.Launch, "release", lambda self: released.append(True))
    try:
        guard = executor.RevocationGuard(lambda: True, broken)
        assert executor._release_guarded(launch, guard) == executor.GUARD_ERROR_MESSAGE
    finally:
        launch.abandon()
    assert released == []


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
