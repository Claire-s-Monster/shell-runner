"""Job cgroup scope wrapper (#270): config, mode detection, argv, gate, spawn wiring."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import logging
import os
import sqlite3
import subprocess
import threading
import time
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
    # per-test pid bookkeeping: a watcher that never got to run cannot leak into a later test
    monkeypatch.setattr(executor, "_job_identities", {})
    return monkeypatch


def _unwrapped(argv: list[str]) -> bool:
    """Off / fallback: the same pipe gate, without the scope launcher or its environment."""
    launch = job_scope.plan(argv, "x", {})
    try:
        script_fd = launch.pass_fds[0]
        return (
            launch.argv == ["/bin/bash", "-c", f"source /dev/fd/{script_fd}"]
            and launch.gated
            and launch.env is None
            and not launch.wrapped
        )
    finally:
        launch.abandon()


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


def test_plan_is_the_same_gate_without_the_scope_launcher_when_not_on(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_SCOPE", "0")
    marker = tmp_path / "ran"
    launch = job_scope.plan(["/usr/bin/touch", str(marker)], "x", {})
    assert launch.unit is None
    assert launch.env is None
    assert launch.gated
    assert len(launch.pass_fds) == 2  # gate script pipe, payload pipe
    assert launch.argv == ["/bin/bash", "-c", f"source /dev/fd/{launch.pass_fds[0]}"]
    proc = subprocess.Popen(  # noqa: S603
        launch.argv,
        env=BASE_ENV,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        pass_fds=launch.pass_fds,
    )
    launch.spawned()
    launch.prewrite()
    time.sleep(0.2)
    assert proc.poll() is None  # held at the gate until the terminator
    assert not marker.exists()
    launch.release()
    proc.communicate(timeout=10)
    assert proc.returncode == 0
    assert marker.exists()


def test_the_unscoped_gate_exits_126_without_a_frame(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_SCOPE", "0")
    marker = tmp_path / "ran"
    launch = job_scope.plan(["/usr/bin/touch", str(marker)], "x", {})
    proc = subprocess.Popen(  # noqa: S603
        launch.argv, env=BASE_ENV, stdout=subprocess.PIPE, pass_fds=launch.pass_fds
    )
    launch.spawned()
    launch.abandon()
    proc.communicate(timeout=10)
    assert proc.returncode == 126
    assert not marker.exists()


def test_release_after_cancel_or_abandon_writes_nothing(scope_env: pytest.MonkeyPatch) -> None:
    barrier = _SpyBarrier(scope_env)
    for stop in ("cancel", "abandon"):
        launch = job_scope.plan(["/usr/bin/true"], f"c-{stop}", {})
        launch.prewrite()  # the read ends stay open here: the pipe has a reader
        barrier.writes.clear()
        getattr(launch, stop)()
        with barrier():
            launch.release()
        assert barrier.writes == []  # the gate was not opened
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
    # off: the same pipe gate, no scope launcher; the command travels through the gate pipe
    assert len(seen) == 1
    assert seen[0][:2] == ["/bin/bash", "-c"]
    assert seen[0][2].startswith("source /dev/fd/")
    assert "echo hi" not in seen[0]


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
    scope_env.setattr(executor, "_terminate_group_sync", lambda proc, unit=None: None)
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
    scope_env.setattr(
        executor, "_terminate_group_sync", lambda proc, unit=None: order.append("killed")
    )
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


def test_drain_bounded_closes_pipes_when_a_descendant_holds_them() -> None:
    proc = MagicMock()
    proc.pid = 5
    proc.communicate.side_effect = subprocess.TimeoutExpired("x", 5, output=b"o", stderr=None)
    assert executor._drain_bounded(proc) == (b"o", b"")
    proc.communicate.assert_called_once_with(timeout=executor._DRAIN_TIMEOUT_S)
    proc.stdout.close.assert_called_once()
    proc.stderr.close.assert_called_once()


async def _no_escalation(pgid: int, sig: int, *_: Any) -> bool:
    return False


def _identity(scope_env: pytest.MonkeyPatch, job_id: str, pid: int, ticks: int | None = 7) -> None:
    """Record a job identity as the spawn would, and let /proc report the same start ticks."""
    unit = f"sr-run-{job_id}.scope"
    scope_env.setitem(executor._job_identities, job_id, executor.JobIdentity(pid, ticks, unit))
    scope_env.setattr(executor, "_proc_start_ticks", lambda p: 7)


async def test_shell_kill_also_kills_the_scope(scope_env: pytest.MonkeyPatch) -> None:
    killed: list[str] = []
    scope_env.setattr(job_scope, "kill_scope", killed.append)
    scope_env.setattr(executor, "_terminate_pgid_async", _no_escalation)
    _identity(scope_env, "job", 4242)
    assert await executor.kill_job_process("job", 4242, 15) is False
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
    else:  # the same pipe gate without the launcher
        assert seen[0][:2] == ["/bin/bash", "-c"]
        assert seen[0][2].startswith("source /dev/fd/")
        assert "echo hi" not in seen[0]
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
async def test_background_unscoped_revocation_during_insert_is_refused_at_the_gate(
    scope_env: pytest.MonkeyPatch, tmp_path: Path, rule_db: Persistence, fallback: bool
) -> None:
    """Off / fallback jobs start behind the same gate: a revocation that commits during the
    row insert is caught by the serialized final check, and the payload is never released."""
    scope_env.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    if fallback:
        scope_env.setattr(job_scope, "_probe", lambda launcher: False)
    else:
        scope_env.setenv("SHELL_RUNNER_JOB_SCOPE", "0")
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
    assert job_scope.mode() != "on"
    assert released == []
    assert persistence.update_job_status.call_args.kwargs["status"] == "failed"


@pytest.mark.parametrize("scope", ["1", "0"])
def test_a_run_that_won_the_barrier_is_not_stopped_by_a_later_revocation(
    scope_env: pytest.MonkeyPatch, tmp_path: Path, scope: str
) -> None:
    """MEDIUM 4: the serialized release is the last word; no post-spawn guard re-asks."""
    scope_env.setenv("SHELL_RUNNER_JOB_SCOPE", scope)
    active = [True]
    scope_env.setattr(job_scope.Launch, "release", lambda self: active.__setitem__(0, False))
    scope_env.setattr(subprocess, "Popen", lambda argv, **kw: _FakeProc(argv))
    guard = executor.RevocationGuard(lambda: active[0], _HeldFlag())
    result = executor.execute(command="echo hi", cwd=str(tmp_path), epoch_guard=guard)
    assert active == [False]  # released, and the revocation came after
    assert result.exit_code == 0
    assert not result.rule_revoked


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
    return executor.RevocationGuard(
        lambda conn=None: db.rule_epoch(conn) == epoch, db.revocation_barrier, None, db.rule_epoch
    )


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
    scope_env.setattr(executor, "_terminate_group_sync", lambda proc, unit=None: None)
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


# ---- final-check split, ungated starts, cancellation, kill hardening (PR #271 round 5) -------


class _HeldFlag:
    """A revocation barrier that only tracks whether it is held."""

    def __init__(self) -> None:
        self.held = False

    @contextlib.contextmanager
    def __call__(self) -> Iterator[None]:
        self.held = True
        try:
            yield
        finally:
            self.held = False


def test_guard_lookups_run_before_the_barrier_not_inside_it(
    scope_env: pytest.MonkeyPatch,
) -> None:
    flag = _HeldFlag()
    seen: list[tuple[str, bool]] = []
    guard = executor.RevocationGuard(
        lambda: seen.append(("db", flag.held)) or True,
        flag,
        lambda: seen.append(("fs", flag.held)) or True,
    )
    scope_env.setattr(job_scope.Launch, "release", lambda self: seen.append(("release", flag.held)))
    launch = job_scope.plan(["/usr/bin/true"], "pre", {})
    try:
        assert executor._release_guarded(launch, guard) is None
    finally:
        launch.abandon()
    assert seen == [("fs", False), ("db", True), ("release", True)]


def test_script_rule_environment_check_is_not_run_under_the_barrier(
    scope_env: pytest.MonkeyPatch,
) -> None:
    from shell_runner import server

    flag = _HeldFlag()
    held: list[bool] = []
    stub = types.SimpleNamespace(
        revocation_barrier=flag,
        rule_still_active=lambda kind, rule_id: True,
        rule_epoch=lambda: 1,
    )
    scope_env.setattr(server, "db", stub)
    scope_env.setattr(server.script_pin, "env_altering_reason", lambda cmd: held.append(flag.held))
    rule = types.SimpleNamespace(kind="script", rule_id=1, epoch=1)
    guard = server._epoch_guard(types.SimpleNamespace(approval_rule=rule), "cmd")
    scope_env.setattr(job_scope.Launch, "release", lambda self: None)
    launch = job_scope.plan(["/usr/bin/true"], "srv", {})
    try:
        assert executor._release_guarded(launch, guard) is None
    finally:
        launch.abandon()
    assert held == [False]  # the filesystem / NSS-dependent check ran, outside the barrier


@pytest.mark.parametrize("allowed", [True, False])
def test_a_guard_without_a_barrier_never_releases_a_gated_payload(
    scope_env: pytest.MonkeyPatch, allowed: bool
) -> None:
    released: list[bool] = []
    scope_env.setattr(job_scope.Launch, "release", lambda self: released.append(True))
    launch = job_scope.plan(["/usr/bin/true"], "plain", {})
    try:
        message = executor._release_guarded(launch, lambda: allowed)
    finally:
        launch.abandon()
    assert message == (executor.GUARD_ERROR_MESSAGE if allowed else executor.RULE_REVOKED_MESSAGE)
    assert released == []


def test_inline_unscoped_start_spawns_outside_the_barrier_and_releases_inside(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """HIGH 2: Popen never runs under the database lock; only the release does."""
    scope_env.setenv("SHELL_RUNNER_JOB_SCOPE", "0")
    flag = _HeldFlag()
    seen: list[tuple[str, bool]] = []
    scope_env.setattr(
        subprocess,
        "Popen",
        lambda argv, **kw: seen.append(("spawn", flag.held)) or _FakeProc(argv),
    )
    scope_env.setattr(job_scope.Launch, "release", lambda self: seen.append(("release", flag.held)))
    guard = executor.RevocationGuard(lambda: True, flag)
    assert executor.execute(command="echo hi", cwd=str(tmp_path), epoch_guard=guard).exit_code == 0
    assert seen == [("spawn", False), ("release", True)]


def test_inline_unscoped_start_is_refused_at_the_gate_when_revoked(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_SCOPE", "0")
    released: list[bool] = []
    scope_env.setattr(job_scope.Launch, "release", lambda self: released.append(True))
    scope_env.setattr(executor, "_terminate_group_sync", lambda proc, unit=None: None)
    scope_env.setattr(subprocess, "Popen", lambda argv, **kw: _FakeProc(argv))
    answers = iter([True, False])  # allowed at entry, revoked at the final check
    guard = executor.RevocationGuard(lambda: next(answers), _HeldFlag())
    result = executor.execute(command="touch /nope", cwd=str(tmp_path), epoch_guard=guard)
    assert result.rule_revoked
    assert released == []  # the gate stays closed: the payload never starts


def test_inline_plain_guard_is_never_the_only_check_when_unscoped(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_SCOPE", "0")
    released: list[bool] = []
    scope_env.setattr(job_scope.Launch, "release", lambda self: released.append(True))
    scope_env.setattr(executor, "_terminate_group_sync", lambda proc, unit=None: None)
    scope_env.setattr(subprocess, "Popen", lambda argv, **kw: _FakeProc(argv))
    result = executor.execute(command="echo hi", cwd=str(tmp_path), epoch_guard=lambda: True)
    assert result.stderr.startswith(executor.GUARD_ERROR_MESSAGE)
    assert released == []


async def test_background_unscoped_start_is_refused_at_the_gate_when_revoked(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    scope_env.setenv("SHELL_RUNNER_JOB_SCOPE", "0")
    released: list[bool] = []
    scope_env.setattr(job_scope.Launch, "release", lambda self: released.append(True))
    scope_env.setattr(executor, "_spawn_background", await _spy_spawn_factory([]))
    persistence = MagicMock()
    persistence.get_job.return_value = {"status": "running"}
    answers = iter([True, True, False])  # entry, after the spawn, then the gate's final check
    job_id = await executor.execute_background(
        command="touch /nope",
        cwd=str(tmp_path),
        telemetry_id="t",
        agent_id="a",
        persistence=persistence,
        epoch_guard=executor.RevocationGuard(lambda: next(answers), _HeldFlag()),
        track_completion=True,
    )
    try:
        await executor.wait_for_job(job_id, 10)
    finally:
        executor.discard_job_tracking(job_id)
    assert released == []  # the command itself never started
    assert persistence.update_job_status.call_args.kwargs["status"] == "failed"


async def _cancel_while_blocked(persistence: MagicMock, tmp_path: Path) -> None:
    """Start a background job, cancel it once a worker-thread step calling persistence.block()
    is entered, and let that step finish afterwards."""
    entered = threading.Event()
    gate = threading.Event()

    def block(*args: Any, **kw: Any) -> None:
        entered.set()
        gate.wait(5)

    persistence.block = block
    task = asyncio.create_task(
        executor.execute_background(
            command="echo hi",
            cwd=str(tmp_path),
            telemetry_id="t",
            agent_id="a",
            persistence=persistence,
        )
    )
    assert await asyncio.to_thread(entered.wait, 5)
    task.cancel()
    gate.set()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_background_cancel_during_row_insert_abandons_and_closes_the_row(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    released: list[bool] = []
    scope_env.setattr(job_scope.Launch, "release", lambda self: released.append(True))
    scope_env.setattr(executor, "_spawn_background", await _spy_spawn_factory([]))
    persistence = MagicMock()
    persistence.get_job.return_value = {"status": "running"}
    persistence.create_job.side_effect = lambda **kw: persistence.block()
    await _cancel_while_blocked(persistence, tmp_path)
    assert released == []
    assert persistence.update_job_status.call_args.kwargs["status"] == "failed"
    assert executor._job_identities == {}
    # MEDIUM 5: no watcher will ever run, so the prewritten shell_calls row is closed here
    assert persistence.finalize_call.call_args.args[0] == "t"
    assert persistence.finalize_call.call_args.kwargs["only_if_running"] is True


async def test_background_cancel_during_final_guard_abandons_and_never_releases(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scope_env.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    released: list[bool] = []
    scope_env.setattr(job_scope.Launch, "release", lambda self: released.append(True))
    scope_env.setattr(executor, "_spawn_background", await _spy_spawn_factory([]))
    persistence = MagicMock()
    persistence.get_job.return_value = {"status": "running"}
    scope_env.setattr(executor, "_release_guarded", lambda launch, guard: persistence.block())
    await _cancel_while_blocked(persistence, tmp_path)
    assert released == []
    assert persistence.update_job_status.call_args.kwargs["status"] == "failed"
    assert executor._job_identities == {}
    assert persistence.finalize_call.call_args.args[0] == "t"


async def test_background_cancel_during_release_never_opens_the_gate(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """P2: a worker already inside the release step (waiting for the barrier) must not write
    the terminator once the launch was cancelled, even though the cleanup waits for it."""
    scope_env.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    scope_env.setattr(job_scope.Launch, "spawned", lambda self: None)  # keep a reader alive
    writes: list[int] = []
    real_write = job_scope._write_all

    def spy_write(fd: int, data: bytes, timeout: float, **kw: Any) -> None:
        writes.append(len(data))
        real_write(fd, data, timeout, **kw)

    scope_env.setattr(job_scope, "_write_all", spy_write)
    entered = threading.Event()
    proceed = threading.Event()

    @contextlib.contextmanager
    def barrier() -> Iterator[None]:
        entered.set()  # the worker reached the barrier: prewrite is done
        proceed.wait(5)
        yield

    persistence = MagicMock()
    persistence.get_job.return_value = {"status": "running"}
    scope_env.setattr(executor, "_spawn_background", await _spy_spawn_factory([]))
    task = asyncio.create_task(
        executor.execute_background(
            command="echo hi",
            cwd=str(tmp_path),
            telemetry_id="t",
            agent_id="a",
            persistence=persistence,
            epoch_guard=executor.RevocationGuard(lambda: True, barrier),
        )
    )
    assert await asyncio.to_thread(entered.wait, 5)
    task.cancel()
    await asyncio.sleep(0.05)  # the cancellation is handled: the launch is cancelled
    proceed.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert len(writes) == 1  # the prewrite only: the 1-byte terminator was never written


async def test_shell_kill_of_a_reused_pid_signals_nothing(
    scope_env: pytest.MonkeyPatch,
) -> None:
    signalled: list[Any] = []
    scope_env.setattr(os, "killpg", lambda *a: signalled.append(a))
    scope_env.setattr(os, "kill", lambda *a: signalled.append(a))
    # this process began long after the start time recorded for the job that had the pid
    scope_env.setitem(
        executor._job_identities, "old", executor.JobIdentity(os.getpid(), 1, "sr-run-old.scope")
    )
    with pytest.raises(ProcessLookupError):
        await executor.kill_job_process("old", os.getpid(), 15)
    assert signalled == []


async def test_a_cancelled_kill_still_runs_the_queued_scope_cleanup(
    scope_env: pytest.MonkeyPatch,
) -> None:
    from concurrent.futures import ThreadPoolExecutor

    loop = asyncio.get_running_loop()
    pool = ThreadPoolExecutor(max_workers=1)
    loop.set_default_executor(pool)
    hold = threading.Event()
    done = threading.Event()
    scope_env.setattr(job_scope, "kill_scope", lambda unit: done.set())
    busy = loop.run_in_executor(None, hold.wait)  # the only worker is taken: the kill queues
    task = asyncio.create_task(executor._kill_scope_of("sr-run-x.scope"))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    hold.set()
    await busy
    assert await asyncio.to_thread(done.wait, 5)
    pool.shutdown()


def test_an_unexpected_probe_failure_falls_back_instead_of_aborting(
    scope_env: pytest.MonkeyPatch,
) -> None:
    def boom() -> job_scope._State:
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad cgroup path")

    scope_env.setattr(job_scope, "_detect", boom)
    assert job_scope.mode() == "fallback"


@pytest.mark.parametrize(
    ("sig", "ends"),
    [("SIGSTOP", False), ("SIGCONT", False), ("SIGTERM", True), ("SIGKILL", True)],
)
async def test_shell_kill_records_killed_only_for_ending_signals(
    scope_env: pytest.MonkeyPatch, sig: str, ends: bool
) -> None:
    import signal as signal_mod

    from shell_runner import server
    from shell_runner.models import ShellKillRequest

    job = {"status": "running", "kind": "process", "pid": 4242, "started_at": None}
    scope_env.setattr(server, "db", types.SimpleNamespace(get_job=lambda job_id: job))

    async def fake_kill(job_id: str, pid: int, signum: int, on_delivered: Any = None) -> bool:
        return False

    recorded: list[str] = []

    async def fake_record(job_id: str, expected: str) -> None:
        recorded.append(job_id)

    scope_env.setattr(executor, "kill_job_process", fake_kill)
    scope_env.setattr(server, "_record_killed", fake_record)
    resp = await server.shell_kill_route(ShellKillRequest(job_id="j", sig=sig))
    assert resp.killed is ends
    assert recorded == (["j"] if ends else [])
    assert executor.is_ending_signal(getattr(signal_mod, sig)) is ends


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


# ---- PR #271 round 8 ---------------------------------------------------------------------


def test_epoch_moved_before_the_barrier_reruns_the_precheck() -> None:
    """H1: a PATH-trust revocation committing between the precheck and the barrier leaves the
    script rule active, so only the moved epoch reveals it: the precheck is redone."""
    epoch = [0]
    prechecks: list[int] = []
    acted: list[bool] = []

    def precheck() -> bool:
        prechecks.append(epoch[0])
        if len(prechecks) == 1:
            epoch[0] += 1  # the revocation commits after the epoch was read, before the barrier
            return True  # (the lookup ran against the old, still trusted, state)
        return False  # a rerun sees the revoked directory

    guard = executor.RevocationGuard(lambda: True, _HeldFlag(), precheck, lambda: epoch[0])
    message = executor._final_check(guard, lambda: acted.append(True))
    assert message == executor.RULE_REVOKED_MESSAGE
    assert len(prechecks) == 2
    assert acted == []


def test_epoch_unchanged_runs_the_action_after_one_precheck() -> None:
    prechecks: list[bool] = []
    acted: list[bool] = []
    guard = executor.RevocationGuard(
        lambda: True, _HeldFlag(), lambda: prechecks.append(True) or True, lambda: 7
    )
    assert executor._final_check(guard, lambda: acted.append(True)) is None
    assert (len(prechecks), acted) == (1, [True])


def test_epoch_that_keeps_moving_fails_closed_after_bounded_retries() -> None:
    epoch = [0]
    prechecks: list[int] = []
    acted: list[bool] = []

    def precheck() -> bool:
        prechecks.append(1)
        epoch[0] += 1  # a revocation lands in every window
        return True

    guard = executor.RevocationGuard(lambda: True, _HeldFlag(), precheck, lambda: epoch[0])
    message = executor._final_check(guard, lambda: acted.append(True))
    assert message == executor.RULE_REVOKED_MESSAGE
    assert len(prechecks) == executor._FINAL_CHECK_ATTEMPTS
    assert acted == []


def test_the_server_guard_covers_a_path_trust_revocation_after_the_precheck(
    scope_env: pytest.MonkeyPatch,
) -> None:
    from shell_runner import server

    epoch = [1]
    lookups: list[int] = []

    def env_altering_reason(cmd: str) -> str | None:
        lookups.append(epoch[0])
        if len(lookups) == 1:
            epoch[0] += 1  # the trusted PATH dir is revoked right after this lookup
            return None
        return "PATH dir no longer trusted"

    stub = types.SimpleNamespace(
        revocation_barrier=_HeldFlag(),
        rule_still_active=lambda kind, rule_id: True,  # the script rule itself stays active
        rule_epoch=lambda: epoch[0],
    )
    scope_env.setattr(server, "db", stub)
    scope_env.setattr(server.script_pin, "env_altering_reason", env_altering_reason)
    rule = types.SimpleNamespace(kind="script", rule_id=1, epoch=1)
    guard = server._epoch_guard(types.SimpleNamespace(approval_rule=rule), "cmd")
    released: list[bool] = []
    scope_env.setattr(job_scope.Launch, "release", lambda self: released.append(True))
    launch = job_scope.plan(["/usr/bin/true"], "pathrev", {})
    try:
        assert executor._release_guarded(launch, guard) == executor.RULE_REVOKED_MESSAGE
    finally:
        launch.abandon()
    assert released == []
    assert len(lookups) == 2


def test_a_spawn_error_is_reported_as_such_not_as_a_guard_failure(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """LOW 6: nothing is spawned under the barrier any more, so a vanished cwd reaches the
    ordinary spawn-error path."""
    scope_env.setenv("SHELL_RUNNER_JOB_SCOPE", "0")

    def gone(argv: list[str], **kwargs: Any) -> None:
        raise FileNotFoundError(2, "No such file or directory", str(tmp_path))

    scope_env.setattr(subprocess, "Popen", gone)
    guard = executor.RevocationGuard(lambda: True, _HeldFlag())
    result = executor.execute(command="echo hi", cwd=str(tmp_path), epoch_guard=guard)
    assert result.exit_code == -2
    assert "No such file" in result.stderr
    assert executor.GUARD_ERROR_MESSAGE not in result.stderr


async def test_a_cancelled_group_termination_still_runs_the_queued_scope_cleanup(
    scope_env: pytest.MonkeyPatch,
) -> None:
    """M-b: _terminate_group_async shields its scope kill like _kill_scope_of does."""
    from concurrent.futures import ThreadPoolExecutor

    async def no_op(proc: Any) -> None:
        return None

    loop = asyncio.get_running_loop()
    pool = ThreadPoolExecutor(max_workers=1)
    loop.set_default_executor(pool)
    hold = threading.Event()
    done = threading.Event()
    scope_env.setattr(job_scope, "kill_scope", lambda unit: done.set())
    scope_env.setattr(executor, "_terminate_pgid_proc_async", no_op)
    busy = loop.run_in_executor(None, hold.wait)  # the only worker is taken: the kill queues
    task = asyncio.create_task(
        executor._terminate_group_async(types.SimpleNamespace(pid=4243), "sr-run-term.scope")
    )
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    hold.set()
    await busy
    assert await asyncio.to_thread(done.wait, 5)
    pool.shutdown()


@pytest.mark.parametrize("sig", ["SIGSTOP", "SIGCONT", "SIGTERM", "SIGKILL"])
async def test_shell_kill_of_a_vanished_process_records_nothing(
    scope_env: pytest.MonkeyPatch, sig: str
) -> None:
    """M-d / M4a: no signal was delivered to a process that is already gone, so nothing is
    recorded as a kill, an ending signal included (its watcher records how the job ended)."""
    from shell_runner import server
    from shell_runner.models import ShellKillRequest

    job = {"status": "running", "kind": "process", "pid": 4242}
    scope_env.setattr(server, "db", types.SimpleNamespace(get_job=lambda job_id: job))

    async def gone(job_id: str, pid: int, signum: int, on_delivered: Any = None) -> bool:
        raise ProcessLookupError(pid)

    recorded: list[str] = []

    async def fake_record(job_id: str, expected: str) -> None:
        recorded.append(job_id)

    scope_env.setattr(executor, "kill_job_process", gone)
    scope_env.setattr(server, "_record_killed", fake_record)
    resp = await server.shell_kill_route(ShellKillRequest(job_id="j", sig=sig))
    assert resp.killed is False
    assert "not delivered" in (resp.reason or "")
    assert recorded == []
    assert "j" not in executor._kill_requested


async def test_shell_kill_with_an_unverifiable_identity_records_nothing(
    scope_env: pytest.MonkeyPatch,
) -> None:
    from shell_runner import server
    from shell_runner.models import ShellKillRequest

    job = {"status": "running", "kind": "process", "pid": 4242}
    scope_env.setattr(server, "db", types.SimpleNamespace(get_job=lambda job_id: job))

    async def unreadable(job_id: str, pid: int, signum: int, on_delivered: Any = None) -> bool:
        raise executor.JobIdentityError("cannot verify")

    recorded: list[str] = []

    async def fake_record(job_id: str, expected: str) -> None:
        recorded.append(job_id)

    scope_env.setattr(executor, "kill_job_process", unreadable)
    scope_env.setattr(server, "_record_killed", fake_record)
    resp = await server.shell_kill_route(ShellKillRequest(job_id="j", sig="SIGKILL"))
    assert resp.killed is False
    assert "not verifiable" in (resp.reason or "")
    assert recorded == []


async def test_a_live_job_is_killed_through_its_recorded_identity(
    scope_env: pytest.MonkeyPatch,
) -> None:
    """MEDIUM 3: the identity is the boot-relative start tick recorded at spawn under the job
    id, independent of any wall-clock time."""
    proc = await asyncio.create_subprocess_exec("/bin/sleep", "30", start_new_session=True)
    try:
        executor._register_job("live-1", proc.pid, None)
        assert executor._job_identities["live-1"].ticks is not None
        await executor.kill_job_process("live-1", proc.pid, 9)
        assert await asyncio.wait_for(proc.wait(), 5) == -9
    finally:
        executor._forget_job("live-1")
        if proc.returncode is None:
            proc.kill()
            await proc.wait()


async def test_a_pid_with_other_start_ticks_is_reused_and_nothing_is_signalled(
    scope_env: pytest.MonkeyPatch,
) -> None:
    signalled: list[Any] = []
    scope_env.setattr(os, "killpg", lambda *a: signalled.append(a))
    scope_env.setattr(os, "kill", lambda *a: signalled.append(a))
    _identity(scope_env, "reused", os.getpid(), ticks=1)  # /proc says 7: not that process' start
    with pytest.raises(ProcessLookupError):
        await executor.kill_job_process("reused", os.getpid(), 15)
    assert signalled == []


async def test_an_unreadable_proc_is_not_a_confirmed_exit(scope_env: pytest.MonkeyPatch) -> None:
    signalled: list[Any] = []
    scope_env.setattr(os, "killpg", lambda *a: signalled.append(a))
    scope_env.setattr(os, "kill", lambda *a: signalled.append(a))
    _identity(scope_env, "unreadable", 4244, ticks=5)

    def denied(pid: int) -> int:
        raise PermissionError(13, "Permission denied")

    scope_env.setattr(executor, "_proc_start_ticks", denied)
    with pytest.raises(executor.JobIdentityError):
        await executor.kill_job_process("unreadable", 4244, 15)
    assert signalled == []


async def test_a_malformed_proc_stat_refuses_to_signal(scope_env: pytest.MonkeyPatch) -> None:
    """H3a: a /proc line that cannot be parsed falls through to nothing, never to a signal."""
    signalled: list[Any] = []
    scope_env.setattr(os, "killpg", lambda *a: signalled.append(a))
    scope_env.setattr(os, "kill", lambda *a: signalled.append(a))
    _identity(scope_env, "malformed", 4245, ticks=5)

    def malformed(pid: int) -> int:
        raise ValueError("invalid literal for int()")

    scope_env.setattr(executor, "_proc_start_ticks", malformed)
    with pytest.raises(executor.JobIdentityError):
        await executor.kill_job_process("malformed", 4245, 9)
    assert signalled == []


async def test_a_job_without_recorded_ticks_is_never_signalled(
    scope_env: pytest.MonkeyPatch,
) -> None:
    """H3a / M3: no saved start ticks (the wall-clock fallback is gone): unverifiable, even
    though /proc could be read now and the job has a scope."""
    signalled: list[Any] = []
    scope_env.setattr(os, "killpg", lambda *a: signalled.append(a))
    scope_env.setattr(os, "kill", lambda *a: signalled.append(a))
    _identity(scope_env, "noticks", os.getpid(), ticks=None)
    with pytest.raises(executor.JobIdentityError):
        await executor.kill_job_process("noticks", os.getpid(), 15)
    assert signalled == []


async def test_a_job_with_no_identity_is_never_signalled(scope_env: pytest.MonkeyPatch) -> None:
    signalled: list[Any] = []
    scope_env.setattr(os, "killpg", lambda *a: signalled.append(a))
    with pytest.raises(executor.JobIdentityError):
        await executor.kill_job_process("unknown-job", os.getpid(), 15)
    assert signalled == []


async def test_a_stale_job_cannot_borrow_the_identity_of_a_newer_job_with_its_pid(
    scope_env: pytest.MonkeyPatch,
) -> None:
    """H2a: identities are keyed by job id. Job B now owns the pid; the stale running row of
    job A (same pid) finds no identity of its own, and B's scope is not killed either."""
    signalled: list[Any] = []
    killed: list[str] = []
    scope_env.setattr(os, "killpg", lambda *a: signalled.append(a))
    scope_env.setattr(job_scope, "kill_scope", killed.append)
    _identity(scope_env, "job-b", 4246)
    with pytest.raises(executor.JobIdentityError):
        await executor.kill_job_process("job-a", 4246, 9)
    with pytest.raises(executor.JobIdentityError):  # even B's own id with another pid
        await executor.kill_job_process("job-b", 4247, 9)
    assert signalled == []
    assert killed == []


def test_a_vanished_leader_is_not_a_reused_pid() -> None:
    ident = executor.JobIdentity(2**22 + 7, 5, None)
    assert executor._same_process(ident)  # no /proc entry: the group decides


async def test_the_escalation_re_verifies_the_job_before_the_sigkill(
    scope_env: pytest.MonkeyPatch,
) -> None:
    """M3a: the SIGKILL after the grace period is preceded by a fresh identity check; a group
    number that now belongs to someone else is not killed."""
    killed: list[int] = []
    scope_env.setattr(executor, "_group_alive", lambda pgid: True)
    scope_env.setattr(executor, "_sigkill_group", lambda pgid, **kw: killed.append(pgid))
    assert not await executor._wait_group_gone_async(
        4250, time.monotonic() - 1, still_job=lambda: False
    )
    assert killed == []
    assert await executor._wait_group_gone_async(4250, time.monotonic() - 1, still_job=lambda: True)
    assert killed == [4250]


async def test_only_an_ending_delivery_marks_the_kill_and_it_survives_a_concurrent_request(
    scope_env: pytest.MonkeyPatch,
) -> None:
    """M4a: attribution is counted per request: a second request finishing (SIGCONT or a
    second kill) does not clear the first one's marker before its watcher settled."""
    executor.mark_kill_requested("j-count")
    executor.mark_kill_requested("j-count")
    executor.clear_kill_requested("j-count")
    assert "j-count" in executor._kill_requested
    executor.clear_kill_requested("j-count")
    assert "j-count" not in executor._kill_requested


@pytest.mark.parametrize("sig", ["SIGCONT", "SIGUSR1"])
async def test_a_delivered_non_ending_signal_marks_no_kill(
    scope_env: pytest.MonkeyPatch, sig: str
) -> None:
    """L2 / M4a: SIGCONT or SIGUSR1 marks nothing: if the signal still ends the process its
    watcher records the natural outcome, and the reply says delivered, not killed."""
    from shell_runner import server
    from shell_runner.models import ShellKillRequest

    job = {"status": "running", "kind": "process", "pid": 4242}
    scope_env.setattr(server, "db", types.SimpleNamespace(get_job=lambda job_id: job))
    seen_marks: list[bool] = []

    async def deliver(job_id: str, pid: int, signum: int, on_delivered: Any = None) -> bool:
        assert on_delivered is not None
        on_delivered()
        seen_marks.append("j-l2" in executor._kill_requested)
        return False

    recorded: list[str] = []

    async def fake_record(job_id: str, expected: str) -> None:
        recorded.append(job_id)

    scope_env.setattr(executor, "kill_job_process", deliver)
    scope_env.setattr(server, "_record_killed", fake_record)
    resp = await server.shell_kill_route(ShellKillRequest(job_id="j-l2", sig=sig))
    assert resp.killed is False
    assert "delivered" in (resp.reason or "")
    assert seen_marks == [False]
    assert recorded == []


async def test_an_ending_signal_is_marked_only_once_delivered(
    scope_env: pytest.MonkeyPatch,
) -> None:
    from shell_runner import server
    from shell_runner.models import ShellKillRequest

    job = {"status": "running", "kind": "process", "pid": 4242}
    scope_env.setattr(server, "db", types.SimpleNamespace(get_job=lambda job_id: job))
    marks: list[bool] = []

    async def deliver(job_id: str, pid: int, signum: int, on_delivered: Any = None) -> bool:
        marks.append("j-m4" in executor._kill_requested)  # before the delivery: not marked
        on_delivered()
        marks.append("j-m4" in executor._kill_requested)
        return False

    async def fake_record(job_id: str, expected: str) -> None:
        marks.append("j-m4" in executor._kill_requested)  # still attributed while recording

    scope_env.setattr(executor, "kill_job_process", deliver)
    scope_env.setattr(server, "_record_killed", fake_record)
    resp = await server.shell_kill_route(ShellKillRequest(job_id="j-m4", sig="SIGKILL"))
    assert resp.killed is True
    assert marks == [False, True, True]
    assert "j-m4" not in executor._kill_requested


@pytest.mark.skipif(not hasattr(os, "pidfd_open"), reason="no pidfd support")
async def test_the_pidfd_probe_detects_a_reaped_leader_before_the_signal(
    scope_env: pytest.MonkeyPatch,
) -> None:
    proc = await asyncio.create_subprocess_exec("/bin/sleep", "30", start_new_session=True)
    fd = executor._pidfd_open(proc.pid)
    assert fd is not None
    try:
        assert not executor._pidfd_reaped(fd)
        proc.kill()
        await proc.wait()  # reaped: the pid number is free for reuse
        assert executor._pidfd_reaped(fd)
    finally:
        os.close(fd)
    assert not executor._pidfd_reaped(None)
    signalled: list[Any] = []
    scope_env.setattr(os, "killpg", lambda *a: signalled.append(a))
    scope_env.setattr(executor, "_pidfd_reaped", lambda pidfd: True)
    _identity(scope_env, "pf", os.getpid())
    with pytest.raises(ProcessLookupError):
        await executor.kill_job_process("pf", os.getpid(), 15)  # it has a pidfd, probe: reaped
    assert signalled == []


# ---- PR #271 round 9 ------------------------------------------------------------------------


def _drain_payload_pipe(launch: job_scope.Launch) -> bytes:
    """What reached the gate's payload pipe so far (the child's read end is still ours here)."""
    fd = launch.pass_fds[1]
    os.set_blocking(fd, False)
    try:
        return os.read(fd, 1 << 20)
    except BlockingIOError:
        return b""


def test_cancel_waits_for_a_release_in_progress_and_says_it_happened(
    scope_env: pytest.MonkeyPatch,
) -> None:
    """P2: cancel() and the release's flag check plus write are one step. A cancel that arrives
    while the release is between the check and the write waits for it and reports it."""
    launch = job_scope.plan(["/usr/bin/true"], "p2a", {})
    entered = threading.Event()
    proceed = threading.Event()
    real_write = job_scope._write_all

    def slow_write(fd: int, data: bytes, timeout: float, **kw: Any) -> None:
        entered.set()  # the release passed its "not cancelled?" check
        proceed.wait(5)
        real_write(fd, data, timeout, **kw)

    scope_env.setattr(job_scope, "_write_all", slow_write)
    result: list[bool] = []
    worker = threading.Thread(target=launch.release)
    worker.start()
    try:
        assert entered.wait(5)
        canceller = threading.Thread(target=lambda: result.append(launch.cancel()))
        canceller.start()
        canceller.join(0.2)
        assert canceller.is_alive()  # cancel() cannot return before the write decision is final
        proceed.set()
        worker.join(5)
        canceller.join(5)
        assert result == [True]  # the payload was handed over: the caller must kill it
        assert _drain_payload_pipe(launch).endswith(b"\0")
    finally:
        proceed.set()
        launch.abandon()


def test_a_cancel_before_the_release_writes_nothing_and_reports_it(
    scope_env: pytest.MonkeyPatch,
) -> None:
    launch = job_scope.plan(["/usr/bin/true"], "p2b", {})
    try:
        launch.prewrite()
        sent = _drain_payload_pipe(launch)
        assert launch.cancel() is False  # nothing released yet
        launch.release()  # a worker that was already queued behind the barrier
        assert _drain_payload_pipe(launch) == b""  # the terminator never reached the gate
        assert sent
        assert not sent.endswith(b"\0")
    finally:
        launch.abandon()


def test_a_shared_gate_outlives_an_abandoned_launch(scope_env: pytest.MonkeyPatch) -> None:
    """The unscoped retry after a vanished systemd-run plans a second launch on the same gate:
    abandoning the first must not cancel it."""
    gate = job_scope.ReleaseGate()
    first = job_scope.plan(["/usr/bin/true"], "g1", {}, gate)
    first.abandon()
    second = job_scope.plan(["/usr/bin/true"], "g2", {}, gate)
    try:
        second.release()
        assert gate.released
        assert _drain_payload_pipe(second).endswith(b"\0")
    finally:
        second.abandon()


async def test_a_cancelled_inline_request_cancels_the_launch_in_the_worker_thread(
    scope_env: pytest.MonkeyPatch,
) -> None:
    """M2: the worker thread is not interrupted by the cancellation, but the launch it holds is
    cancelled (through the shared gate), so it can no longer release the payload."""
    from shell_runner import server

    scope_env.setenv("SHELL_RUNNER_INLINE_BUDGET_S", "0")
    entered = threading.Event()
    proceed = threading.Event()
    seen: list[bytes] = []

    def fake_execute(*, command: str, cwd: str, timeout_s: int, cancel: Any, **_: Any) -> str:
        launch = job_scope.plan(["/usr/bin/true"], "m2", {}, cancel)
        try:
            launch.prewrite()
            entered.set()
            proceed.wait(5)
            launch.release()  # what _release_guarded does after its check
            seen.append(_drain_payload_pipe(launch))
        finally:
            launch.abandon()
        return "done"

    scope_env.setattr(server, "execute", fake_execute)
    req = types.SimpleNamespace(command="x", cwd="/tmp", timeout_s=5)
    task = asyncio.create_task(server._run_with_inline_budget(req=req, telemetry_id="t"))
    assert await asyncio.to_thread(entered.wait, 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    proceed.set()
    for _ in range(200):
        if seen:
            break
        await asyncio.sleep(0.01)
    assert seen
    assert not seen[0].endswith(b"\0")  # the prewritten part only: no terminator after cancel


def _revocation_stub(*, active: bool, epoch: int = 3) -> types.SimpleNamespace:
    return types.SimpleNamespace(
        revocation_barrier=_HeldFlag(),
        rule_still_active=lambda kind, rule_id: active,
        rule_epoch=lambda: epoch,
        script_approval_of_prompt=lambda prompt_id: {"id": 9, "script_paths": "{}"},
    )


async def test_a_consumed_approve_script_grant_carries_its_rule_into_the_release_guard(
    scope_env: pytest.MonkeyPatch,
) -> None:
    """H1a: the first run of an approve_script grant is guarded by the rule that grant created,
    checked under the barrier at the release like a reusable rule."""
    from shell_runner import server

    scope_env.setattr(server, "db", _revocation_stub(active=True))
    scope_env.setattr(server.script_pin, "env_altering_reason", lambda cmd: None)
    grant = await server._grant_rule_of({"id": "p1", "normalized_template": "bash ./x.sh"})
    assert grant is not None
    assert (grant.kind, grant.rule_id, grant.epoch) == ("script", 9, 3)
    ctx = types.SimpleNamespace(approval_rule=None, grant_rule=grant)
    guard = server._epoch_guard(ctx, "bash ./x.sh")
    assert isinstance(guard, executor.RevocationGuard)  # not None: the release is serialized
    scope_env.setattr(server, "db", _revocation_stub(active=False))  # revoked after the match
    released: list[bool] = []
    scope_env.setattr(job_scope.Launch, "release", lambda self: released.append(True))
    launch = job_scope.plan(["/usr/bin/true"], "h1a", {})
    try:
        assert executor._release_guarded(launch, guard) == executor.RULE_REVOKED_MESSAGE
    finally:
        launch.abandon()
    assert released == []


async def test_an_approve_once_grant_has_no_rule_and_no_guard(
    scope_env: pytest.MonkeyPatch,
) -> None:
    from shell_runner import server

    stub = _revocation_stub(active=True)
    stub.script_approval_of_prompt = lambda prompt_id: None  # type: ignore[assignment]
    scope_env.setattr(server, "db", stub)
    assert await server._grant_rule_of({"id": "p2", "normalized_template": "t"}) is None
    ctx = types.SimpleNamespace(approval_rule=None, grant_rule=None)
    assert server._epoch_guard(ctx, "cmd") is None


def test_the_locked_checks_run_on_the_barriers_own_connection(
    scope_env: pytest.MonkeyPatch, rule_db: Persistence
) -> None:
    """L1: no fresh SQLite connection (and PRAGMA round) is opened while the barrier holds the
    write lock: the epoch and active-rule checks use the connection that holds it."""
    with rule_db.revocation_barrier():  # warm the shared write connection
        pass
    connects: list[Any] = []
    real_connect = sqlite3.connect
    scope_env.setattr(
        sqlite3, "connect", lambda *a, **k: connects.append(a) or real_connect(*a, **k)
    )
    seen = rule_db.rule_epoch()
    connects.clear()
    guard = executor.RevocationGuard(
        lambda conn=None: (
            rule_db.rule_still_active("verb", 1, conn) or rule_db.rule_epoch(conn) == seen
        ),
        rule_db.revocation_barrier,
        None,
        rule_db.rule_epoch,
    )
    assert executor._locked_check(guard, None, seen) is None
    assert connects == []


async def test_a_cancel_before_the_spawn_closes_the_audit_row(
    scope_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """M1 / M5: cancelled during the pre-spawn re-check, nothing is watching: the pre-written
    shell_calls row is finalized by execute_background itself."""
    scope_env.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    entered = threading.Event()
    proceed = threading.Event()

    def blocking_guard() -> bool:
        entered.set()
        proceed.wait(5)
        return True

    persistence = MagicMock()
    task = asyncio.create_task(
        executor.execute_background(
            command="echo hi",
            cwd=str(tmp_path),
            telemetry_id="t-pre",
            agent_id="a",
            persistence=persistence,
            pin_guard=blocking_guard,
        )
    )
    assert await asyncio.to_thread(entered.wait, 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    proceed.set()
    call = persistence.finalize_call
    assert call.call_args.args[0] == "t-pre"
    assert call.call_args.kwargs["decision"] == "failed"
    assert call.call_args.kwargs["only_if_running"] is True
    persistence.create_job.assert_not_called()


async def test_the_audit_row_is_closed_only_after_its_pending_insert_landed(
    scope_env: pytest.MonkeyPatch, rule_db: Persistence
) -> None:
    """M1: a cancellation during the audit insert leaves the insert in flight; the cleanup
    waits for it, otherwise the late insert would leave the row running for good."""
    from shell_runner import server

    scope_env.setattr(server, "db", rule_db)

    async def slow_insert() -> None:
        await asyncio.sleep(0.1)
        await asyncio.to_thread(
            rule_db.record_call,
            call_id="t-ins",
            agent_id="a",
            cwd="/tmp",
            raw_cmd="x",
            normalized_template="x",
            command_tier=1,
            final_tier=1,
            decision="running",
            matched_rule_pattern=None,
            matched_rule_category=None,
            exit_code=None,
            stdout_bytes=0,
            stderr_bytes=0,
            duration_ms=0,
            decision_path=["background"],
            normalizer_warnings=[],
        )

    pending = asyncio.ensure_future(slow_insert())
    await server._close_unstarted_row(pending, "t-ins", time.monotonic(), None)
    with rule_db._write_conn() as conn:
        row = conn.execute("SELECT decision FROM shell_calls WHERE id = ?", ("t-ins",)).fetchone()
    assert row["decision"] == "failed"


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
