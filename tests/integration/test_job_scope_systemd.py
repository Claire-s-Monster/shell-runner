"""Real-systemd tests for the job scope (#270).

Need a reachable user manager. Deselected by default; run them with:
pixi run -e dev pytest tests/integration/test_job_scope_systemd.py -v -m systemd
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest

from shell_runner import executor, job_scope

pytestmark = [pytest.mark.systemd, pytest.mark.job_scope]

CALL_TIMEOUT_S = 15
HEALTHY_STATES = {"running", "degraded"}


def _systemctl(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["systemctl", "--user", *args],  # noqa: S607
        capture_output=True,
        text=True,
        timeout=CALL_TIMEOUT_S,
        check=False,
    )


@pytest.fixture
def scope_on(monkeypatch: pytest.MonkeyPatch) -> None:
    if shutil.which("systemd-run") is None:
        pytest.skip("systemd-run not available")
    try:
        state = _systemctl("is-system-running").stdout.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f"no reachable systemd user manager: {exc}")
    if state not in HEALTHY_STATES:
        pytest.skip(f"systemd user manager is {state!r}, not running or degraded")
    monkeypatch.delenv("SHELL_RUNNER_JOB_SCOPE", raising=False)
    monkeypatch.delenv("SHELL_RUNNER_JOB_SLICE", raising=False)
    job_scope.reset_for_tests()
    if job_scope.mode() != "on":
        pytest.skip("job scope unavailable (no trusted systemd-run or probe scope failed)")


@pytest.fixture
def fake_server_unit(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    """A real transient user service the scopes can be bound to."""
    unit = f"sr-it-server-{uuid.uuid4().hex[:8]}.service"
    started = subprocess.run(  # noqa: S603
        ["systemd-run", "--user", f"--unit={unit}", "--quiet", "sleep", "300"],  # noqa: S607
        capture_output=True,
        timeout=CALL_TIMEOUT_S,
        check=False,
    )
    if started.returncode != 0:
        pytest.skip(f"cannot start a transient service: {started.stderr!r}")
    monkeypatch.setenv("SHELL_RUNNER_SERVER_UNIT", unit)
    job_scope.reset_for_tests()
    try:
        yield unit
    finally:
        _systemctl("stop", unit)


def _run_launch(
    launch: job_scope.Launch, cwd: Path, extra_fds: tuple[int, ...] = ()
) -> tuple[int | None, str, str]:
    proc = subprocess.Popen(  # noqa: S603
        launch.argv,
        env=launch.env,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        pass_fds=(*launch.pass_fds, *extra_fds),
        start_new_session=True,
    )
    try:
        launch.spawned()
        assert launch.unit is not None
        deadline = time.monotonic() + job_scope.SCOPE_START_TIMEOUT_S
        while not job_scope.scope_registered(proc.pid, launch.unit):
            assert time.monotonic() < deadline, "scope was not registered"
            time.sleep(0.01)
        launch.release()
        out, err = proc.communicate(timeout=CALL_TIMEOUT_S)
    finally:
        launch.abandon()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=CALL_TIMEOUT_S)
    return proc.returncode, out, err


def test_job_lands_in_jobs_slice_keeps_stdout_and_fds(scope_on: None, tmp_path: Path) -> None:
    r, w = os.pipe()
    os.set_inheritable(w, True)
    try:
        child = (
            "import os,sys; sys.stdout.write(open('/proc/self/cgroup').read()); "
            f"os.write({w}, b'via-fd'); print('done')"
        )
        launch = job_scope.plan([sys.executable, "-I", "-c", child], uuid.uuid4().hex, {})
        code, out, err = _run_launch(launch, tmp_path, (w,))
        os.close(w)
        w = -1
        via_fd = os.read(r, 100)
    finally:
        os.close(r)
        if w != -1:
            os.close(w)
    assert code == 0, err
    assert "/sr.slice/sr-jobs.slice/" in out
    assert "done" in out
    assert via_fd == b"via-fd"


def test_payload_reaches_the_job_unexpanded(scope_on: None, tmp_path: Path) -> None:
    tricky = "$HOME ${PATH} %n %u `id` $$"
    launch = job_scope.plan(["/usr/bin/printf", "%s", tricky], uuid.uuid4().hex, {})
    assert not any(c in a for a in launch.argv for c in "$%`")
    code, out, err = _run_launch(launch, tmp_path)
    assert code == 0, err
    assert out == tricky


def test_timeout_kills_setsid_descendant_and_call_returns(scope_on: None, tmp_path: Path) -> None:
    t0 = time.monotonic()
    result = executor.execute(
        command="setsid sleep 300 & sleep 300",
        cwd=str(tmp_path),
        timeout_s=2,
    )
    elapsed = time.monotonic() - t0
    assert result.timed_out
    assert elapsed < 30  # grace + bounded scope kill + bounded drain, not the 300 s sleeps
    time.sleep(0.5)
    left = _systemctl("list-units", "--no-legend", "--plain", "sr-run-*.scope").stdout
    assert left.strip() == ""


def test_scope_is_bound_to_the_server_unit(
    scope_on: None, fake_server_unit: str, tmp_path: Path
) -> None:
    assert job_scope.mode() == "on"
    ident = uuid.uuid4().hex
    launch = job_scope.plan(["/bin/sleep", "30"], ident, {"PATH": "/usr/bin:/bin"})
    assert launch.unit is not None
    proc = subprocess.Popen(  # noqa: S603
        launch.argv,
        env=launch.env,
        cwd=tmp_path,
        pass_fds=launch.pass_fds,
        start_new_session=True,
    )
    try:
        launch.spawned()
        deadline = time.monotonic() + job_scope.SCOPE_START_TIMEOUT_S
        while not job_scope.scope_registered(proc.pid, launch.unit):
            assert time.monotonic() < deadline, "scope was not registered"
            time.sleep(0.05)
        launch.release()
        props = _systemctl("show", launch.unit, "-p", "BindsTo", "-p", "After")
        assert fake_server_unit in props.stdout, props.stdout
        assert props.stdout.count(fake_server_unit) >= 2  # BindsTo= and After=
    finally:
        launch.abandon()
        job_scope.kill_scope(launch.unit)
        proc.wait(timeout=CALL_TIMEOUT_S)
