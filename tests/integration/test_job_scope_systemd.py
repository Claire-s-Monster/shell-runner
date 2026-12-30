"""Real-systemd test for the inline job scope (#270).

Needs a reachable user manager. Deselected by default; run it with:
pixi run -e dev pytest tests/integration/test_job_scope_systemd.py -v -m systemd
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from shell_runner import job_scope

pytestmark = [pytest.mark.systemd, pytest.mark.job_scope]


@pytest.fixture
def scope_on(monkeypatch: pytest.MonkeyPatch) -> None:
    if shutil.which("systemd-run") is None:
        pytest.skip("systemd-run not available")
    probe = subprocess.run(  # noqa: S603
        ["systemctl", "--user", "is-system-running"],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode not in (0, 1):
        pytest.skip(f"no reachable systemd user manager: {probe.stderr.strip()}")
    monkeypatch.delenv("SHELL_RUNNER_JOB_SCOPE", raising=False)
    monkeypatch.delenv("SHELL_RUNNER_JOB_SLICE", raising=False)
    job_scope.reset_for_tests()
    if job_scope.mode() != "on":
        pytest.skip("job scope unavailable (no user bus)")


def test_job_lands_in_jobs_slice_keeps_stdout_and_fds(scope_on: None, tmp_path: Path) -> None:
    r, w = os.pipe()
    os.set_inheritable(w, True)
    try:
        child = (
            "import os,sys; sys.stdout.write(open('/proc/self/cgroup').read()); "
            f"os.write({w}, b'via-fd'); print('done')"
        )
        argv = job_scope.wrap_argv([sys.executable, "-I", "-c", child])
        proc = subprocess.run(  # noqa: S603
            argv,
            capture_output=True,
            text=True,
            cwd=tmp_path,
            pass_fds=(w,),
            start_new_session=True,
            check=False,
        )
        os.close(w)
        w = -1
        via_fd = os.read(r, 100)
    finally:
        os.close(r)
        if w != -1:
            os.close(w)
    assert proc.returncode == 0, proc.stderr
    assert "/sr.slice/sr-jobs.slice/" in proc.stdout
    assert "done" in proc.stdout
    assert via_fd == b"via-fd"
