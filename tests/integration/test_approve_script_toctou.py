"""approve_script: a pinned file swapped or rewritten after it was hashed must not run.

PR #154 internal review, finding 5: the pin hashed the file by path and bash reopened the
path afterwards (and reads scripts as it goes), so a swap or in-place rewrite ran unapproved
bytes. The pin now records (dev, ino, size, mtime_ns, ctime_ns) of the very descriptor it
hashed; the executor re-checks them just before the spawn (never spawned), right after it
(killed) and when the command exits (result failed). Real execution through the TestClient.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from shell_runner import executor, script_pin
from shell_runner.persistence import Persistence
from shell_runner.server import _DispatchContext, _pin_guard, app

AGENT = "focused-code-modifier"
CHANGED = executor.PIN_CHANGED_EXIT


@pytest.fixture(autouse=True)
def _fresh_db_per_test(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shell_runner.server.db", Persistence(db_path=tmp_path / "t.sqlite3"))
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "")


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def _run(client: TestClient, cwd: Path, timeout_s: int = 10) -> dict:
    resp = client.post(
        "/execute",
        json={
            "command": "bash ./job.sh",
            "cwd": str(cwd),
            "agent_id": AGENT,
            "timeout_s": timeout_s,
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _approve_script(client: TestClient, cwd: Path) -> None:
    prompt = _run(client, cwd)
    assert prompt["decision"] == "prompt_required"
    resp = client.post(
        "/approve_pending",
        json={
            "prompt_id": prompt["prompt"]["id"],
            "decision": "approve_script",
            "approver_agent_id": "primary",
        },
    )
    assert resp.status_code == 200, resp.text


@pytest.fixture
def approved(client: TestClient, tmp_path: Path) -> Path:
    """job.sh approved with approve_script; the one-run approval is already spent."""
    script = tmp_path / "job.sh"
    script.write_text("echo original\n")
    _approve_script(client, tmp_path)
    assert _run(client, tmp_path)["stdout"].strip() == "original"  # consumes the one-run grant
    return script


def _swap_at_spawn(monkeypatch: pytest.MonkeyPatch, action: Any) -> list[int]:
    """Run `action` once, from inside the executor, after the approval check passed and
    before the pre-spawn guard (the window the approval check cannot see)."""
    fired: list[int] = []
    real = executor._build_env

    def hooked(passthrough: Any) -> Any:
        if sys._getframe(1).f_code.co_name in ("execute", "execute_background") and not fired:
            fired.append(1)
            action()
        return real(passthrough)

    monkeypatch.setattr(executor, "_build_env", hooked)
    return fired


def _replace(script: Path, text: str) -> None:
    """Swap the file for a new inode, the way an editor or `mv` would."""
    tmp = script.with_name("job.sh.new")
    tmp.write_text(text)
    os.replace(tmp, script)


@pytest.mark.parametrize("timeout_s", [10, 30], ids=["inline", "background"])
def test_a_swap_after_the_check_never_runs(
    client: TestClient,
    approved: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    timeout_s: int,
) -> None:
    marker = tmp_path / "ran-swapped"
    fired = _swap_at_spawn(monkeypatch, lambda: _replace(approved, f"touch {marker}\n"))

    result = _run(client, tmp_path, timeout_s)  # the persistent rule covers it: no prompt
    assert fired
    assert result["exit_code"] == CHANGED, result
    assert "pinned script changed" in result["stderr"]
    assert not marker.exists(), "the swapped bytes ran without a prompt"


def test_an_in_place_rewrite_after_the_check_never_runs(
    client: TestClient, approved: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = tmp_path / "ran-rewritten"
    original = approved.stat()

    def rewrite_in_place() -> None:
        approved.write_text(f"touch {marker}\n")
        os.utime(approved, ns=(original.st_atime_ns, original.st_mtime_ns))  # hide mtime

    _swap_at_spawn(monkeypatch, rewrite_in_place)
    result = _run(client, tmp_path)
    assert result["exit_code"] == CHANGED, result
    assert not marker.exists()


def test_a_swap_right_after_the_spawn_kills_the_run(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = tmp_path / "job.sh"
    script.write_text("if [ -e slow ]; then sleep 8; fi\n")
    _approve_script(client, tmp_path)
    assert _run(client, tmp_path)["decision"] == "executed"  # spends the one-run grant
    (tmp_path / "slow").write_text("")
    real_popen = executor.subprocess.Popen

    def popen_then_swap(*args: Any, **kwargs: Any) -> Any:
        proc = real_popen(*args, **kwargs)
        _replace(script, "echo swapped\n")
        return proc

    monkeypatch.setattr(executor.subprocess, "Popen", popen_then_swap)
    started = time.monotonic()
    result = _run(client, tmp_path)
    assert time.monotonic() - started < 6, "the sleeping child was not killed"
    assert result["exit_code"] == CHANGED, result


def test_a_rewrite_while_it_runs_fails_the_result(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = tmp_path / "job.sh"
    script.write_text("sleep 1; echo done\n")
    _approve_script(client, tmp_path)
    assert _run(client, tmp_path)["decision"] == "executed"
    real_popen = executor.subprocess.Popen

    def popen_then_rewrite_later(*args: Any, **kwargs: Any) -> Any:
        proc = real_popen(*args, **kwargs)
        threading.Timer(0.3, lambda: _replace(script, "echo done\n")).start()
        return proc

    monkeypatch.setattr(executor.subprocess, "Popen", popen_then_rewrite_later)
    result = _run(client, tmp_path)
    assert result["exit_code"] == CHANGED, result
    assert "pinned script changed" in result["stderr"]


def test_an_untouched_script_still_runs(client: TestClient, approved: Path, tmp_path: Path) -> None:
    result = _run(client, tmp_path)
    assert (result["decision"], result["exit_code"]) == ("executed", 0)
    assert result["stdout"].strip() == "original"


# --- the stat record and the writable-by-others refusal ----------------------------------


def _pin(tmp_path: Path) -> script_pin.ScriptPin:
    pin = script_pin.approval_pin("bash ./job.sh", str(tmp_path))
    assert pin is not None
    assert script_pin.approval_pin_usable(pin)
    return pin


def test_the_pin_records_the_hashed_descriptors_stat(tmp_path: Path) -> None:
    script = tmp_path / "job.sh"
    script.write_text("echo hi\n")
    pin = _pin(tmp_path)
    st = script.stat()
    assert pin.stats[str(script.resolve())] == (
        st.st_dev,
        st.st_ino,
        st.st_size,
        st.st_mtime_ns,
        st.st_ctime_ns,
    )
    assert script_pin.pin_stats_unchanged(pin.stats)


def test_stats_detect_swap_rewrite_and_a_created_candidate(tmp_path: Path) -> None:
    script = tmp_path / "job.sh"
    script.write_text("echo hi\n")
    # Kernel timestamps tick coarsely: a rewrite in the same tick is invisible. Wait until the
    # clock is provably past the file's ctime by a full margin instead of a fixed sleep.
    created = script.stat().st_ctime_ns
    deadline = time.monotonic() + 5
    while time.time_ns() - created < 50_000_000 and time.monotonic() < deadline:
        time.sleep(0.01)
    pin = _pin(tmp_path)

    st = script.stat()
    script.write_text("echo ho\n")  # same size
    os.utime(script, ns=(st.st_atime_ns, st.st_mtime_ns))  # mtime restored; ctime cannot be
    assert not script_pin.pin_stats_unchanged(pin.stats)

    fresh = _pin(tmp_path)
    _replace(script, "echo hi\n")  # same bytes, new inode
    assert not script_pin.pin_stats_unchanged(fresh.stats)

    absent = {str(tmp_path / "later.sh"): None}
    assert script_pin.pin_stats_unchanged(absent)
    (tmp_path / "later.sh").write_text("x\n")
    assert not script_pin.pin_stats_unchanged(absent)
    assert not script_pin.pin_stats_unchanged({})  # nothing pinned is never "unchanged"


def test_guard_detects_a_same_size_swap_with_identical_stats(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = tmp_path / "job.sh"
    script.write_text("echo hi\n")
    pin = _pin(tmp_path)
    script.write_text("echo ho\n")  # same size, content differs
    # Force the stat tuple to look untouched (a rewrite inside one timestamp tick).
    monkeypatch.setattr(script_pin, "pin_stats_unchanged", lambda _stats: True)
    assert script_pin.pin_stats_unchanged(pin.stats)
    assert not script_pin.pin_content_unchanged(pin.stats, pin.paths)
    ctx = _DispatchContext(
        template="t",
        command_tier=0,
        final_tier=0,
        matched_rule_pattern=None,
        matched_rule_category=None,
        decision_path=[],
        normalizer_warnings=[],
        protected_path_match=None,
        flagged=0,
        script_stats=pin.stats,
        script_paths=pin.paths,
    )
    guard = _pin_guard(ctx)
    assert guard is not None
    assert guard() is False


def test_guard_passes_an_unchanged_file(tmp_path: Path) -> None:
    (tmp_path / "job.sh").write_text("echo hi\n")
    pin = _pin(tmp_path)
    assert script_pin.pin_content_unchanged(pin.stats, pin.paths)
    assert not script_pin.pin_content_unchanged(pin.stats, {})  # nothing pinned: never unchanged
    assert not script_pin.pin_content_unchanged({}, pin.paths)
    ctx = _DispatchContext(
        template="t",
        command_tier=0,
        final_tier=0,
        matched_rule_pattern=None,
        matched_rule_category=None,
        decision_path=[],
        normalizer_warnings=[],
        protected_path_match=None,
        flagged=0,
        script_stats=pin.stats,
        script_paths=pin.paths,
    )
    guard = _pin_guard(ctx)
    assert guard is not None
    assert guard() is True


def test_a_world_writable_script_or_directory_is_not_approvable(tmp_path: Path) -> None:
    script = tmp_path / "job.sh"
    script.write_text("echo hi\n")
    script.chmod(0o666)
    pin = script_pin.approval_pin("bash ./job.sh", str(tmp_path))
    assert pin is not None
    assert not script_pin.approval_pin_usable(pin)

    script.chmod(0o644)
    shared = tmp_path / "shared"
    shared.mkdir()
    (shared / "job.sh").write_text("echo hi\n")
    shared.chmod(0o777)
    pin = script_pin.approval_pin("bash ./job.sh", str(shared))
    assert pin is not None
    assert not script_pin.approval_pin_usable(pin)
    shared.chmod(0o755)
    assert script_pin.approval_pin_usable(script_pin.approval_pin("bash ./job.sh", str(shared)))
