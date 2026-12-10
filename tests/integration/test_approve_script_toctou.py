"""approve_script: a pinned file swapped or rewritten after it was hashed must not run.

PR #154 internal review, finding 5: the pin hashed the file by path and bash reopened the
path afterwards (and reads scripts as it goes), so a swap or in-place rewrite ran unapproved
bytes. The pin now records (dev, ino, size, mtime_ns, ctime_ns) of the very descriptor it
hashed; the executor re-checks them just before the spawn (never spawned), right after it
(killed) and when the command exits (result failed). Real execution through the TestClient.
"""

from __future__ import annotations

import asyncio
import dataclasses
import errno
import hashlib
import json
import logging
import os
import select
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import shell_runner.server as server_module
from shell_runner import executor, script_pin, script_store
from shell_runner.classifier import ApprovalRuleMatch, Tier
from shell_runner.persistence import Persistence
from shell_runner.server import _DispatchContext, _epoch_guard, _pin_guard, app

AGENT = "focused-code-modifier"
AGENT_FREE = "focused-ghc-ci-analyzer"  # ALWAYS_APPROVE cap: template/verb rules apply uncapped
CHANGED = executor.PIN_CHANGED_EXIT
# Generous cap for polls that exit as soon as their condition holds (never a timing assertion).
POLL_DEADLINE_S = 60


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
        caller = sys._getframe(1).f_code.co_name
        if caller in ("_execute", "_execute_background") and not fired:
            fired.append(1)
            action()
        return real(passthrough)

    monkeypatch.setattr(executor, "_build_env", hooked)
    return fired


def _rewrite_while_running(monkeypatch: pytest.MonkeyPatch, action: Any) -> None:
    """Run `action` once, deterministically while the inline child is running: when the executor
    starts waiting for it, after the post-spawn guard passed and before the exit-time check."""
    real_popen = executor.subprocess.Popen

    def popen_hooked(*args: Any, **kwargs: Any) -> Any:
        proc = real_popen(*args, **kwargs)
        real_communicate = proc.communicate

        def communicate_after_action(*a: Any, **kw: Any) -> Any:
            action()
            return real_communicate(*a, **kw)

        proc.communicate = communicate_after_action  # type: ignore[method-assign]
        return proc

    monkeypatch.setattr(executor.subprocess, "Popen", popen_hooked)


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
    _rewrite_while_running(monkeypatch, lambda: _replace(script, "echo done\n"))
    result = _run(client, tmp_path)
    assert result["exit_code"] == CHANGED, result
    assert "pinned script changed" in result["stderr"]


def test_an_untouched_script_still_runs(client: TestClient, approved: Path, tmp_path: Path) -> None:
    result = _run(client, tmp_path)
    assert (result["decision"], result["exit_code"]) == ("executed", 0)
    assert result["stdout"].strip() == "original"


# --- a rule revoked between its match and the spawn never runs (issue #156) --------------


def _exec(client: TestClient, command: str, cwd: Path, timeout_s: int = 10) -> dict:
    resp = client.post(
        "/execute",
        json={"command": command, "cwd": str(cwd), "agent_id": AGENT_FREE, "timeout_s": timeout_s},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _decide(client: TestClient, prompt_id: str, decision: str, **extra: Any) -> None:
    resp = client.post(
        "/approve_pending",
        json={
            "prompt_id": prompt_id,
            "decision": decision,
            "approver_agent_id": "primary",
            **extra,
        },
    )
    assert resp.status_code == 200, resp.text


def _before_dispatch(monkeypatch: pytest.MonkeyPatch, action: Any) -> list[int]:
    """Run `action` once after a persistent rule matched and before _dispatch_approved starts."""
    fired: list[int] = []
    real = server_module._dispatch_approved

    async def hooked(req: Any, ctx: Any, *args: Any, **kwargs: Any) -> Any:
        if ctx.approval_rule is not None and not fired:
            fired.append(1)
            action()
        return await real(req, ctx, *args, **kwargs)

    monkeypatch.setattr(server_module, "_dispatch_approved", hooked)
    return fired


def _deny_prompt(prompt_id: str) -> None:
    server_module.db.decide_prompt(
        prompt_id=prompt_id, decision="deny", approver_agent_id="primary"
    )


def _revoked_before_dispatch(result: dict, marker: Path) -> None:
    assert result["decision"] == "prompt_required", result
    assert "revoked" in result["approval_note"]
    assert "revoked before it was dispatched" in result["prompt"]["why"]
    assert not marker.exists(), "a revoked rule ran the command"


@pytest.fixture
def marker_script(client: TestClient, tmp_path: Path) -> Path:
    """job.sh (touches a marker) approved with approve_script; marker removed again."""
    marker = tmp_path / "ran"
    (tmp_path / "job.sh").write_text(f"touch {marker}\n")
    _approve_script(client, tmp_path)
    assert _run(client, tmp_path)["decision"] == "executed"
    assert marker.exists()
    marker.unlink()
    return marker


def _revoke_script_rule() -> None:
    (rule,) = server_module.db.list_script_approvals()
    assert server_module.db.revoke_script_approval(rule["id"], approver_agent_id="primary")


def test_a_script_rule_revoked_after_the_match_does_not_run(
    client: TestClient, tmp_path: Path, marker_script: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fired = _before_dispatch(monkeypatch, _revoke_script_rule)
    result = _run(client, tmp_path)
    assert fired
    _revoked_before_dispatch(result, marker_script)


_TOOL = "tool_xyz"


def _approved_template(
    client: TestClient, tmp_path: Path, decision: str, monkeypatch: pytest.MonkeyPatch
) -> Path:
    """An unknown verb (T3 until a rule promotes it) promoted by approve_template /
    approve_verb. It touches a marker, which is removed again."""
    marker = tmp_path / "ran"
    bindir = tmp_path / "bin"
    bindir.mkdir()
    tool = bindir / _TOOL
    tool.write_text(f"#!/bin/sh\ntouch {marker}\n")
    tool.chmod(0o755)
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", str(bindir))
    prompt = _exec(client, _TOOL, tmp_path)
    assert prompt["decision"] == "prompt_required", prompt
    _decide(client, prompt["prompt"]["id"], decision, promote_to_tier=2)
    assert _exec(client, _TOOL, tmp_path)["decision"] == "executed"  # the rule honours it
    assert marker.exists()
    marker.unlink()
    return marker


@pytest.mark.parametrize("decision", ["approve_template", "approve_verb"])
def test_a_template_or_verb_rule_revoked_after_the_match_does_not_run(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, decision: str
) -> None:
    marker = _approved_template(client, tmp_path, decision, monkeypatch)
    (rule,) = _rule_rows()
    epoch = server_module.db.rule_epoch()
    fired = _before_dispatch(monkeypatch, lambda: _deny_prompt(rule["approved_via_prompt_id"]))
    result = _exec(client, _TOOL, tmp_path)
    assert fired  # the pre-dispatch recheck ran (the deny landed inside it)
    assert _rule_rows() == []  # the rule is revoked, not merely unused
    assert server_module.db.rule_epoch() > epoch
    # The deny that revoked the rule also banned the command (issue #181), so the re-decision
    # is a ban refusal with no fresh prompt, and nothing ran.
    assert result["decision"] == "denied", result
    assert result["prompt"] is None
    assert "denied by the user" in result["approval_note"]
    assert not marker.exists(), "a revoked rule ran the command"


@pytest.mark.parametrize("decision", ["approve_template", "approve_verb"])
def test_the_dispatch_time_rule_recheck_alone_stops_a_revoked_rule(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, decision: str
) -> None:
    """#184: the rule recheck right before dispatch stops the run by itself. The rule is
    removed without a deny (so no ban is written, and no approval is granted either) and
    the pre-spawn ban guard is disabled."""
    marker = _approved_template(client, tmp_path, decision, monkeypatch)
    epoch = server_module.db.rule_epoch()

    async def no_ban_guard(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(server_module, "_ban_guard", no_ban_guard)

    def revoke_without_deny() -> None:
        table = "template_approvals" if decision == "approve_template" else "verb_approvals"
        with server_module.db._write_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(f"DELETE FROM {table}")  # noqa: S608 - fixed table names
            server_module.db._bump_rule_epoch(conn)
            conn.execute("COMMIT")

    fired = _before_dispatch(monkeypatch, revoke_without_deny)
    result = _exec(client, _TOOL, tmp_path)
    assert fired  # the revocation landed between the match and the dispatch
    assert _rule_rows() == []
    assert server_module.db.rule_epoch() > epoch
    assert server_module.db.get_deny_ban(_TOOL) is None  # no ban: the recheck stopped it
    _revoked_before_dispatch(result, marker)


def _rule_rows() -> list[dict]:
    with server_module.db._conn() as conn:
        rows = conn.execute(
            "SELECT approved_via_prompt_id FROM template_approvals "
            "UNION ALL SELECT approved_via_prompt_id FROM verb_approvals"
        ).fetchall()
    return [dict(r) for r in rows]


@pytest.mark.parametrize("timeout_s", [10, 30], ids=["inline", "background"])
def test_an_unrelated_revocation_between_match_and_dispatch_still_runs(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, timeout_s: int
) -> None:
    marker = _approved_template(client, tmp_path, "approve_template", monkeypatch)
    other = _exec(client, "other_cmd_xyz --flag", tmp_path)
    _decide(client, other["prompt"]["id"], "approve_template", promote_to_tier=2)
    epoch = server_module.db.rule_epoch()

    fired = _before_dispatch(monkeypatch, lambda: _deny_prompt(other["prompt"]["id"]))
    result = _exec(client, _TOOL, tmp_path, timeout_s)

    assert fired
    assert server_module.db.rule_epoch() == epoch + 1  # the unrelated rule really was revoked
    assert result["decision"] in ("executed", "running"), result
    deadline = time.monotonic() + POLL_DEADLINE_S
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert marker.exists()


@pytest.mark.parametrize("timeout_s", [10, 30], ids=["inline", "background"])
def test_a_rule_revoked_right_before_the_spawn_never_runs(
    client: TestClient,
    tmp_path: Path,
    marker_script: Path,
    monkeypatch: pytest.MonkeyPatch,
    timeout_s: int,
) -> None:
    fired = _swap_at_spawn(monkeypatch, _revoke_script_rule)  # after the dispatch check passed
    result = _run(client, tmp_path, timeout_s)
    assert fired
    assert result["exit_code"] == CHANGED, result
    assert "approval rule that allowed this command was revoked" in result["stderr"]
    assert "pinned script changed" not in result["stderr"]
    assert not marker_script.exists()


@pytest.mark.parametrize("timeout_s", [10, 30], ids=["inline", "background"])
def test_an_unrelated_revocation_right_before_the_spawn_still_runs(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, timeout_s: int
) -> None:
    marker = _approved_template(client, tmp_path, "approve_template", monkeypatch)
    other = _exec(client, "other_cmd_xyz --flag", tmp_path)
    _decide(client, other["prompt"]["id"], "approve_template", promote_to_tier=2)

    fired = _swap_at_spawn(monkeypatch, lambda: _deny_prompt(other["prompt"]["id"]))
    result = _exec(client, _TOOL, tmp_path, timeout_s)

    assert fired
    assert result["decision"] in ("executed", "running"), result
    assert "revoked" not in result["stderr"]
    deadline = time.monotonic() + POLL_DEADLINE_S
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert marker.exists()


def test_rule_still_active_tells_the_matched_row_from_others(tmp_path: Path) -> None:
    db = Persistence(db_path=tmp_path / "t.sqlite3")
    with db._write_conn() as conn:
        tid = Persistence._insert_template_approval(
            conn, template="a", agent_id=None, approved_tier=2,
            approved_via_prompt_id=None, approved_by=None,
        )  # fmt: skip
        vid = Persistence._insert_verb_approval(
            conn, verb="v", cwd_prefix="/", agent_id=None, approved_tier=2,
            approved_via_prompt_id=None, approved_by=None,
        )  # fmt: skip
    assert db.rule_still_active("template_global", tid)
    assert db.rule_still_active("verb", vid)
    assert not db.rule_still_active("verb", vid + 100)
    with db._write_conn() as conn:
        conn.execute("DELETE FROM template_approvals")
    assert not db.rule_still_active("template", tid)


def _fake_promotion(monkeypatch: pytest.MonkeyPatch, *, tier: Any = None) -> None:
    """Make every command look promoted by a rule whose dispatch re-check finds it revoked."""
    real = server_module._apply_template_approval

    def promoted(cls: Any, *args: Any, **kwargs: Any) -> Any:
        cls = real(cls, *args, **kwargs)
        rule = ApprovalRuleMatch("template", 1, "t", "honoured", 0)
        return dataclasses.replace(cls, approval_rule=rule, **({"tier": tier} if tier else {}))

    async def revoked(*_args: Any, **_kwargs: Any) -> Any:
        raise server_module._RuleRevokedError

    monkeypatch.setattr(server_module, "_apply_template_approval", promoted)
    monkeypatch.setattr(server_module, "_recheck_rule_epoch", revoked)


def test_a_revoked_rule_over_an_auto_command_dispatches_it_without_a_rule(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_promotion(monkeypatch)
    result = _exec(client, "echo auto_ok", tmp_path)
    assert result["decision"] == "executed", result
    assert result["stdout"].strip() == "auto_ok"


def test_a_revoked_rule_over_a_denied_command_denies_it(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_promotion(monkeypatch, tier=Tier.AUTO_CAPPED)
    result = _exec(client, "rm -rf /", tmp_path)
    assert result["decision"] == "denied", result


def _audit_path(telemetry_id: str) -> list[str]:
    with server_module.db._conn() as conn:
        row = conn.execute(
            "SELECT decision_path_json FROM shell_calls WHERE id = ?", (telemetry_id,)
        ).fetchone()
    return json.loads(row["decision_path_json"])


@pytest.mark.parametrize("timeout_s", [10, 30], ids=["inline", "over-budget"])
def test_a_run_stopped_by_the_epoch_guard_is_marked_in_the_audit_row(
    client: TestClient,
    tmp_path: Path,
    marker_script: Path,
    monkeypatch: pytest.MonkeyPatch,
    timeout_s: int,
) -> None:
    _swap_at_spawn(monkeypatch, _revoke_script_rule)
    result = _run(client, tmp_path, timeout_s)
    assert result["exit_code"] == CHANGED, result
    assert server_module.RULE_REVOKED in _audit_path(result["telemetry_id"])


def test_a_background_run_stopped_by_the_epoch_guard_is_marked_in_the_audit_row(
    client: TestClient, tmp_path: Path, marker_script: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _swap_at_spawn(monkeypatch, _revoke_script_rule)
    resp = client.post(
        "/execute",
        json={
            "command": "bash ./job.sh",
            "cwd": str(tmp_path),
            "agent_id": AGENT,
            "run_in_background": True,
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["decision"] == "running", body
    deadline = time.monotonic() + POLL_DEADLINE_S
    while server_module.RULE_REVOKED not in _audit_path(body["telemetry_id"]):
        assert time.monotonic() < deadline, "the audit row never got the revoked marker"
        time.sleep(0.05)
    assert not marker_script.exists()


def test_the_executor_epoch_guard_stops_before_and_after_the_spawn(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    before = executor.execute(
        command=f"touch {marker}", cwd=str(tmp_path), epoch_guard=lambda: False
    )
    assert before.exit_code == CHANGED
    assert before.rule_revoked
    assert "was revoked" in before.stderr
    assert not marker.exists()

    calls: list[int] = []

    def revoked_after_spawn() -> bool:
        calls.append(1)
        return len(calls) < 2  # allows the pre-spawn check, fails the post-spawn one

    # No wall-clock bound: if the child were not killed, execute() would wait out the sleep and
    # then touch the marker, which the assertion below catches regardless of machine load.
    after = executor.execute(
        command=f"sleep 8; touch {marker}", cwd=str(tmp_path), epoch_guard=revoked_after_spawn
    )
    assert after.exit_code == CHANGED
    assert after.rule_revoked
    assert "was revoked" in after.stderr
    assert not marker.exists()


def _always() -> bool:
    """A pin guard that has not noticed anything (a sealed run requires one)."""
    return True


def _broken_guard() -> bool:
    raise RuntimeError("database is locked")


def test_an_epoch_guard_error_fails_closed_without_claiming_a_revocation(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    result = executor.execute(
        command=f"touch {marker}", cwd=str(tmp_path), epoch_guard=_broken_guard
    )
    assert result.exit_code == CHANGED
    assert not result.rule_revoked
    assert "check failed" in result.stderr
    assert "was revoked before it ran" not in result.stderr
    assert not marker.exists()


def test_a_background_epoch_guard_error_fails_closed_without_claiming_a_revocation(
    tmp_path: Path,
) -> None:
    import asyncio

    db = Persistence(db_path=tmp_path / "bg.sqlite3")
    marker = tmp_path / "ran"
    telemetry_id = db.record_call(
        agent_id=AGENT,
        cwd=str(tmp_path),
        raw_cmd=f"touch {marker}",
        normalized_template="touch <path>",
        command_tier=2,
        final_tier=2,
        decision="running",
        matched_rule_pattern=None,
        matched_rule_category=None,
        exit_code=None,
        stdout_bytes=0,
        stderr_bytes=0,
        duration_ms=0,
        decision_path=[],
        normalizer_warnings=[],
    )

    async def run() -> dict:
        job_id = await executor.execute_background(
            command=f"touch {marker}",
            cwd=str(tmp_path),
            telemetry_id=telemetry_id,
            agent_id=AGENT,
            persistence=db,
            track_completion=True,
            epoch_guard=_broken_guard,
        )
        try:
            assert await executor.wait_for_job(job_id, POLL_DEADLINE_S)
        finally:
            executor.discard_job_tracking(job_id)
        job = db.get_job(job_id)
        assert job is not None
        return job

    job = asyncio.run(run())
    assert job["exit_code"] == CHANGED
    stderr = Path(job["stderr_path"]).read_text()
    assert "check failed" in stderr
    assert "was revoked before it ran" not in stderr
    assert not marker.exists()


def test_the_epoch_guard_follows_the_rule_epoch(tmp_path: Path) -> None:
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
    )
    assert _epoch_guard(ctx) is None  # no persistent rule behind it
    epoch = server_module.db.rule_epoch()
    ruled = dataclasses.replace(
        ctx, approval_rule=ApprovalRuleMatch("template", 1, "t", "honoured", epoch)
    )
    guard = _epoch_guard(ruled)
    assert guard is not None
    assert guard() is True
    with server_module.db._write_conn() as conn:
        Persistence._bump_rule_epoch(conn)
    assert guard() is False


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
    deadline = time.monotonic() + POLL_DEADLINE_S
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
    monkeypatch.setattr(script_pin, "pin_stats_unchanged", lambda _stats, **_kw: True)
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


# --- the stored copy of the verified script (issues #158, #160) ---------------------------
#
# The eligible shapes run from the script store instead of letting the interpreter open the
# original by path. The swaps below are injected deterministically through hooks (never a race).


def _store_of(cwd: Path) -> str:
    return str(cwd / script_store.STORE_DIRNAME)


def _plan_for(command: str, cwd: Path) -> tuple[executor.SealPlan, script_pin.ScriptPin]:
    pin = script_pin.approval_pin(command, str(cwd))
    assert pin is not None
    assert script_pin.approval_pin_usable(pin)
    plan = script_pin.seal_plan(command, str(cwd), pin, store_dir=_store_of(cwd))
    assert plan is not None, f"{command!r} should run from the store"
    return plan, pin


def _guard_of(pin: script_pin.ScriptPin) -> Callable[[], bool]:
    return lambda: script_pin.pin_content_unchanged(pin.stats, pin.paths)


def _after_seal(monkeypatch: pytest.MonkeyPatch, action: Callable[[], None]) -> list[int]:
    """Run `action` once, right after the stored copy was verified and before the spawn."""
    fired: list[int] = []
    real = executor.prepare_store_entry

    def hooked(plan: executor.SealPlan) -> None:
        real(plan)
        fired.append(1)
        action()

    monkeypatch.setattr(executor, "prepare_store_entry", hooked)
    return fired


def _before_seal(monkeypatch: pytest.MonkeyPatch, action: Callable[[], None]) -> list[int]:
    """Run `action` once after the pre-spawn guard passed and before the script is copied."""
    fired: list[int] = []
    real = executor._prepare_spawn

    def hooked(command: str, seal: Any) -> Any:
        if seal is not None and not fired:
            fired.append(1)
            action()
        return real(command, seal)

    monkeypatch.setattr(executor, "_prepare_spawn", hooked)
    return fired


def _script(tmp_path: Path, text: str = "echo original\n", name: str = "job.sh") -> Path:
    script = tmp_path / name
    script.write_text(text)
    return script


def _swaps(script: Path, marker: Path) -> dict[str, Callable[[], None]]:
    return {
        "same-size rewrite": lambda: script.write_text("echo swapped!\n"),  # as long as original
        "replaced inode": lambda: _replace(script, f"touch {marker}\n"),
        "renamed away": lambda: script.rename(script.with_name("moved.sh")),
        "deleted": script.unlink,
    }


@pytest.mark.parametrize("how", ["same-size rewrite", "replaced inode", "renamed away", "deleted"])
def test_a_sealed_run_executes_the_verified_bytes_whatever_happens_to_the_original(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    script = _script(tmp_path)
    marker = tmp_path / "ran-swapped"
    plan, _ = _plan_for("bash ./job.sh", tmp_path)
    fired = _after_seal(monkeypatch, _swaps(script, marker)[how])

    result = executor.execute(
        command="bash ./job.sh", cwd=str(tmp_path), seal=plan, pin_guard=_always
    )

    assert fired
    assert result.sealed
    assert (result.exit_code, result.stdout.strip()) == (0, "original"), result
    assert not marker.exists(), "the swapped bytes ran"


@pytest.mark.parametrize("how", ["same-size rewrite", "replaced inode", "renamed away", "deleted"])
def test_a_swap_after_sealing_still_trips_the_guard_but_never_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    script = _script(tmp_path)
    marker = tmp_path / "ran-swapped"
    plan, pin = _plan_for("bash ./job.sh", tmp_path)
    _after_seal(monkeypatch, _swaps(script, marker)[how])

    result = executor.execute(
        command="bash ./job.sh", cwd=str(tmp_path), seal=plan, pin_guard=_guard_of(pin)
    )

    assert result.exit_code == CHANGED
    assert result.pin_changed
    assert "swapped" not in result.stdout
    assert not marker.exists()


def test_a_change_before_the_copy_is_a_pin_trip_that_never_spawns(tmp_path: Path) -> None:
    script = _script(tmp_path)
    marker = tmp_path / "ran-swapped"
    plan, _ = _plan_for("bash ./job.sh", tmp_path)
    script.write_text(f"touch {marker}\n")
    tripped: list[int] = []

    result = executor.execute(
        command="bash ./job.sh",
        cwd=str(tmp_path),
        seal=plan,
        pin_guard=_always,
        on_pin_trip=lambda: tripped.append(1),
    )

    assert (result.exit_code, result.pin_changed, result.sealed) == (CHANGED, True, False)
    assert "pinned script changed" in result.stderr
    assert tripped == [1]
    assert not marker.exists()


def test_a_failing_trip_handler_still_fails_the_run_closed(tmp_path: Path) -> None:
    script = _script(tmp_path)
    plan, _ = _plan_for("bash ./job.sh", tmp_path)
    script.write_text("echo other-bytes\n")

    def broken() -> None:
        raise RuntimeError("database is locked")

    result = executor.execute(
        command="bash ./job.sh",
        cwd=str(tmp_path),
        seal=plan,
        pin_guard=_always,
        on_pin_trip=broken,
    )
    assert (result.exit_code, result.pin_changed) == (CHANGED, True)
    assert result.stdout == ""


def test_the_original_is_read_without_following_a_link(tmp_path: Path) -> None:
    script = _script(tmp_path)
    plan, _ = _plan_for("bash ./job.sh", tmp_path)
    moved = tmp_path / "moved.sh"
    script.rename(moved)
    script.symlink_to(moved)  # the realpath of the plan is now a link to the content
    link_plan = dataclasses.replace(plan, real_path=str(script))
    with pytest.raises(executor.SealMismatchError):
        executor.prepare_store_entry(link_plan)  # no entry yet: re-created from the original


def test_a_plan_for_another_file_or_a_directory_or_a_missing_file_is_a_mismatch(
    tmp_path: Path,
) -> None:
    script = _script(tmp_path)
    plan, _ = _plan_for("bash ./job.sh", tmp_path)
    for real_path in (str(tmp_path), str(tmp_path / "missing.sh")):
        with pytest.raises(executor.SealMismatchError):
            executor.prepare_store_entry(dataclasses.replace(plan, real_path=real_path))
    script.write_text("echo other\n")
    with pytest.raises(executor.SealMismatchError):
        executor.prepare_store_entry(plan)


def test_the_python_bootstrap_runs_the_stored_copy_as_main(tmp_path: Path) -> None:
    script = _script(
        tmp_path,
        "import json, sys\n"
        "print(json.dumps({'file': __file__, 'argv': sys.argv, 'path0': sys.path[0],\n"
        "                  'name': __name__, 'boot': '_boot' in globals()}))\n"
        "if __name__ == '__main__':\n"
        "    print('ran-as-main')\n",
        name="p.py",
    )
    plan, _ = _plan_for("python3 -E -s ./p.py a 'b c'", tmp_path)
    assert plan.kind == "python"

    result = executor.execute(
        command="python3 -E -s ./p.py a 'b c'", cwd=str(tmp_path), seal=plan, pin_guard=_always
    )

    assert result.sealed
    assert result.exit_code == 0, result
    first, second = result.stdout.splitlines()
    seen = json.loads(first)
    assert seen["file"] == plan.store_path  # spawn / forkserver children re-run this file
    assert seen["argv"] == ["./p.py", "a", "b c"]  # argv[0] keeps the command's spelling
    assert seen["path0"] == str(tmp_path.resolve())  # the original's directory, not the store
    assert seen["name"] == "__main__"
    assert seen["boot"] is False
    assert second == "ran-as-main"


def test_a_python_run_imports_a_sibling_from_the_original_directory(tmp_path: Path) -> None:
    _script(tmp_path, "import helper\nprint(helper.VALUE)\n", name="p.py")
    _script(tmp_path, "VALUE = 'from-the-sibling'\n", name="helper.py")
    plan, pin = _plan_for("python3 -E -s p.py", tmp_path)
    assert str((tmp_path / "helper.py").resolve()) in pin.paths  # guarded, not stored
    result = executor.execute(
        command="python3 -E -s p.py", cwd=str(tmp_path), seal=plan, pin_guard=_always
    )
    assert (result.exit_code, result.stdout.strip()) == (0, "from-the-sibling"), result
    assert result.sealed


def test_isolated_python_does_not_put_the_original_directory_on_sys_path(tmp_path: Path) -> None:
    _script(tmp_path, "import sys\nprint(repr(sys.path[0]))\n", name="p.py")
    plan, _ = _plan_for("python3 -I p.py", tmp_path)
    result = executor.execute(
        command="python3 -I p.py", cwd=str(tmp_path), seal=plan, pin_guard=_always
    )
    assert result.exit_code == 0, result
    assert str(tmp_path.resolve()) not in result.stdout


_MP_SCRIPT = """\
import multiprocessing as mp
import sys


def work(q):
    q.put("{word}")


{extra}
if __name__ == "__main__":
    ctx = mp.get_context(sys.argv[1])
    q = ctx.Queue()
    p = ctx.Process(target=work, args=(q,))
    p.start()
    print(q.get(timeout=60))
    p.join()
"""


@pytest.mark.parametrize("method", ["spawn", "forkserver"])
def test_multiprocessing_children_run_the_approved_code_after_the_original_is_swapped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    import multiprocessing

    if method not in multiprocessing.get_all_start_methods():
        pytest.skip(f"no {method} start method here")
    marker = tmp_path / "swapped-code-ran"
    script = _script(tmp_path, _MP_SCRIPT.format(word="approved", extra=""), name="mp.py")
    command = f"python3 -I ./mp.py {method}"
    plan, _ = _plan_for(command, tmp_path)
    swapped = _MP_SCRIPT.format(word="swapped", extra=f"open({str(marker)!r}, 'w').close()\n")
    fired = _after_seal(monkeypatch, lambda: _replace(script, swapped))

    result = executor.execute(
        command=command, cwd=str(tmp_path), seal=plan, pin_guard=_always, timeout_s=120
    )

    assert fired
    assert script.read_text() == swapped  # the original really was swapped before the spawn
    assert (result.exit_code, result.stdout.strip()) == (0, "approved"), result
    assert not marker.exists(), "a child re-ran the swapped original"


def test_the_python_bootstrap_reports_a_traceback_and_the_exit_status(tmp_path: Path) -> None:
    _script(tmp_path, "import sys\nprint('out')\nsys.exit(7)\n", name="p.py")
    plan, _ = _plan_for("python p.py", tmp_path)
    result = executor.execute(
        command="python p.py", cwd=str(tmp_path), seal=plan, pin_guard=_always
    )
    assert (result.exit_code, result.stdout.strip()) == (7, "out")
    other = tmp_path / "other"  # a second .py beside the first would be pinned with it
    other.mkdir()
    _script(other, "raise ValueError('boom')\n", name="q.py")
    plan, _ = _plan_for("python q.py", other)
    failed = executor.execute(command="python q.py", cwd=str(other), seal=plan, pin_guard=_always)
    assert failed.exit_code == 1
    assert "ValueError: boom" in failed.stderr


def test_a_sealed_shell_script_sees_its_args_stdin_and_streams(tmp_path: Path) -> None:
    _script(
        tmp_path,
        'read -r line\necho "args=$1|$2 n=$# stdin=$line"\necho to-stderr >&2\nexit 3\n',
    )
    plan, _ = _plan_for("bash ./job.sh a 'b c'", tmp_path)
    spawn = executor._prepare_spawn("bash ./job.sh a 'b c'", plan)
    assert spawn.sealed
    assert spawn.argv[-3] == f"/dev/fd/{spawn.fd}"  # $0 is the sealed memfd
    try:
        proc = subprocess.run(  # noqa: S603
            spawn.argv,
            input=b"from-stdin\n",
            capture_output=True,
            cwd=tmp_path,
            check=False,
            pass_fds=spawn.pass_fds,
        )
    finally:
        spawn.close()
    assert proc.returncode == 3
    assert proc.stdout == b"args=a|b c n=2 stdin=from-stdin\n"
    assert proc.stderr == b"to-stderr\n"


def test_a_sealed_python_script_keeps_stdin_for_itself(tmp_path: Path) -> None:
    _script(tmp_path, "import sys\nprint(sys.stdin.read().upper(), end='')\n", name="p.py")
    plan, _ = _plan_for("python p.py", tmp_path)
    spawn = executor._prepare_spawn("python p.py", plan)
    try:
        proc = subprocess.run(  # noqa: S603
            spawn.argv,
            input=b"quiet\n",
            capture_output=True,
            cwd=tmp_path,
            check=False,
            pass_fds=spawn.pass_fds,
        )
    finally:
        spawn.close()
    assert (proc.returncode, proc.stdout) == (0, b"QUIET\n")


def _after_copy(monkeypatch: pytest.MonkeyPatch, action: Callable[[], None]) -> list[int]:
    """Run `action` once, right after the store entry was read into the sealed memfd and
    re-hashed there, and before the spawn."""
    fired: list[int] = []
    real = executor._entry_copy

    def hooked(plan: executor.SealPlan) -> int:
        fd = real(plan)
        fired.append(1)
        action()
        return fd

    monkeypatch.setattr(executor, "_entry_copy", hooked)
    return fired


def test_a_store_entry_rewritten_after_the_check_does_not_change_the_shell_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _script(tmp_path)
    marker = tmp_path / "rewritten-entry-ran"
    plan, pin = _plan_for("bash ./job.sh", tmp_path)
    executor.store_script(plan)
    fired = _after_copy(monkeypatch, lambda: _tamper(plan, f"touch {marker}\necho rewritten\n"))
    keep = script_store.hold(plan.store_path)  # no rule here: the run's end would collect it

    result = executor.execute(
        command="bash ./job.sh", cwd=str(tmp_path), seal=plan, pin_guard=_guard_of(pin)
    )

    assert fired
    assert Path(plan.store_path).read_text() == f"touch {marker}\necho rewritten\n"
    keep.release()
    assert result.sealed
    assert (result.exit_code, result.stdout.strip()) == (0, "original"), result
    assert not marker.exists(), "the rewritten store entry ran"


def test_a_store_entry_rewritten_after_the_check_does_not_change_the_python_main(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _script(tmp_path, "print('approved')\n", name="p.py")
    marker = tmp_path / "rewritten-entry-ran"
    plan, _ = _plan_for("python3 -I p.py", tmp_path)
    executor.store_script(plan)
    rewritten = f"open({str(marker)!r}, 'w').close()\nprint('rewritten')\n"
    fired = _after_copy(monkeypatch, lambda: _tamper(plan, rewritten))
    keep = script_store.hold(plan.store_path)  # no rule here: the run's end would collect it

    result = executor.execute(
        command="python3 -I p.py", cwd=str(tmp_path), seal=plan, pin_guard=_always
    )

    assert fired
    assert Path(plan.store_path).read_text() == rewritten
    keep.release()
    assert result.sealed
    assert (result.exit_code, result.stdout.strip()) == (0, "approved"), result
    assert not marker.exists(), "the rewritten store entry ran"


def test_the_python_main_module_names_the_entry_and_argv0_the_original(tmp_path: Path) -> None:
    script = _script(
        tmp_path,
        "import json, sys\n"
        "m = sys.modules['__main__']\n"
        "print(json.dumps({'same': m.__dict__ is globals(), 'file': m.__file__,\n"
        "                  'spec': m.__spec__ is None, 'cached': m.__cached__ is None,\n"
        "                  'loader': m.__loader__ is None, 'argv0': sys.argv[0]}))\n",
        name="p.py",
    )
    plan, _ = _plan_for("python3 p.py", tmp_path)

    result = executor.execute(
        command="python3 p.py", cwd=str(tmp_path), seal=plan, pin_guard=_always
    )

    assert result.exit_code == 0, result
    seen = json.loads(result.stdout)
    assert seen == {
        "same": True,
        "file": plan.store_path,
        "spec": True,
        "cached": True,
        "loader": True,
        "argv0": "p.py",  # the operand as the command spells it, like plain python
    }


def _tamper(plan: executor.SealPlan, text: str) -> None:
    entry = Path(plan.store_path)
    entry.chmod(0o600)
    entry.write_text(text)


def test_a_tampered_store_entry_refuses_the_run_without_a_trip(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _script(tmp_path)
    marker = tmp_path / "tampered-ran"
    plan, pin = _plan_for("bash ./job.sh", tmp_path)
    executor.store_script(plan)
    _tamper(plan, f"touch {marker}\n")
    tripped: list[int] = []

    with caplog.at_level(logging.ERROR, logger=executor.logger.name):
        result = executor.execute(
            command="bash ./job.sh",
            cwd=str(tmp_path),
            seal=plan,
            pin_guard=_guard_of(pin),
            on_pin_trip=lambda: tripped.append(1),
        )

    assert result.exit_code == CHANGED
    assert (result.pin_changed, result.sealed) == (False, False)
    assert "script store could not be used" in result.stderr
    assert tripped == []
    assert not marker.exists()
    assert "tampered" in caplog.text


@pytest.mark.parametrize("err", [errno.EIO, errno.EINTR])
def test_an_unreadable_store_entry_refuses_the_run_without_a_trip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, err: int
) -> None:
    _script(tmp_path)
    plan, _ = _plan_for("bash ./job.sh", tmp_path)

    def failing(*_args: Any) -> None:
        raise OSError(err, os.strerror(err))

    monkeypatch.setattr(script_store, "verify_entry", failing)
    tripped: list[int] = []
    result = executor.execute(
        command="bash ./job.sh",
        cwd=str(tmp_path),
        seal=plan,
        pin_guard=_always,
        on_pin_trip=lambda: tripped.append(1),
    )
    assert (result.exit_code, result.pin_changed, result.stdout) == (CHANGED, False, "")
    assert tripped == []


def _job_db(tmp_path: Path, command: str) -> tuple[Persistence, str]:
    db = Persistence(db_path=tmp_path / "bg.sqlite3")
    telemetry_id = db.record_call(
        agent_id=AGENT,
        cwd=str(tmp_path),
        raw_cmd=command,
        normalized_template="bash <cwd_path>",
        command_tier=2,
        final_tier=2,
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
    return db, telemetry_id


def _run_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, **kwargs: Any
) -> tuple[Persistence, dict, executor.ExecutionResult | None, list[str]]:
    monkeypatch.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    db, telemetry_id = _job_db(tmp_path, command)

    async def run() -> str:
        job_id = await executor.execute_background(
            command=command,
            cwd=str(tmp_path),
            telemetry_id=telemetry_id,
            agent_id=AGENT,
            persistence=db,
            track_completion=True,
            **kwargs,
        )
        try:
            assert await executor.wait_for_job(job_id, POLL_DEADLINE_S)
        finally:
            executor.discard_job_tracking(job_id)
        return job_id

    job_id = asyncio.run(run())
    job = db.get_job(job_id)
    assert job is not None
    with db._conn() as conn:
        row = conn.execute(
            "SELECT decision_path_json FROM shell_calls WHERE id = ?", (telemetry_id,)
        ).fetchone()
    return (
        db,
        job,
        executor.job_result(job_id=job_id, persistence=db),
        json.loads(row["decision_path_json"]),
    )


def test_a_sealed_background_job_runs_the_verified_bytes_and_is_marked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _script(tmp_path)
    marker = tmp_path / "ran-swapped"
    plan, pin = _plan_for("bash ./job.sh", tmp_path)
    _after_seal(monkeypatch, lambda: _replace(script, f"touch {marker}\n"))

    _, job, result, path = _run_job(
        tmp_path, monkeypatch, "bash ./job.sh", seal=plan, pin_guard=_always
    )

    assert job["status"] == "completed"
    assert result is not None
    assert result.sealed
    assert result.stdout.strip() == "original"
    assert not marker.exists()
    assert path == ["background", executor.SEALED_MARKER]
    assert not script_pin.pin_content_unchanged(pin.stats, pin.paths)  # the swap did happen


def test_a_swap_after_sealing_fails_the_background_job_through_the_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _script(tmp_path, "sleep 1; echo original\n")
    marker = tmp_path / "ran-swapped"
    plan, pin = _plan_for("bash ./job.sh", tmp_path)
    _after_seal(monkeypatch, lambda: _replace(script, f"touch {marker}\n"))

    _, job, result, path = _run_job(
        tmp_path, monkeypatch, "bash ./job.sh", seal=plan, pin_guard=_guard_of(pin)
    )

    assert job["exit_code"] == CHANGED
    assert result is not None
    assert result.pin_changed
    assert not marker.exists()
    # the change landed while the copy was prepared: caught by the re-check, nothing spawned
    assert path == ["background", executor.PIN_CHANGED_MARKER]


def test_a_background_seal_mismatch_never_spawns_and_trips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _script(tmp_path)
    marker = tmp_path / "ran-swapped"
    plan, _ = _plan_for("bash ./job.sh", tmp_path)
    script.write_text(f"touch {marker}\n")
    tripped: list[int] = []

    _, job, result, path = _run_job(
        tmp_path,
        monkeypatch,
        "bash ./job.sh",
        seal=plan,
        pin_guard=_always,
        on_pin_trip=lambda: tripped.append(1),
    )

    assert job["exit_code"] == CHANGED
    assert result is not None
    assert (result.pin_changed, result.sealed) == (True, False)
    assert tripped == [1]
    assert not marker.exists()
    assert path == ["background", executor.PIN_CHANGED_MARKER]


# --- through the server: markers, auto-revoke ----------------------------------------------


def _assert_revoked_by_the_guard(client: TestClient) -> None:
    assert client.post("/script_approvals", json={}).json()["approvals"] == []
    audit = client.post(
        "/audit", json={"mode": "revocations", "rule_kind": "script", "cause": "revoked"}
    ).json()
    [entry] = audit["rows"]
    assert entry["reason"] == "pin_guard_tripped"
    assert entry["approver_agent_id"] == server_module.PIN_GUARD_AGENT


@pytest.fixture
def selfref(client: TestClient, tmp_path: Path) -> Path:
    """A script that names itself ($0): never sealed, only detected. Approved, grant spent."""
    script = _script(tmp_path, 'echo "original $0"\n')
    _approve_script(client, tmp_path)
    assert _run(client, tmp_path)["decision"] == "executed"
    return script


@pytest.mark.parametrize("timeout_s", [10, 30], ids=["inline", "over-budget"])
def test_an_eligible_run_executes_sealed_and_is_marked_in_the_audit_row(
    client: TestClient, approved: Path, tmp_path: Path, timeout_s: int
) -> None:
    result = _run(client, tmp_path, timeout_s)
    assert (result["decision"], result["exit_code"]) == ("executed", 0)
    assert result["stdout"].strip() == "original"
    assert server_module.SEALED in _audit_path(result["telemetry_id"])


@pytest.mark.parametrize("timeout_s", [10, 30], ids=["inline", "over-budget"])
def test_a_self_referencing_script_stays_detect_only(
    client: TestClient, selfref: Path, tmp_path: Path, timeout_s: int
) -> None:
    result = _run(client, tmp_path, timeout_s)
    assert result["decision"] == "executed"
    assert result["stdout"].strip() == "original ./job.sh"  # not /dev/fd/N
    assert selfref.exists()
    assert server_module.SEALED not in _audit_path(result["telemetry_id"])


@pytest.mark.parametrize("timeout_s", [10, 30], ids=["inline", "over-budget"])
def test_a_tripped_detect_only_run_revokes_its_rule(
    client: TestClient,
    selfref: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    timeout_s: int,
) -> None:
    marker = tmp_path / "ran-swapped"
    _swap_at_spawn(monkeypatch, lambda: _replace(selfref, f"touch {marker}\n"))

    result = _run(client, tmp_path, timeout_s)

    assert result["exit_code"] == CHANGED, result
    assert not marker.exists()
    assert server_module.PIN_CHANGED in _audit_path(result["telemetry_id"])
    _assert_revoked_by_the_guard(client)
    selfref.write_text('echo "original $0"\n')  # the approved bytes are back (the hook fired once)
    assert _run(client, tmp_path)["decision"] == "prompt_required"  # the rule is gone


def test_a_tripped_background_run_revokes_its_rule(
    client: TestClient, selfref: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = tmp_path / "ran-swapped"
    _swap_at_spawn(monkeypatch, lambda: _replace(selfref, f"touch {marker}\n"))
    resp = client.post(
        "/execute",
        json={
            "command": "bash ./job.sh",
            "cwd": str(tmp_path),
            "agent_id": AGENT,
            "run_in_background": True,
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["decision"] == "running", body
    deadline = time.monotonic() + 8
    while server_module.PIN_CHANGED not in _audit_path(body["telemetry_id"]):
        assert time.monotonic() < deadline, str(_audit_path(body["telemetry_id"])[6:])
        time.sleep(0.05)
    assert not marker.exists()
    _assert_revoked_by_the_guard(client)


def test_a_rewrite_while_a_detect_only_run_runs_revokes_its_rule(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _script(tmp_path, 'sleep 1; echo "done $0"\n')
    _approve_script(client, tmp_path)
    assert _run(client, tmp_path)["decision"] == "executed"
    _rewrite_while_running(monkeypatch, lambda: _replace(script, 'sleep 1; echo "done $0"\n'))
    result = _run(client, tmp_path)
    assert result["exit_code"] == CHANGED, result
    _assert_revoked_by_the_guard(client)


def test_the_first_run_of_an_approve_script_prompt_revokes_its_rule_on_a_trip(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _script(tmp_path, 'echo "original $0"\n')
    _approve_script(client, tmp_path)  # the one-run grant is not spent yet: no rule id in play
    marker = tmp_path / "ran-swapped"
    _swap_at_spawn(monkeypatch, lambda: _replace(script, f"touch {marker}\n"))

    result = _run(client, tmp_path)

    assert result["exit_code"] == CHANGED, result
    assert not marker.exists()
    _assert_revoked_by_the_guard(client)


@pytest.mark.parametrize("timeout_s", [10, 30], ids=["inline", "over-budget"])
def test_a_sealed_run_whose_original_changes_after_the_copy_revokes_its_rule(
    client: TestClient,
    approved: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    timeout_s: int,
) -> None:
    marker = tmp_path / "ran-swapped"
    fired = _after_seal(monkeypatch, lambda: _replace(approved, f"touch {marker}\n"))

    result = _run(client, tmp_path, timeout_s)

    assert fired
    assert result["exit_code"] == CHANGED, result
    assert not marker.exists()
    path = _audit_path(result["telemetry_id"])
    assert server_module.SEALED not in path  # re-checked before the spawn: nothing ran
    assert server_module.PIN_CHANGED in path
    _assert_revoked_by_the_guard(client)


def _entries(cwd: Path) -> list[Path]:
    store = Path(_store_of(cwd))
    return sorted(store.iterdir()) if store.exists() else []


@pytest.mark.parametrize("timeout_s", [10, 30], ids=["inline", "over-budget"])
def test_a_missing_entry_with_a_changed_original_revokes_the_rule_and_does_not_run(
    client: TestClient,
    approved: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    timeout_s: int,
) -> None:
    marker = tmp_path / "ran-swapped"
    [entry] = _entries(tmp_path)
    entry.unlink()  # e.g. a wiped store: the next run must re-create it from the original
    # after the pre-spawn guard passed, a same-size rewrite that hides its mtime from the stats
    original = approved.stat()

    def rewrite_in_place() -> None:
        approved.write_text(f"touch {marker}\n")
        os.utime(approved, ns=(original.st_atime_ns, original.st_mtime_ns))

    fired = _before_seal(monkeypatch, rewrite_in_place)

    result = _run(client, tmp_path, timeout_s)

    assert fired
    assert result["exit_code"] == CHANGED, result
    assert "pinned script changed" in result["stderr"]
    assert not marker.exists()
    assert server_module.PIN_CHANGED in _audit_path(result["telemetry_id"])
    assert server_module.SEALED not in _audit_path(result["telemetry_id"])
    _assert_revoked_by_the_guard(client)
    approved.write_text("echo original\n")  # the approved bytes are back (the hook fired once)
    assert _run(client, tmp_path)["decision"] == "prompt_required"


def test_a_failing_revocation_is_logged_and_the_run_still_fails_closed(
    client: TestClient,
    selfref: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    marker = tmp_path / "ran-swapped"
    _swap_at_spawn(monkeypatch, lambda: _replace(selfref, f"touch {marker}\n"))

    def locked(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("database is locked")

    monkeypatch.setattr(server_module.db, "revoke_script_approval", locked)
    with caplog.at_level(logging.ERROR, logger=server_module.logger.name):
        result = _run(client, tmp_path)

    assert result["exit_code"] == CHANGED, result
    assert not marker.exists()
    assert "could not auto-revoke" in caplog.text


def test_approve_script_stores_the_copy_once_and_runs_reuse_it(
    client: TestClient, approved: Path, tmp_path: Path
) -> None:
    [entry] = _entries(tmp_path)
    assert entry.name == f"{hashlib.sha256(approved.read_bytes()).hexdigest()}.sh"
    assert entry.stat().st_mode & 0o777 == script_store.ENTRY_MODE
    inode = entry.stat().st_ino
    assert _run(client, tmp_path)["stdout"].strip() == "original"
    assert _entries(tmp_path) == [entry]
    assert entry.stat().st_ino == inode  # reused, not rewritten


def test_a_missing_entry_is_re_created_from_a_matching_original(
    client: TestClient, approved: Path, tmp_path: Path
) -> None:
    [entry] = _entries(tmp_path)
    entry.unlink()  # a rule from before the store, or a wiped store
    result = _run(client, tmp_path)
    assert (result["decision"], result["exit_code"]) == ("executed", 0)
    assert result["stdout"].strip() == "original"
    assert server_module.SEALED in _audit_path(result["telemetry_id"])
    assert _entries(tmp_path) == [entry]
    assert len(client.post("/script_approvals", json={}).json()["approvals"]) == 1


def test_a_tampered_entry_refuses_the_run_and_keeps_the_rule(
    client: TestClient, approved: Path, tmp_path: Path
) -> None:
    marker = tmp_path / "tampered-ran"
    [entry] = _entries(tmp_path)
    entry.chmod(0o600)
    entry.write_text(f"touch {marker}\n")

    result = _run(client, tmp_path)

    assert result["exit_code"] == CHANGED, result
    assert "script store could not be used" in result["stderr"]
    assert not marker.exists()
    assert server_module.PIN_CHANGED not in _audit_path(result["telemetry_id"])
    assert len(client.post("/script_approvals", json={}).json()["approvals"]) == 1  # kept
    entry.unlink()  # removing the bad entry lets the next run re-create it from the original
    assert _run(client, tmp_path)["stdout"].strip() == "original"


def test_a_multiprocessing_script_approved_through_the_server_runs_from_the_store(
    client: TestClient, tmp_path: Path
) -> None:
    _script(tmp_path, _MP_SCRIPT.format(word="approved", extra=""), name="mp.py")
    body = {"command": "python3 -I ./mp.py spawn", "cwd": str(tmp_path), "agent_id": AGENT}
    prompt = client.post("/execute", json=body).json()
    assert prompt["decision"] == "prompt_required", prompt
    _decide(client, prompt["prompt"]["id"], "approve_script")
    for _ in range(2):  # the one-run grant, then the persistent rule
        result = client.post("/execute", json={**body, "timeout_s": 10}).json()
        assert (result["decision"], result["stdout"].strip()) == ("executed", "approved"), result
        assert server_module.SEALED in _audit_path(result["telemetry_id"])
    [entry] = _entries(tmp_path)
    assert entry.suffix == ".py"


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permission bits")
def test_approval_fails_when_the_store_cannot_be_written(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _script(tmp_path)
    blocked = tmp_path / "read-only"
    blocked.mkdir()
    monkeypatch.setattr(server_module, "_store_dir", lambda: str(blocked / "script-store"))
    prompt = _run(client, tmp_path)
    blocked.chmod(0o500)
    try:
        resp = client.post(
            "/approve_pending",
            json={
                "prompt_id": prompt["prompt"]["id"],
                "decision": "approve_script",
                "approver_agent_id": "primary",
            },
        )
    finally:
        blocked.chmod(0o700)
    assert resp.status_code == 400, resp.text
    assert "script store" in resp.json()["detail"]
    assert client.post("/script_approvals", json={}).json()["approvals"] == []


# --- a store entry a running job executes from survives the GC (PR #173 review) ----------

_GATED_SCRIPT = """\
import multiprocessing as mp
import sys


def work(q):
    q.put("approved")


if __name__ == "__main__":
    with open(sys.argv[1], "w") as f:  # blocks until the test reads: the run is in progress
        f.write("x")
    open(sys.argv[2]).read()  # blocks until the test lets it go on
    ctx = mp.get_context("spawn")
    q = ctx.Queue()
    p = ctx.Process(target=work, args=(q,))
    p.start()
    print(q.get(timeout=60))
    p.join()
"""


class _GatedRun:
    """An inline sealed run of a spawn-multiprocessing script that waits at a gate."""

    def __init__(self, tmp_path: Path, name: str = "run") -> None:
        ready = str(tmp_path / f"{name}.ready")
        self.go = str(tmp_path / f"{name}.go")
        os.mkfifo(ready)
        os.mkfifo(self.go)
        self._ready_fd = os.open(ready, os.O_RDONLY | os.O_NONBLOCK)
        command = f"python3 -I ./gate.py {ready} {self.go}"
        self.plan, _ = _plan_for(command, tmp_path)
        self.result: list[executor.ExecutionResult] = []
        self._thread = threading.Thread(
            target=lambda: self.result.append(
                executor.execute(
                    command=command,
                    cwd=str(tmp_path),
                    seal=self.plan,
                    pin_guard=_always,
                    timeout_s=120,
                )
            )
        )

    def start(self) -> None:
        self._thread.start()
        readable, _, _ = select.select([self._ready_fd], [], [], POLL_DEADLINE_S)
        assert readable, "the run never reached its gate"
        os.close(self._ready_fd)

    def finish(self) -> executor.ExecutionResult:
        with open(self.go, "w"):
            pass
        self._thread.join(POLL_DEADLINE_S)
        assert not self._thread.is_alive()
        return self.result[0]


def test_a_revoked_entry_survives_until_the_running_job_and_its_spawn_child_end(
    tmp_path: Path,
) -> None:
    _script(tmp_path, _GATED_SCRIPT, name="gate.py")
    run = _GatedRun(tmp_path)
    store_path = Path(run.plan.store_path)
    run.start()
    assert script_store.in_use_count(run.plan.store_path) == 1

    server_module._gc_script_store()  # no active rule references the entry: it is revoked

    assert store_path.exists()
    result = run.finish()  # the spawn child starts only now, after the revocation
    assert (result.exit_code, result.stdout.strip()) == (0, "approved"), result
    assert script_store.in_use_count(run.plan.store_path) == 0
    assert not store_path.exists()  # collected when the run ended


def test_an_entry_in_use_by_two_runs_is_kept_until_both_end(tmp_path: Path) -> None:
    _script(tmp_path, _GATED_SCRIPT, name="gate.py")
    first, second = _GatedRun(tmp_path, "a"), _GatedRun(tmp_path, "b")
    store_path = Path(first.plan.store_path)
    assert second.plan.store_path == first.plan.store_path  # one script, one shared entry
    first.start()
    second.start()
    assert script_store.in_use_count(first.plan.store_path) == 2

    server_module._gc_script_store()
    assert first.finish().exit_code == 0
    assert store_path.exists()  # the second run still reads it
    assert script_store.in_use_count(first.plan.store_path) == 1
    assert second.finish().exit_code == 0
    assert not store_path.exists()


def test_a_spawn_failure_releases_the_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _script(tmp_path)
    plan, _ = _plan_for("bash ./job.sh", tmp_path)

    def boom(*_a: Any, **_k: Any) -> Any:
        raise OSError(errno.ENOMEM, "no memory")

    monkeypatch.setattr(executor, "_popen_inline", boom)
    result = executor.execute(
        command="bash ./job.sh", cwd=str(tmp_path), seal=plan, pin_guard=_always
    )

    assert result.exit_code == -2
    assert script_store.in_use_count(plan.store_path) == 0
    assert not Path(plan.store_path).exists()


def test_a_background_spawn_failure_releases_the_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _script(tmp_path)
    plan, _ = _plan_for("bash ./job.sh", tmp_path)
    monkeypatch.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    db, telemetry_id = _job_db(tmp_path, "bash ./job.sh")

    async def boom(*_a: Any, **_k: Any) -> Any:
        raise OSError(errno.ENOMEM, "no memory")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", boom)

    async def run() -> None:
        await executor.execute_background(
            command="bash ./job.sh",
            cwd=str(tmp_path),
            telemetry_id=telemetry_id,
            agent_id=AGENT,
            persistence=db,
            seal=plan,
            pin_guard=_always,
        )

    with pytest.raises(OSError, match="no memory"):
        asyncio.run(run())
    assert script_store.in_use_count(plan.store_path) == 0
    assert not Path(plan.store_path).exists()


def test_a_killed_background_job_releases_the_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ready = tmp_path / "bg.ready"
    os.mkfifo(ready)
    _script(tmp_path, f"echo up > {ready}\nexec sleep 600\n")
    plan, _ = _plan_for("bash ./job.sh", tmp_path)
    monkeypatch.setenv("SHELL_RUNNER_JOB_DIR", str(tmp_path / "jobs"))
    db, telemetry_id = _job_db(tmp_path, "bash ./job.sh")

    async def run() -> None:
        job_id = await executor.execute_background(
            command="bash ./job.sh",
            cwd=str(tmp_path),
            telemetry_id=telemetry_id,
            agent_id=AGENT,
            persistence=db,
            track_completion=True,
            seal=plan,
            pin_guard=_always,
        )
        try:
            fd = os.open(ready, os.O_RDONLY | os.O_NONBLOCK)
            readable, _, _ = await asyncio.to_thread(select.select, [fd], [], [], POLL_DEADLINE_S)
            os.close(fd)
            assert readable
            assert script_store.in_use_count(plan.store_path) == 1
            server_module._gc_script_store()  # revoked while it runs: the entry stays
            assert Path(plan.store_path).exists()
            job = db.get_job(job_id)
            assert job is not None
            os.killpg(job["pid"], signal.SIGKILL)
            assert await executor.wait_for_job(job_id, POLL_DEADLINE_S)
        finally:
            executor.discard_job_tracking(job_id)

    asyncio.run(run())
    assert script_store.in_use_count(plan.store_path) == 0
    assert not Path(plan.store_path).exists()
