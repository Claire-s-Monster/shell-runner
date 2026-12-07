"""Unit tests for the shell_wait route (issue #51, job mode).

Calls shell_wait_route directly against a fresh Persistence with hand-made
jobs rows, so no real process is involved.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from pydantic import ValidationError

import shell_runner.server as server_module
from shell_runner.models import ShellWaitRequest
from shell_runner.persistence import Persistence
from shell_runner.server import MAX_WAIT_S, shell_wait_route


@pytest.fixture
def db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Persistence:
    fresh = Persistence(db_path=tmp_path / "test.sqlite3")
    monkeypatch.setattr("shell_runner.server.db", fresh)
    return fresh


@pytest.fixture(autouse=True)
def _fast_poll(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shell_runner.server.WAIT_POLL_INTERVAL_S", 0.01)


def _make_job(db: Persistence, tmp_path: Path, stdout: str = "", stderr: str = "") -> str:
    job_id = str(uuid.uuid4())
    telemetry_id = str(uuid.uuid4())
    db.record_call(
        call_id=telemetry_id,
        agent_id="test-agent",
        cwd=str(tmp_path),
        raw_cmd="echo hi",
        normalized_template="echo <word>",
        command_tier=1,
        final_tier=1,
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
    out = tmp_path / f"{job_id}.out"
    err = tmp_path / f"{job_id}.err"
    out.write_text(stdout)
    err.write_text(stderr)
    db.create_job(
        job_id=job_id,
        telemetry_id=telemetry_id,
        raw_cmd="echo hi",
        cwd=str(tmp_path),
        agent_id="test-agent",
        timeout_s=30,
        stdout_path=str(out),
        stderr_path=str(err),
        pid=1,
    )
    return job_id


async def test_unknown_job_is_error(db: Persistence) -> None:
    resp = await shell_wait_route(ShellWaitRequest(job_id="nope", wait_s=0))
    assert resp.state == "error"
    assert resp.job_status is None
    assert "not found" in (resp.error or "")


async def test_too_many_items_is_error(db: Persistence, tmp_path: Path) -> None:
    job_id = _make_job(db, tmp_path)
    resp = await shell_wait_route(
        ShellWaitRequest(job_id=job_id, wait_s=0, result_contains=["a"] * 11)
    )
    assert resp.state == "error"
    assert "10" in (resp.error or "")


async def test_empty_item_is_error(db: Persistence, tmp_path: Path) -> None:
    job_id = _make_job(db, tmp_path)
    resp = await shell_wait_route(
        ShellWaitRequest(job_id=job_id, wait_s=0, result_contains=["ok", ""])
    )
    assert resp.state == "error"
    assert "non-empty" in (resp.error or "")


async def test_overlong_item_is_error(db: Persistence, tmp_path: Path) -> None:
    job_id = _make_job(db, tmp_path)
    resp = await shell_wait_route(
        ShellWaitRequest(job_id=job_id, wait_s=0, result_contains=["a" * 257])
    )
    assert resp.state == "error"
    assert "256" in (resp.error or "")


async def test_item_at_limit_is_accepted(db: Persistence, tmp_path: Path) -> None:
    job_id = _make_job(db, tmp_path)
    resp = await shell_wait_route(
        ShellWaitRequest(job_id=job_id, wait_s=0, result_contains=["a" * 256])
    )
    assert resp.state == "waiting"


async def test_regex_metacharacters_are_literal(db: Persistence, tmp_path: Path) -> None:
    job_id = _make_job(db, tmp_path, stdout="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaX\nfoo (a+)+$ bar\n")
    db.update_job_status(job_id, status="completed", exit_code=0, finished_at="2026-01-01")
    resp = await shell_wait_route(
        ShellWaitRequest(job_id=job_id, wait_s=0, result_contains=["(a+)+$"])
    )
    assert resp.matched_lines == ["foo (a+)+$ bar"]
    assert resp.elapsed_s < 1


async def test_running_job_gives_waiting(db: Persistence, tmp_path: Path) -> None:
    job_id = _make_job(db, tmp_path)
    resp = await shell_wait_route(ShellWaitRequest(job_id=job_id, wait_s=0.1))
    assert resp.state == "waiting"
    assert resp.job_status == "running"
    assert resp.elapsed_s >= 0.1
    assert resp.matched_lines == []


async def test_wait_zero_checks_once_without_waiting(db: Persistence, tmp_path: Path) -> None:
    job_id = _make_job(db, tmp_path)
    resp = await shell_wait_route(ShellWaitRequest(job_id=job_id, wait_s=0))
    assert resp.state == "waiting"
    assert resp.elapsed_s < 0.1


async def test_job_finishing_mid_wait_gives_done(db: Persistence, tmp_path: Path) -> None:
    job_id = _make_job(db, tmp_path)

    async def _finish() -> None:
        await asyncio.sleep(0.1)
        db.update_job_status(job_id, status="completed", exit_code=0, finished_at="2026-01-01")

    finisher = asyncio.create_task(_finish())
    resp = await shell_wait_route(ShellWaitRequest(job_id=job_id, wait_s=5))
    await finisher
    assert resp.state == "done"
    assert resp.job_status == "completed"
    assert resp.exit_code == 0
    assert resp.elapsed_s < 2
    assert resp.stdout_full_path is not None


async def test_failed_job_is_done_with_failed_status(db: Persistence, tmp_path: Path) -> None:
    job_id = _make_job(db, tmp_path)
    db.update_job_status(job_id, status="failed", exit_code=2, finished_at="2026-01-01")
    resp = await shell_wait_route(ShellWaitRequest(job_id=job_id, wait_s=0))
    assert resp.state == "done"
    assert resp.job_status == "failed"
    assert resp.exit_code == 2


async def test_wait_s_is_clamped_to_max(
    db: Persistence, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job_id = _make_job(db, tmp_path)
    seen: list[float] = []

    async def _fake(_job_id: str, wait_s: float) -> dict | None:
        seen.append(wait_s)
        return db.get_job(_job_id)

    monkeypatch.setattr("shell_runner.server._wait_for_terminal", _fake)
    await shell_wait_route(ShellWaitRequest(job_id=job_id, wait_s=9999))
    await shell_wait_route(ShellWaitRequest(job_id=job_id, wait_s=-5))
    assert seen == [float(MAX_WAIT_S), 0.0]


async def test_matched_lines_filter_stdout_then_stderr(db: Persistence, tmp_path: Path) -> None:
    job_id = _make_job(db, tmp_path, stdout="ok\nERROR one\nfine\n", stderr="ERROR two\nwarn\n")
    db.update_job_status(job_id, status="completed", exit_code=0, finished_at="2026-01-01")
    resp = await shell_wait_route(
        ShellWaitRequest(job_id=job_id, wait_s=0, result_contains=["ERROR", "warn"])
    )
    assert resp.matched_lines == ["ERROR one", "ERROR two", "warn"]


async def test_no_needles_returns_no_lines(db: Persistence, tmp_path: Path) -> None:
    job_id = _make_job(db, tmp_path, stdout="secret output\n")
    db.update_job_status(job_id, status="completed", exit_code=0, finished_at="2026-01-01")
    resp = await shell_wait_route(ShellWaitRequest(job_id=job_id, wait_s=0))
    assert resp.matched_lines == []


async def test_no_matched_lines_while_waiting(db: Persistence, tmp_path: Path) -> None:
    job_id = _make_job(db, tmp_path, stdout="hit\n")
    resp = await shell_wait_route(
        ShellWaitRequest(job_id=job_id, wait_s=0, result_contains=["hit"])
    )
    assert resp.state == "waiting"
    assert resp.matched_lines == []


async def test_max_result_lines_caps_and_clamps(db: Persistence, tmp_path: Path) -> None:
    job_id = _make_job(db, tmp_path, stdout="".join(f"hit {i}\n" for i in range(50)))
    db.update_job_status(job_id, status="completed", exit_code=0, finished_at="2026-01-01")
    capped = await shell_wait_route(
        ShellWaitRequest(job_id=job_id, wait_s=0, result_contains=["hit"], max_result_lines=5)
    )
    assert capped.matched_lines == [f"hit {i}" for i in range(5)]
    low = await shell_wait_route(
        ShellWaitRequest(job_id=job_id, wait_s=0, result_contains=["hit"], max_result_lines=0)
    )
    assert len(low.matched_lines) == 1
    high = await shell_wait_route(
        ShellWaitRequest(job_id=job_id, wait_s=0, result_contains=["hit"], max_result_lines=10_000)
    )
    assert len(high.matched_lines) == 50


async def test_saturated_semaphore_does_single_check(
    db: Persistence, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(server_module, "_wait_semaphore", asyncio.Semaphore(0))
    job_id = _make_job(db, tmp_path)
    resp = await shell_wait_route(ShellWaitRequest(job_id=job_id, wait_s=5))
    assert resp.state == "waiting"
    assert resp.elapsed_s < 1
    assert resp.slots_busy is True
    assert resp.retry_after_s is not None
    assert 1 <= resp.retry_after_s <= 15
    assert resp.next_steps is not None
    assert "wait retry_after_s seconds" in resp.next_steps


async def test_busy_backoff_grows_then_resets_on_a_free_slot(
    db: Persistence, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server_module._busy_hits.clear()
    job_id = _make_job(db, tmp_path)
    busy = asyncio.Semaphore(0)
    monkeypatch.setattr(server_module, "_wait_semaphore", busy)
    delays = []
    for _ in range(6):
        resp = await shell_wait_route(ShellWaitRequest(job_id=job_id, agent_id="a", wait_s=5))
        assert resp.retry_after_s is not None
        delays.append(resp.retry_after_s)
    assert delays[2] > delays[0]
    assert delays[5] > delays[2]
    assert max(delays) <= 15

    monkeypatch.setattr(server_module, "_wait_semaphore", asyncio.Semaphore(1))
    free = await shell_wait_route(ShellWaitRequest(job_id=job_id, agent_id="a", wait_s=0))
    assert free.slots_busy is False
    assert free.retry_after_s is None
    monkeypatch.setattr(server_module, "_wait_semaphore", busy)
    again = await shell_wait_route(ShellWaitRequest(job_id=job_id, agent_id="a", wait_s=5))
    assert again.retry_after_s is not None
    assert again.retry_after_s <= 1.25  # back to the base delay plus jitter
    server_module._busy_hits.clear()


async def test_busy_slots_with_a_finished_job_return_normally(
    db: Persistence, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(server_module, "_wait_semaphore", asyncio.Semaphore(0))
    job_id = _make_job(db, tmp_path)
    db.update_job_status(job_id, status="completed", exit_code=0, finished_at="2026-01-01")
    resp = await shell_wait_route(ShellWaitRequest(job_id=job_id, wait_s=5))
    assert resp.state == "done"
    assert resp.slots_busy is False
    assert resp.retry_after_s is None
    assert resp.next_steps is None


def test_busy_table_is_bounded_and_evicts_old_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    server_module._busy_hits.clear()
    for i in range(server_module._BUSY_MAX_ENTRIES + 50):
        server_module._busy_retry_after("agent", f"ref-{i}")
    assert len(server_module._busy_hits) <= server_module._BUSY_MAX_ENTRIES
    monkeypatch.setattr(server_module, "_BUSY_ENTRY_TTL_S", -1.0)
    server_module._busy_retry_after("agent", "fresh")
    assert list(server_module._busy_hits) == [("agent", "fresh")]
    server_module._busy_hits.clear()


def test_busy_retry_after_survives_a_huge_hit_count() -> None:
    server_module._busy_hits.clear()
    server_module._busy_hits[("agent", "ref")] = (10_000_000, time.monotonic())
    delay = server_module._busy_retry_after("agent", "ref")  # 2 ** huge used to overflow
    assert delay == server_module.BUSY_BACKOFF_CAP_S
    server_module._busy_hits.clear()


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_wait_s_rejected(bad: float) -> None:
    with pytest.raises(ValidationError):
        ShellWaitRequest(job_id="j", wait_s=bad)


@pytest.mark.parametrize("bad", ["NaN", "Infinity"])
async def test_dispatch_non_finite_wait_s_is_invalid_arguments(bad: str) -> None:
    result = await server_module._dispatch_tool_call(
        MagicMock(), {"name": "shell_wait", "arguments": {"job_id": "j", "wait_s": float(bad)}}
    )
    assert result == {"error": "invalid arguments"}


async def test_semaphore_released_after_wait(db: Persistence, tmp_path: Path) -> None:
    job_id = _make_job(db, tmp_path)
    db.update_job_status(job_id, status="completed", exit_code=0, finished_at="2026-01-01")
    before = server_module._wait_semaphore._value
    await shell_wait_route(ShellWaitRequest(job_id=job_id, wait_s=0))
    assert server_module._wait_semaphore._value == before


def _make_prompt(db: Persistence, tmp_path: Path) -> str:
    return db.create_pending_prompt(
        agent_id="test-agent",
        cwd=str(tmp_path),
        raw_cmd="mytool --flag",
        normalized_template="mytool --flag",
        command_tier=3,
        matched_rule_category=None,
        decision_path=[],
    )


async def test_bounded_prompt_wait_saturated_does_single_check(
    db: Persistence, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(server_module, "_wait_semaphore", asyncio.Semaphore(0))
    pid = _make_prompt(db, tmp_path)
    seen: list[tuple[str, float]] = []
    real_wait = server_module._wait_for_prompt_decision

    async def _spy(prompt_id: str, wait_s: float) -> dict | None:
        seen.append((prompt_id, wait_s))
        return await real_wait(prompt_id, wait_s)

    monkeypatch.setattr(server_module, "_wait_for_prompt_decision", _spy)
    row = await server_module._bounded_prompt_wait(pid, 5)
    assert row is not None
    assert row["id"] == pid
    assert seen == [(pid, 0.0)]


async def test_prompt_mode_shell_wait_uses_shared_helper(
    db: Persistence, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid = _make_prompt(db, tmp_path)
    seen: list[tuple[str, float]] = []

    async def _spy(prompt_id: str, wait_s: float) -> dict | None:
        seen.append((prompt_id, wait_s))
        return db.get_pending_prompt(prompt_id)

    monkeypatch.setattr(server_module, "_bounded_prompt_wait", _spy)
    resp = await shell_wait_route(ShellWaitRequest(prompt_id=pid, agent_id="test-agent", wait_s=3))
    assert resp.state == "waiting"
    assert seen == [(pid, 3.0)]


# --- issue #119: shell_execute(approval_wait_s) -------------------------------


@pytest.mark.parametrize(
    ("requested", "elapsed", "expected"),
    [
        (5, 0, 5),
        (9999, 0, MAX_WAIT_S),  # clamp to MAX_WAIT_S
        (15, 10, 8),  # deadline 18 minus elapsed
        (15, 18, 0),  # deadline reached: single check
        (15, 30, 0),  # floored at 0
        (0, 0, 0),
        (-3, 0, 0),
    ],
)
def test_approval_wait_budget(requested: float, elapsed: float, expected: float) -> None:
    assert server_module._approval_wait_budget(requested, elapsed) == pytest.approx(expected)


def _row(**overrides: object) -> dict:
    row: dict = {
        "approve_decision": None,
        "approve_token": None,
        "consumed_at": None,
        "expires_at": "9999-12-31T00:00:00+00:00",
    }
    row.update(overrides)
    return row


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        (None, "expired"),  # swept by cleanup
        (_row(), "waiting"),
        (_row(approve_decision="approve_once", approve_token="t"), "approved"),
        (_row(approve_decision="deny"), "denied"),
        (
            _row(approve_decision="approve_once", approve_token="t", consumed_at="2026-01-01"),
            "consumed",
        ),
        (_row(expires_at="2000-01-01T00:00:00+00:00"), "expired"),
    ],
)
def test_execute_prompt_state_mapping(row: dict | None, expected: str) -> None:
    assert server_module._execute_prompt_state(row) == expected


async def test_wait_on_prompt_near_deadline_checks_once_without_sleeping(
    db: Persistence, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Request entered execute_route 18.5s ago: the budget is spent, so one read, no sleep."""
    pid = _make_prompt(db, tmp_path)
    reads: list[str] = []
    original = db.get_pending_prompt

    def _counting(prompt_id: str) -> dict | None:
        reads.append(prompt_id)
        return original(prompt_id)

    async def _no_sleep(_delay: float) -> None:
        raise AssertionError("the wait slept although the deadline was spent")

    monkeypatch.setattr(db, "get_pending_prompt", _counting)
    monkeypatch.setattr(server_module.asyncio, "sleep", _no_sleep)
    prompt = server_module.ExecutePromptInfo(
        id=pid,
        raw_cmd="mytool --flag",
        template="mytool --flag",
        category=None,
        tier=3,
        why="w",
        next_steps="n",
    )
    resp = server_module.ExecuteResponse(
        decision="prompt_required",
        tier=3,
        matched_rule=None,
        exit_code=None,
        stdout="",
        stderr="",
        stdout_full_path=None,
        stderr_full_path=None,
        duration_ms=0,
        telemetry_id="t",
        prompt=prompt,
    )
    out = await server_module._wait_on_prompt(resp, prompt, 15, time.monotonic() - 18.5)
    assert reads == [pid]
    assert out.decision == "prompt_required"
    assert out.prompt is not None
    assert out.prompt.state == "waiting"
    assert out.prompt.waited_s is not None
    assert out.prompt.waited_s < 1


# --- issue #112: approve_once then shell_wait ----------------------------------


async def test_approved_prompt_waits_as_approved_with_created_at(
    db: Persistence, tmp_path: Path
) -> None:
    pid = _make_prompt(db, tmp_path)
    before = server_module._prompt_detail(db.get_pending_prompt(pid) or {})
    assert before.created_at is not None

    outcome = db.decide_prompt(prompt_id=pid, decision="approve_once", approver_agent_id="boss")
    assert outcome.token is not None

    echo = server_module._prompt_detail(db.get_pending_prompt(pid) or {})
    assert echo.created_at == before.created_at
    assert echo.expires_at is not None
    assert echo.consumed_at is None
    listed = {r["id"]: r for r in db.list_pending_prompts(include_resolved=True)}
    assert listed[pid]["created_at"] == before.created_at

    resp = await shell_wait_route(ShellWaitRequest(prompt_id=pid, agent_id="test-agent", wait_s=0))
    assert resp.state == "approved"
    assert resp.approve_token == outcome.token


async def test_past_expiry_still_waits_as_expired(db: Persistence, tmp_path: Path) -> None:
    pid = _make_prompt(db, tmp_path)
    db.decide_prompt(prompt_id=pid, decision="approve_once", approver_agent_id="boss")
    with db._write_conn() as conn:
        conn.execute(
            "UPDATE pending_prompts SET expires_at = ? WHERE id = ?",
            ("2000-01-01T00:00:00+00:00", pid),
        )
    resp = await shell_wait_route(ShellWaitRequest(prompt_id=pid, agent_id="test-agent", wait_s=0))
    assert resp.state == "expired"
    assert resp.approve_token is None
