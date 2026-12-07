"""Integration tests for shell_wait prompt mode: the requesting agent waits for
a primary session's decision and receives the approve_token.

Uses the FastAPI TestClient (in-process ASGI) with a fresh per-test Persistence,
matching test_approve_guard.py.
"""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import shell_runner.server as srv
from shell_runner.persistence import Persistence
from shell_runner.server import app

AGENT = "waiting-agent"
COMMAND = "expr 40 + 2"  # unknown verb -> T3 prompt; harmless and fast to run


@pytest.fixture(autouse=True)
def _fresh_db_per_test(fresh_db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shell_runner.server.db", Persistence(db_path=fresh_db))
    monkeypatch.setattr("shell_runner.server.WAIT_POLL_INTERVAL_S", 0.01)


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def _execute(client: TestClient, cwd: Path, **extra: object) -> dict:
    body = {"command": COMMAND, "cwd": str(cwd), "agent_id": AGENT, **extra}
    resp = client.post("/execute", json=body)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _on_poll(
    monkeypatch: pytest.MonkeyPatch,
    action: Callable[[str], object] | None = None,
    at: int = 1,
) -> dict[str, int]:
    """Run action(prompt_id) once, just before the at-th get_pending_prompt read.

    Returns a counter ({"n": reads so far}); action may be None to only count reads.
    """
    original = srv.db.get_pending_prompt
    reads = {"n": 0}

    def hooked(prompt_id: str) -> dict | None:
        reads["n"] += 1
        if action is not None and reads["n"] == at:
            action(prompt_id)
        return original(prompt_id)

    monkeypatch.setattr(srv.db, "get_pending_prompt", hooked)
    return reads


def _break_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(_prompt_id: str) -> dict | None:
        raise RuntimeError("database is locked")

    monkeypatch.setattr(srv.db, "get_pending_prompt", broken)


def _expire(prompt_id: str) -> None:
    with srv.db._write_conn() as conn:
        conn.execute(
            "UPDATE pending_prompts SET expires_at = ? WHERE id = ?",
            ("2000-01-01T00:00:00+00:00", prompt_id),
        )


def _sweep(prompt_id: str) -> None:
    with srv.db._write_conn() as conn:
        conn.execute("DELETE FROM pending_prompts WHERE id = ?", (prompt_id,))


def _approve_and_consume(cwd: Path) -> Callable[[str], None]:
    def action(pid: str) -> None:
        srv.db.approve_prompt(prompt_id=pid, decision="approve_once")
        srv.db.consume_approval_by_command(raw_cmd=COMMAND, cwd=str(cwd), agent_id=AGENT)

    return action


_DECIDE: dict[str, Callable[[str], object]] = {
    "approved": lambda pid: srv.db.approve_prompt(prompt_id=pid, decision="approve_once"),
    "denied": lambda pid: srv.db.approve_prompt(prompt_id=pid, decision="deny"),
    "expired": _expire,
}


def _request_prompt(client: TestClient, cwd: Path, agent_id: str = AGENT) -> str:
    data = _execute(client, cwd, agent_id=agent_id)
    assert data["decision"] == "prompt_required"
    return data["prompt"]["id"]


def _decide(
    client: TestClient, prompt_id: str, decision: str = "approve_once", **extra: object
) -> dict:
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
    return resp.json()


def _wait(
    client: TestClient, prompt_id: str, agent_id: str | None = AGENT, wait_s: float = 0
) -> dict:
    body: dict = {"prompt_id": prompt_id, "wait_s": wait_s}
    if agent_id is not None:
        body["agent_id"] = agent_id
    resp = client.post("/tools/shell_wait", json=body)
    assert resp.status_code == 200
    return resp.json()


def test_prompt_required_carries_next_steps(client: TestClient, tmp_path: Path) -> None:
    resp = client.post(
        "/execute", json={"command": COMMAND, "cwd": str(tmp_path), "agent_id": AGENT}
    )
    prompt = resp.json()["prompt"]
    assert prompt["id"] in prompt["next_steps"]
    assert "shell_wait(prompt_id=" in prompt["next_steps"]
    assert "shell_approve_pending" in prompt["next_steps"]


def test_prompt_required_next_steps_say_wait_for_the_banner(
    client: TestClient, tmp_path: Path
) -> None:
    """Issue #176: agents re-issue the identical call with approval_wait_s, silently."""
    resp = client.post(
        "/execute", json={"command": COMMAND, "cwd": str(tmp_path), "agent_id": AGENT}
    )
    steps = resp.json()["prompt"]["next_steps"]
    assert "approval_wait_s=15" in steps
    assert "Re-issue the identical shell_execute call" in steps
    assert "desktop banner" in steps
    assert "silently" in steps
    assert "do not give up early" in steps


def test_waiting_next_steps_say_keep_waiting_silently(client: TestClient, tmp_path: Path) -> None:
    prompt = _execute(client, tmp_path, approval_wait_s=0.05)["prompt"]
    assert prompt["state"] == "waiting"
    steps = prompt["next_steps"]
    assert "Re-issue the identical call" in steps
    assert "with approval_wait_s=15" in steps
    assert "same approval_wait_s" not in steps
    assert "stop" in steps and "fresh prompt" in steps
    assert "desktop banner" in steps
    assert "silently" in steps
    assert "shell_approve_pending" in steps


def test_full_flow_wait_returns_token_and_execute_succeeds(
    client: TestClient, tmp_path: Path
) -> None:
    pid = _request_prompt(client, tmp_path)
    assert _wait(client, pid)["state"] == "waiting"  # before approval

    approved = _decide(client, pid)
    waited = _wait(client, pid)
    assert waited["state"] == "approved"
    assert waited["approve_token"] == approved["approve_token"]

    resp = client.post(
        "/execute",
        json={
            "command": COMMAND,
            "cwd": str(tmp_path),
            "agent_id": AGENT,
            "approve_token": waited["approve_token"],
        },
    )
    assert resp.status_code == 200
    assert resp.json()["decision"] == "executed"
    assert resp.json()["stdout"].strip() == "42"

    # Single-use: the token is spent, so the prompt no longer yields one.
    again = _wait(client, pid)
    assert again["state"] == "error"
    assert again["approve_token"] is None
    reuse = client.post(
        "/execute",
        json={
            "command": COMMAND,
            "cwd": str(tmp_path),
            "agent_id": AGENT,
            "approve_token": waited["approve_token"],
        },
    )
    assert reuse.status_code == 403


def test_wait_unblocks_when_approved_during_the_wait(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid = _request_prompt(client, tmp_path)
    # at=3: past the ownership check and the first poll, so the decision lands mid-wait
    _on_poll(monkeypatch, _DECIDE["approved"], at=3)
    waited = _wait(client, pid, wait_s=5)
    assert waited["state"] == "approved"
    assert waited["approve_token"]


def test_other_agent_is_rejected_and_gets_no_token(client: TestClient, tmp_path: Path) -> None:
    pid = _request_prompt(client, tmp_path)
    token = _decide(client, pid)["approve_token"]
    waited = _wait(client, pid, agent_id="some-other-agent")
    assert waited["state"] == "error"
    assert waited["approve_token"] is None
    assert token not in str(waited)
    # Indistinguishable from an unknown prompt.
    unknown = _wait(client, "no-such-prompt", agent_id="some-other-agent")
    assert unknown["error"] == waited["error"].replace(pid, "no-such-prompt")


def test_missing_agent_id_is_rejected(client: TestClient, tmp_path: Path) -> None:
    pid = _request_prompt(client, tmp_path)
    _decide(client, pid)
    waited = _wait(client, pid, agent_id=None)
    assert waited["state"] == "error"
    assert waited["approve_token"] is None


def test_denied_state(client: TestClient, tmp_path: Path) -> None:
    pid = _request_prompt(client, tmp_path)
    _decide(client, pid, "deny")
    waited = _wait(client, pid)
    assert waited["state"] == "denied"
    assert waited["approve_token"] is None


def test_unanswered_prompt_past_ttl_is_expired(client: TestClient) -> None:
    pid = srv.db.create_pending_prompt(
        agent_id=AGENT,
        cwd="/tmp",
        raw_cmd=COMMAND,
        normalized_template="expr <num> + <num>",
        command_tier=3,
        matched_rule_category=None,
        decision_path=[],
        ttl_seconds=-1,
    )
    waited = _wait(client, pid)
    assert waited["state"] == "expired"
    assert waited["approve_token"] is None


def test_approving_expired_prompt_is_refused_and_withholds_token(client: TestClient) -> None:
    pid = srv.db.create_pending_prompt(
        agent_id=AGENT,
        cwd="/tmp",
        raw_cmd=COMMAND,
        normalized_template="expr <num> + <num>",
        command_tier=3,
        matched_rule_category=None,
        decision_path=[],
        ttl_seconds=-1,
    )
    resp = client.post(  # issue #96: a closed prompt can no longer be approved
        "/approve_pending",
        json={"prompt_id": pid, "decision": "approve_template", "approver_agent_id": "primary"},
    )
    assert resp.status_code == 409
    waited = _wait(client, pid)
    assert waited["state"] == "expired"
    assert waited["approve_token"] is None


def test_swept_prompt_reports_error_not_found(client: TestClient, tmp_path: Path) -> None:
    pid = _request_prompt(client, tmp_path)
    _sweep(pid)
    assert _wait(client, pid)["state"] == "error"


def test_job_id_and_prompt_id_are_mutually_exclusive(client: TestClient) -> None:
    both = client.post(
        "/tools/shell_wait", json={"job_id": "j", "prompt_id": "p", "agent_id": AGENT}
    ).json()
    neither = client.post("/tools/shell_wait", json={}).json()
    assert both["state"] == neither["state"] == "error"
    assert "exactly one" in both["error"]


# --- issue #119: re-attach ---------------------------------------------------


def test_identical_calls_share_one_open_prompt(client: TestClient, tmp_path: Path) -> None:
    first = _request_prompt(client, tmp_path)
    second = _request_prompt(client, tmp_path)
    assert second == first
    assert [r["id"] for r in srv.db.list_pending_prompts()] == [first]


def test_reattached_call_is_tagged_in_shell_calls(client: TestClient, tmp_path: Path) -> None:
    pid = _request_prompt(client, tmp_path)
    _request_prompt(client, tmp_path)
    rows = srv.db.telemetry_query(agent_id=AGENT, decision="prompt_required")
    paths = [json.loads(r["decision_path_json"]) for r in rows]
    tagged = [p for p in paths if "reattached" in p]
    assert len(paths) == 2
    assert len(tagged) == 1
    assert tagged[0][-1] == "reattached"
    # the prompt row keeps the untagged path, so it stays the match key
    with srv.db._conn() as conn:
        stored = conn.execute(
            "SELECT decision_path_json FROM pending_prompts WHERE id = ?", (pid,)
        ).fetchone()[0]
    assert "reattached" not in json.loads(stored)
    assert _request_prompt(client, tmp_path) == pid


def test_response_reports_reattached(client: TestClient, tmp_path: Path) -> None:
    body = {"command": COMMAND, "cwd": str(tmp_path), "agent_id": AGENT}
    first = client.post("/execute", json=body).json()["prompt"]
    second = client.post("/execute", json=body).json()["prompt"]
    assert (first["reattached"], second["reattached"]) == (False, True)


# --- issue #119: approval_wait_s ----------------------------------------------


def _spy_wait(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    seen: list[float] = []

    async def _spy(prompt_id: str, wait_s: float) -> dict | None:
        seen.append(wait_s)
        return srv.db.get_pending_prompt(prompt_id)

    monkeypatch.setattr(srv, "_bounded_prompt_wait", _spy)
    return seen


def test_omitted_or_zero_wait_returns_at_once(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _spy_wait(monkeypatch)
    for extra in ({}, {"approval_wait_s": 0}):
        prompt = _execute(client, tmp_path, **extra)["prompt"]
        assert prompt["state"] is None
        assert prompt["waited_s"] is None
        assert "shell_wait(prompt_id=" in prompt["next_steps"]
    assert seen == []


def test_wait_is_clamped_to_max_wait(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _spy_wait(monkeypatch)
    prompt = _execute(client, tmp_path, approval_wait_s=9999)["prompt"]
    assert seen == [float(srv.MAX_WAIT_S)]
    assert prompt["state"] == "waiting"


def test_exhausted_deadline_means_single_check(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(srv, "APPROVAL_WAIT_DEADLINE_S", 0)
    seen = _spy_wait(monkeypatch)
    prompt = _execute(client, tmp_path, approval_wait_s=5)["prompt"]
    assert seen == [0.0]
    assert prompt["state"] == "waiting"


_REAL_TIME = srv.time


class _FakeTime:
    """server.py's `time` module with a monotonic clock the test can advance."""

    def __init__(self) -> None:
        self.offset = 0.0

    def monotonic(self) -> float:
        return _REAL_TIME.monotonic() + self.offset

    def __getattr__(self, name: str) -> object:
        return getattr(_REAL_TIME, name)


def test_deadline_counts_classify_queue_time(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Classify queued 18.5s under the admission cap: the wait is a single check, no sleep."""
    clock = _FakeTime()
    original_classify = srv.offload.classify_async

    async def _slow_classify(command: str, cwd: str, agent_id: str, **kw: Any) -> Any:
        clock.offset += 18.5
        return await original_classify(command, cwd, agent_id, **kw)

    monkeypatch.setattr(srv, "time", clock)
    monkeypatch.setattr(srv.offload, "classify_async", _slow_classify)
    reads = _on_poll(monkeypatch)
    prompt = _execute(client, tmp_path, approval_wait_s=5)["prompt"]
    assert prompt["state"] == "waiting"
    assert prompt["waited_s"] < 1
    assert reads["n"] == 1


def test_saturated_semaphore_returns_waiting_immediately(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(srv, "_wait_semaphore", asyncio.Semaphore(0))
    prompt = _execute(client, tmp_path, approval_wait_s=5)["prompt"]
    assert prompt["state"] == "waiting"
    assert prompt["waited_s"] < 1
    assert prompt["slots_busy"] is True
    assert 1 <= prompt["retry_after_s"] <= 15
    assert "retry_after_s" in prompt["next_steps"]
    assert "re-issue immediately" not in prompt["next_steps"].lower()


def test_busy_retry_after_grows_and_is_capped(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(srv, "_wait_semaphore", asyncio.Semaphore(0))
    srv._busy_hits.clear()
    delays = [
        _execute(client, tmp_path, approval_wait_s=5)["prompt"]["retry_after_s"] for _ in range(7)
    ]
    assert delays[1] > delays[0]
    assert delays[3] > delays[1]
    assert all(d <= 15 for d in delays)
    assert delays[-1] >= 12  # 1,2,4,8,15,15,15 plus jitter, capped
    srv._busy_hits.clear()


def test_free_slot_resets_the_busy_backoff(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    srv._busy_hits.clear()
    with monkeypatch.context() as m:
        m.setattr(srv, "_wait_semaphore", asyncio.Semaphore(0))
        _execute(client, tmp_path, approval_wait_s=5)
        _execute(client, tmp_path, approval_wait_s=5)
    assert srv._busy_hits
    prompt = _execute(client, tmp_path, approval_wait_s=0.05)["prompt"]
    assert prompt["slots_busy"] is False
    assert prompt["retry_after_s"] is None
    assert not srv._busy_hits


def test_expired_prompt_reissue_opens_a_fresh_prompt(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _on_poll(monkeypatch, _DECIDE["expired"])
    first = _execute(client, tmp_path, approval_wait_s=5)["prompt"]
    assert first["state"] == "expired"
    assert "re-issue" in first["next_steps"].lower()
    second = _execute(client, tmp_path)
    assert second["decision"] == "prompt_required"
    assert second["prompt"]["id"] != first["id"]
    assert second["prompt"]["reattached"] is False
    assert "re-issue the identical" in second["prompt"]["next_steps"]
    assert "stop on 'denied'" in second["prompt"]["next_steps"]


def test_shell_wait_busy_slots_back_off(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid = _request_prompt(client, tmp_path)
    srv._busy_hits.clear()
    monkeypatch.setattr(srv, "_wait_semaphore", asyncio.Semaphore(0))
    first = _wait(client, pid, wait_s=5)
    second = _wait(client, pid, wait_s=5)
    assert first["state"] == "waiting"
    assert first["slots_busy"] is True
    assert second["retry_after_s"] > first["retry_after_s"] >= 1
    assert second["retry_after_s"] <= 15
    assert "retry_after_s" in second["next_steps"]
    srv._busy_hits.clear()


def test_shell_wait_reports_a_ban_over_an_expired_prompt(
    client: TestClient, tmp_path: Path
) -> None:
    pid = _request_prompt(client, tmp_path)
    _expire(pid)
    srv.db.approve_prompt(prompt_id=pid, decision="deny")  # ban recorded, expired row unchanged
    assert srv.db.get_deny_ban(COMMAND) is not None

    data = _wait(client, pid)
    assert data["state"] == "denied"
    assert data["approve_token"] is None
    assert "Stop" in data["next_steps"]
    assert "fresh prompt" not in data["next_steps"]
    assert "Re-issue the identical" not in data["next_steps"]


def test_no_wait_return_reports_a_ban_that_committed_during_prompt_creation(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = srv.db.get_deny_ban
    calls = {"n": 0}

    def late_ban(command: str) -> dict | None:
        calls["n"] += 1
        if calls["n"] == 1:
            return real(command)  # the check before the prompt is created: no ban yet
        return {"denied_at": "2026-01-01T00:00:00+00:00", "prompt_id": "other"}

    monkeypatch.setattr(srv.db, "get_deny_ban", late_ban)
    data = _execute(client, tmp_path)
    assert data["decision"] == "denied"
    assert data["prompt"] is None


def test_short_wait_without_decision_is_waiting(client: TestClient, tmp_path: Path) -> None:
    data = _execute(client, tmp_path, approval_wait_s=0.05)
    prompt = data["prompt"]
    assert data["decision"] == "prompt_required"
    assert prompt["state"] == "waiting"
    waited_s = prompt["waited_s"]
    assert isinstance(waited_s, float)
    assert 0 <= waited_s < 1
    assert f"re-attaches to prompt {prompt['id']}" in prompt["next_steps"]
    assert "approval_wait_s" in prompt["next_steps"]
    assert "shell_wait" not in prompt["next_steps"]


def test_wait_reports_approved_without_executing_or_consuming(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _on_poll(monkeypatch, _DECIDE["approved"])
    data = _execute(client, tmp_path, approval_wait_s=5)
    assert data["decision"] == "prompt_required"
    assert data["stdout"] == ""
    assert data["prompt"]["state"] == "approved"
    row = srv.db.get_pending_prompt(data["prompt"]["id"])
    assert row is not None
    assert row["approve_token"]
    assert row["approve_token"] not in json.dumps(data)
    assert row["consumed_at"] is None


def test_wait_reports_consumed(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _on_poll(monkeypatch, _approve_and_consume(tmp_path))  # a concurrent identical call used it
    data = _execute(client, tmp_path, approval_wait_s=5)
    assert data["decision"] == "prompt_required"
    assert data["prompt"]["state"] == "consumed"


def test_db_error_during_wait_still_returns_the_prompt(
    client: TestClient,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _break_reads(monkeypatch)
    with caplog.at_level("WARNING", logger="shell_runner.server"):
        data = _execute(client, tmp_path, approval_wait_s=5)
    pid = data["prompt"]["id"]
    assert data["decision"] == "prompt_required"
    assert pid
    assert data["prompt"]["state"] is None  # unwaited response, as without approval_wait_s
    assert data["prompt"]["waited_s"] is None
    assert "shell_wait(prompt_id=" in data["prompt"]["next_steps"]
    assert [r["id"] for r in srv.db.list_pending_prompts()] == [pid]
    assert any(pid in r.getMessage() for r in caplog.records if r.levelname == "WARNING")


@pytest.mark.parametrize(
    ("state", "decision", "needle"),
    [
        ("approved", "prompt_required", "Re-issue the identical shell_execute call"),
        ("denied", "denied", "Stop: do not re-issue"),
        ("expired", "prompt_required", "expired before a decision. Re-issue the identical call"),
    ],
)
def test_next_steps_for_decided_states(
    client: TestClient,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    state: str,
    decision: str,
    needle: str,
) -> None:
    _on_poll(monkeypatch, _DECIDE[state])
    data = _execute(client, tmp_path, approval_wait_s=5)
    prompt = data["prompt"]
    assert data["decision"] == decision
    assert prompt["state"] == state
    assert needle in prompt["next_steps"]
    assert "shell_wait" not in prompt["next_steps"]
    assert "approve_token" not in prompt["next_steps"]


def test_next_steps_when_approved_mention_detach(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _on_poll(monkeypatch, _DECIDE["approved"])
    prompt = _execute(client, tmp_path, approval_wait_s=5)["prompt"]
    assert prompt["state"] == "approved"
    assert "detach and approval_wait_s" in prompt["next_steps"]


def test_next_steps_when_consumed(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _on_poll(monkeypatch, _approve_and_consume(tmp_path))
    prompt = _execute(client, tmp_path, approval_wait_s=5)["prompt"]
    assert prompt["state"] == "consumed"
    assert prompt["next_steps"] == (
        "This approval was already used by an earlier identical call; re-issue to request "
        "a new approval."
    )


def test_wait_reports_swept_prompt_as_expired(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _on_poll(monkeypatch, _sweep)
    data = _execute(client, tmp_path, approval_wait_s=5)
    assert data["decision"] == "prompt_required"
    assert data["prompt"]["state"] == "expired"


TEMPLATE_AGENT = "focused-ghc-ci-analyzer"  # ALWAYS_APPROVE cap: a T2 template rule auto-runs


def _execute_in_thread(
    client: TestClient, cwd: Path, **extra: object
) -> tuple[threading.Thread, dict]:
    out: dict = {}
    body = {"command": COMMAND, "cwd": str(cwd), "agent_id": AGENT, **extra}

    def run() -> None:
        resp = client.post("/execute", json=body)
        out["status"], out["body"] = resp.status_code, resp.json()

    thread = threading.Thread(target=run)
    thread.start()
    return thread, out


def _join(handle: tuple[threading.Thread, dict]) -> dict:
    thread, out = handle
    thread.join(timeout=30)
    assert out.get("status") == 200, out
    return out["body"]


def _gate_waiters(monkeypatch: pytest.MonkeyPatch, n: int) -> list[threading.Event]:
    """One Event per waiter, set when that call enters the shared wait helper."""
    entered = [threading.Event() for _ in range(n)]
    pending = list(entered)
    original = srv._bounded_prompt_wait

    async def _gated(prompt_id: str, wait_s: float) -> dict | None:
        pending.pop(0).set()
        return await original(prompt_id, wait_s)

    monkeypatch.setattr(srv, "_bounded_prompt_wait", _gated)
    return entered


def _open_prompt_after(entered: list[threading.Event]) -> str:
    assert all(e.wait(timeout=10) for e in entered), "waiter(s) never entered the wait"
    return srv.db.list_pending_prompts()[0]["id"]


def test_template_approval_during_wait_keeps_running(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entered = _gate_waiters(monkeypatch, 1)
    waiter = _execute_in_thread(client, tmp_path, agent_id=TEMPLATE_AGENT, approval_wait_s=5)
    approved = _decide(client, _open_prompt_after(entered), "approve_template", promote_to_tier=2)
    assert approved["template_promoted"] is True
    assert approved["approve_token"]
    assert _join(waiter)["prompt"]["state"] == "approved"

    for _ in range(2):  # nothing is consumed: later identical calls keep running
        ran = _execute(client, tmp_path, agent_id=TEMPLATE_AGENT)
        assert ran["decision"] == "executed"
        assert ran["stdout"].strip() == "42"


def test_approve_once_wait_then_recall_runs_once(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # at=2: the first poll sees "waiting", the decision lands before the second
    _on_poll(monkeypatch, _DECIDE["approved"], at=2)
    waited = _execute(client, tmp_path, approval_wait_s=5)
    assert waited["decision"] == "prompt_required"
    assert waited["prompt"]["state"] == "approved"

    ran = _execute(client, tmp_path, approval_wait_s=5)  # identical re-call: consumes it
    assert ran["decision"] == "executed"
    assert ran["stdout"].strip() == "42"

    again = _execute(client, tmp_path)  # single use: a new prompt
    assert again["decision"] == "prompt_required"
    assert again["prompt"]["id"] != waited["prompt"]["id"]
    assert again["prompt"]["reattached"] is False


def test_deny_then_identical_recall_is_banned_until_the_ban_is_lifted(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _on_poll(monkeypatch, _DECIDE["denied"])
    denied = _execute(client, tmp_path, approval_wait_s=5)
    assert denied["decision"] == "denied"
    assert denied["prompt"]["state"] == "denied"

    again = _execute(client, tmp_path)  # issue #181: a deny is a permanent ban
    assert again["decision"] == "denied"
    assert again["prompt"] is None
    assert denied["prompt"]["id"] in again["approval_note"]

    lift = client.post(
        "/deny_bans/revoke", json={"command": COMMAND, "approver_agent_id": "primary"}
    )
    assert lift.status_code == 200
    fresh = _execute(client, tmp_path)
    assert fresh["decision"] == "prompt_required"
    assert fresh["prompt"]["id"] != denied["prompt"]["id"]
    assert fresh["prompt"]["reattached"] is False


def test_two_waiters_one_approve_once_exactly_one_runs(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Deterministic: approve only after BOTH calls are inside the shared wait helper.
    entered = _gate_waiters(monkeypatch, 2)
    first = _execute_in_thread(client, tmp_path, approval_wait_s=5)
    second = _execute_in_thread(client, tmp_path, approval_wait_s=5)
    pid = _open_prompt_after(entered)
    _decide(client, pid)  # approve_once
    waited = [_join(first), _join(second)]
    assert [w["prompt"]["id"] for w in waited] == [pid, pid]
    assert sorted(w["prompt"]["reattached"] for w in waited) == [False, True]
    assert {w["prompt"]["state"] for w in waited} <= {"approved", "consumed"}

    reruns = [_execute_in_thread(client, tmp_path) for _ in waited]  # concurrent, no wait
    results = [_join(r) for r in reruns]
    executed = [r for r in results if r["decision"] == "executed"]
    assert len(executed) == 1
    other = next(r for r in results if r["decision"] != "executed")
    assert other["decision"] == "prompt_required"
    assert other["prompt"]["id"] != pid  # a consumed prompt is never re-attached
