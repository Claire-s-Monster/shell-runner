"""A denied command is banned permanently, for every agent and cwd (issue #181)."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import shell_runner.server as srv
from shell_runner.persistence import Persistence, command_key
from shell_runner.server import app

AGENT = "ban-agent"
COMMAND = "expr 40 + 2"  # unknown verb -> T3 prompt


@pytest.fixture(autouse=True)
def _fresh_db(fresh_db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shell_runner.server.db", Persistence(db_path=fresh_db))


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def _execute(client: TestClient, cwd: Path, command: str = COMMAND, agent: str = AGENT) -> dict:
    resp = client.post("/execute", json={"command": command, "cwd": str(cwd), "agent_id": agent})
    assert resp.status_code == 200, resp.text
    return resp.json()


def _deny(client: TestClient, prompt_id: str) -> None:
    resp = client.post(
        "/approve_pending",
        json={"prompt_id": prompt_id, "decision": "deny", "approver_agent_id": "primary"},
    )
    assert resp.status_code == 200, resp.text


def _prompt_count() -> int:
    with srv.db._conn() as conn:
        return int(conn.execute("SELECT COUNT(*) FROM pending_prompts").fetchone()[0])


def _banned_prompt(client: TestClient, cwd: Path) -> str:
    pid = _execute(client, cwd)["prompt"]["id"]
    _deny(client, pid)
    return pid


def test_deny_writes_a_ban_row(client: TestClient, tmp_path: Path) -> None:
    pid = _banned_prompt(client, tmp_path)
    with srv.db._conn() as conn:
        row = conn.execute("SELECT * FROM deny_bans").fetchone()
    assert row["command_key"] == command_key(COMMAND)
    assert row["command"] == COMMAND
    assert row["cwd"] == str(tmp_path)
    assert row["prompt_id"] == pid
    assert row["denied_by"] == "banner"  # the authenticated surface (#183)
    assert row["denied_at"]


def test_identical_reissue_is_denied_for_another_agent_and_cwd(
    client: TestClient, tmp_path: Path
) -> None:
    pid = _banned_prompt(client, tmp_path)
    other_cwd = tmp_path / "other"
    other_cwd.mkdir()
    before = _prompt_count()
    data = _execute(client, other_cwd, agent="a-different-agent")
    assert data["decision"] == "denied"
    assert data["prompt"] is None
    assert pid in data["approval_note"]
    assert "denied by the user on" in data["approval_note"]
    assert "Do not retry it" in data["approval_note"]
    assert _prompt_count() == before


def test_outer_whitespace_is_ignored_but_inner_whitespace_is_not(
    client: TestClient, tmp_path: Path
) -> None:
    _banned_prompt(client, tmp_path)
    assert _execute(client, tmp_path, command="  expr 40 + 2 \n")["decision"] == "denied"
    assert _execute(client, tmp_path, command="expr  40 + 2")["decision"] == "prompt_required"


def test_a_different_command_is_not_banned(client: TestClient, tmp_path: Path) -> None:
    _banned_prompt(client, tmp_path)
    assert _execute(client, tmp_path, command="expr 40 + 3")["decision"] == "prompt_required"


def test_deny_bans_lists_and_revoke_lifts_the_ban(client: TestClient, tmp_path: Path) -> None:
    pid = _banned_prompt(client, tmp_path)
    listed = client.post("/deny_bans", json={}).json()["bans"]
    assert [b["command_key"] for b in listed] == [command_key(COMMAND)]
    assert listed[0]["prompt_id"] == pid
    assert len(client.post("/deny_bans", json={"limit": 0}).json()["bans"]) == 1  # clamped to 1
    huge = client.post("/deny_bans", json={"limit": 10**30})  # used to be an HTTP 500
    assert huge.status_code == 200, huge.text
    assert len(huge.json()["bans"]) == 1

    resp = client.post(
        "/deny_bans/revoke", json={"command": COMMAND, "approver_agent_id": "primary"}
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["revoked"] is True
    assert client.post("/deny_bans", json={}).json()["bans"] == []

    again = _execute(client, tmp_path)
    assert again["decision"] == "prompt_required"
    assert again["prompt"]["id"] != pid


def test_approve_token_for_a_banned_command_is_denied(client: TestClient, tmp_path: Path) -> None:
    first = _execute(client, tmp_path)["prompt"]["id"]
    token = srv.db.approve_prompt(prompt_id=first, decision="approve_once")
    assert token
    second = srv.db.create_pending_prompt(
        agent_id=AGENT,
        cwd=str(tmp_path),
        raw_cmd=COMMAND,
        normalized_template=COMMAND,
        command_tier=3,
        matched_rule_category=None,
        decision_path=[],
    )
    _deny(client, second)

    resp = client.post(
        "/execute",
        json={
            "command": COMMAND,
            "cwd": str(tmp_path),
            "agent_id": AGENT,
            "approve_token": token,
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["decision"] == "denied"
    assert resp.json()["stdout"] == ""


def test_revoke_by_command_key(client: TestClient, tmp_path: Path) -> None:
    _banned_prompt(client, tmp_path)
    resp = client.post(
        "/deny_bans/revoke",
        json={"command_key": command_key(COMMAND), "approver_agent_id": "primary"},
    )
    assert resp.status_code == 200
    assert _execute(client, tmp_path)["decision"] == "prompt_required"


def test_revoke_requires_a_human_peer_and_an_existing_ban(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _banned_prompt(client, tmp_path)
    from shell_runner import peer_auth

    def no_peer(_scope: object) -> str:
        raise peer_auth.HumanOnlyError(peer_auth.HUMAN_ONLY_DETAIL)

    with monkeypatch.context() as m:  # TCP: no authenticated peer (#183)
        m.setattr(peer_auth, "human_approver", no_peer)
        body = {"command": COMMAND}
        assert client.post("/deny_bans/revoke", json=body).status_code == 403
        agent_body = {**body, "approver_agent_id": "primary"}
        assert client.post("/deny_bans/revoke", json=agent_body).status_code == 403
    assert _execute(client, tmp_path)["decision"] == "denied"  # still banned
    unknown = {"command": "never denied", "approver_agent_id": "primary"}
    assert client.post("/deny_bans/revoke", json=unknown).status_code == 404
    neither = {"approver_agent_id": "primary"}
    assert client.post("/deny_bans/revoke", json=neither).status_code == 400


def test_bans_are_not_exposed_as_mcp_tools() -> None:
    from shell_runner.mcp_wrapper import TOOLS

    # An explicit allow-list: adding a tool (under any name) fails this until it is reviewed
    # as not exposing ban management.
    assert set(TOOLS) == {
        "shell_execute",
        "shell_classify",
        "shell_approve_pending",
        "shell_get_pending",
        "shell_audit",
        "shell_list_script_approvals",
        "shell_revoke_script_approval",
        "shell_list_extra_path_dirs",
        "shell_revoke_extra_path_dir",
        "shell_health",
        "shell_status",
        "shell_wait",
        "shell_monitor",
        "mcp_restart",
        "shell_kill",
    }


@pytest.mark.parametrize("extra", [{}, {"detach": True}, {"run_in_background": True}])
def test_ban_applies_to_auto_executable_tiers_too(
    client: TestClient, tmp_path: Path, extra: dict
) -> None:
    command = "echo banned-but-t1"  # T1: would auto-execute
    srv.db.create_pending_prompt(
        agent_id=AGENT,
        cwd=str(tmp_path),
        raw_cmd=command,
        normalized_template=command,
        command_tier=1,
        matched_rule_category=None,
        decision_path=[],
    )
    with srv.db._conn() as conn:
        pid = conn.execute("SELECT id FROM pending_prompts").fetchone()["id"]
    _deny(client, pid)
    resp = client.post(
        "/execute", json={"command": command, "cwd": str(tmp_path), "agent_id": "x", **extra}
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["decision"] == "denied"
    assert resp.json()["stdout"] == ""
    assert (
        client.post(
            "/classify", json={"command": command, "cwd": str(tmp_path), "agent_id": "x"}
        ).json()["banned"]
        is True
    )


def _ban_now(command: str, cwd: Path) -> None:
    """Write a ban the way a concurrent deny would."""
    with srv.db._write_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT OR REPLACE INTO deny_bans (command_key, command, cwd, prompt_id, denied_at,"
            " denied_by) VALUES (?, ?, ?, 'race', '2026-01-01T00:00:00', 'primary')",
            (command_key(command), command, str(cwd)),
        )
        conn.execute("COMMIT")


def test_ban_written_after_token_consumption_still_blocks_the_spawn(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    command = COMMAND  # T3: prompts, then runs on the token
    pid = _execute(client, tmp_path, command=command)["prompt"]["id"]
    token = srv.db.approve_prompt(prompt_id=pid, decision="approve_once")
    real = srv._approved_pin_unchanged

    def pin_validation_with_a_racing_deny(*args: object, **kwargs: object) -> bool:
        _ban_now(command, tmp_path)  # the deny commits after consumption, before the spawn
        return real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(srv, "_approved_pin_unchanged", pin_validation_with_a_racing_deny)
    resp = client.post(
        "/execute",
        json={"command": command, "cwd": str(tmp_path), "agent_id": AGENT, "approve_token": token},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["decision"] == "denied"
    assert resp.json()["stdout"] == ""  # `expr 40 + 2` would have printed 42
    # the late ban must not burn the one-shot grant: it is restored, not consumed
    assert srv.db.get_pending_prompt(pid)["consumed_at"] is None


def _prompt_and_token(client: TestClient, cwd: Path, **extra: object) -> tuple[str, str]:
    pid = client.post(
        "/execute", json={"command": COMMAND, "cwd": str(cwd), "agent_id": AGENT, **extra}
    ).json()["prompt"]["id"]
    token = srv.db.approve_prompt(prompt_id=pid, decision="approve_once")
    assert token
    return pid, token


def test_ban_during_pin_validation_does_not_open_a_fresh_prompt(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, token = _prompt_and_token(client, tmp_path)

    def pin_changed_and_banned(*_args: object, **_kwargs: object) -> bool:
        _ban_now(COMMAND, tmp_path)
        return False  # validation fails -> the code would re-prompt

    monkeypatch.setattr(srv, "_approved_pin_unchanged", pin_changed_and_banned)
    before = _prompt_count()
    resp = client.post(
        "/execute",
        json={
            "command": COMMAND,
            "cwd": str(tmp_path),
            "agent_id": AGENT,
            "approve_token": token,
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["decision"] == "denied"
    assert resp.json()["prompt"] is None
    assert _prompt_count() == before


@pytest.mark.parametrize("approve", [True, False])
def test_wait_with_an_active_ban_never_says_re_issue(
    client: TestClient, tmp_path: Path, approve: bool
) -> None:
    import asyncio
    import time

    from shell_runner.models import ExecuteResponse

    resp = ExecuteResponse(**_execute(client, tmp_path))
    assert resp.prompt is not None
    if approve:
        srv.db.approve_prompt(prompt_id=resp.prompt.id, decision="approve_once")
    _ban_now(COMMAND, tmp_path)
    waited = asyncio.run(srv._wait_on_prompt(resp, resp.prompt, 0.0, time.monotonic(), AGENT))
    assert waited.decision == "denied"
    assert waited.prompt is not None
    assert waited.prompt.state == "denied"
    steps = waited.prompt.next_steps or ""
    assert "banned" in steps
    assert "race" in steps  # names the banning prompt, not the waited one
    assert "Re-issue" not in steps


def _make_everything_t0(monkeypatch: pytest.MonkeyPatch, *, effective_only: bool = False) -> None:
    """Classify as T0; with effective_only just the effective tier is T0 (command tier kept)."""
    import dataclasses

    from shell_runner.catalog import Tier

    real = srv.offload.classify_async

    async def as_t0(*args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        cls = await real(*args, **kwargs)
        if effective_only:
            return dataclasses.replace(cls, tier=Tier.DENY)
        return dataclasses.replace(cls, tier=Tier.DENY, command_tier=Tier.DENY)

    monkeypatch.setattr(srv.offload, "classify_async", as_t0)


def _full_detach(monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi import HTTPException

    async def full() -> None:
        raise HTTPException(status_code=429, detail="detach capacity reached")

    monkeypatch.setattr(srv, "_refuse_if_detach_full", full)


def test_detached_t0_token_gets_the_t0_denial_not_the_capacity_429(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, token = _prompt_and_token(client, tmp_path, detach=True)
    _make_everything_t0(monkeypatch)
    _full_detach(monkeypatch)
    resp = client.post(
        "/execute",
        json={
            "command": COMMAND,
            "cwd": str(tmp_path),
            "agent_id": AGENT,
            "approve_token": token,
            "detach": True,
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["decision"] == "denied"


@pytest.mark.parametrize("effective_only", [False, True], ids=["both-tiers", "effective-only"])
def test_t0_beats_a_ban_on_the_token_path(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, effective_only: bool
) -> None:
    _, token = _prompt_and_token(client, tmp_path)
    _ban_now(COMMAND, tmp_path)
    _make_everything_t0(monkeypatch, effective_only=effective_only)
    resp = client.post(
        "/execute",
        json={
            "command": COMMAND,
            "cwd": str(tmp_path),
            "agent_id": AGENT,
            "approve_token": token,
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["decision"] == "denied"
    assert "denied by the user" not in body["stderr"]  # the T0 reason, not the ban note


def test_late_ban_telemetry_records_the_blocked_outcome(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, token = _prompt_and_token(client, tmp_path)
    real = srv._approved_pin_unchanged

    def banning(*args: object, **kwargs: object) -> bool:
        _ban_now(COMMAND, tmp_path)
        return real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(srv, "_approved_pin_unchanged", banning)
    resp = client.post(
        "/execute",
        json={
            "command": COMMAND,
            "cwd": str(tmp_path),
            "agent_id": AGENT,
            "approve_token": token,
        },
    )
    tid = resp.json()["telemetry_id"]
    with srv.db._conn() as conn:
        row = conn.execute(
            "SELECT decision, decision_path_json FROM shell_calls WHERE id = ?", (tid,)
        ).fetchone()
    assert row["decision"] == "denied"
    assert "deny_ban" in row["decision_path_json"]


def test_ban_during_untrusted_dirs_scan_creates_no_prompt(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = srv._untrusted_dirs_for

    def scan_with_a_racing_deny(*args: object, **kwargs: object) -> object:
        _ban_now(COMMAND, tmp_path)  # the last preparation step before the prompt is made
        return real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(srv, "_untrusted_dirs_for", scan_with_a_racing_deny)
    before = _prompt_count()
    data = _execute(client, tmp_path)
    assert data["decision"] == "denied"
    assert data["prompt"] is None
    assert _prompt_count() == before


@pytest.mark.parametrize("kind", ["approve_template", "approve_verb"])
def test_late_ban_audit_row_keeps_the_durable_rule_columns(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    pid = _execute(client, tmp_path)["prompt"]["id"]
    resp = client.post(
        "/approve_pending",
        json={
            "prompt_id": pid,
            "decision": kind,
            "approver_agent_id": "primary",
            "promote_to_tier": 2,
        },
    )
    assert resp.status_code == 200, resp.text
    real = srv._recheck_rule_epoch

    async def recheck_with_a_racing_deny(*args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        _ban_now(COMMAND, tmp_path)  # lands after the rule matched, before the spawn
        return await real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(srv, "_recheck_rule_epoch", recheck_with_a_racing_deny)
    data = _execute(client, tmp_path)
    assert data["decision"] == "denied"
    with srv.db._conn() as conn:
        row = conn.execute(
            "SELECT decision, decision_path_json, approval_rule_kind, approval_rule_id "
            "FROM shell_calls WHERE id = ?",
            (data["telemetry_id"],),
        ).fetchone()
    assert row["decision"] == "denied"
    assert "deny_ban" in row["decision_path_json"]
    assert row["approval_rule_kind"] == ("template" if kind == "approve_template" else "verb")
    assert row["approval_rule_id"] is not None


def test_ban_written_during_script_rule_pin_validation_blocks_the_spawn(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    from shell_runner.models import ExecuteRequest

    marker = tmp_path / "ran-rule"
    command = f"touch {marker}"

    def seal_with_a_racing_deny(*_args: object, **_kwargs: object) -> None:
        _ban_now(command, tmp_path)

    monkeypatch.setattr(srv, "_seal_plan_for", seal_with_a_racing_deny)
    ctx = srv._DispatchContext(
        template=command,
        command_tier=1,
        final_tier=1,
        matched_rule_pattern=None,
        matched_rule_category=None,
        decision_path=["script_rule"],
        normalizer_warnings=[],
        protected_path_match=None,
        flagged=0,
        script_stats={"x": object()},  # type: ignore[dict-item]
    )
    req = ExecuteRequest(command=command, cwd=str(tmp_path), agent_id=AGENT)
    resp = asyncio.run(srv._dispatch_approved(req, ctx, None, None, 0.0))
    assert resp.decision == "denied"
    assert not marker.exists()


def test_wait_reports_an_active_ban_over_expired_guidance(
    client: TestClient, tmp_path: Path
) -> None:
    import asyncio
    import time

    from shell_runner.models import ExecuteResponse

    resp = ExecuteResponse(**_execute(client, tmp_path))
    assert resp.prompt is not None
    with srv.db._conn() as conn:
        conn.execute("UPDATE pending_prompts SET expires_at = '2000-01-01T00:00:00+00:00'")
    _ban_now(COMMAND, tmp_path)
    waited = asyncio.run(srv._wait_on_prompt(resp, resp.prompt, 0.0, time.monotonic(), AGENT))
    assert waited.decision == "denied"
    assert waited.prompt is not None
    assert waited.prompt.state == "denied"
    assert "banned" in (waited.prompt.next_steps or "")


def test_classify_reports_banned(client: TestClient, tmp_path: Path) -> None:
    body = {"command": COMMAND, "cwd": str(tmp_path), "agent_id": AGENT}
    assert client.post("/classify", json=body).json()["banned"] is False
    _banned_prompt(client, tmp_path)
    data = client.post("/classify", json=body).json()
    assert data["banned"] is True
    assert data["decision_preview"] == "would_deny"


# --- #184: tighter deny-ban tests ------------------------------------------------------------


def _ctx(approval_id: str | None = "p-1") -> srv._DispatchContext:
    return srv._DispatchContext(
        template=COMMAND,
        command_tier=3,
        final_tier=3,
        matched_rule_pattern=None,
        matched_rule_category=None,
        decision_path=["token"],
        normalizer_warnings=[],
        protected_path_match=None,
        flagged=0,
        approval_id=approval_id,
    )


def _failing_restore(*_args: object, **_kwargs: object) -> bool:
    raise OSError("restore failed")


async def test_a_failing_restore_never_masks_a_failed_ban_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Both the ban lookup and the grant restore fail: the lookup's exception wins."""
    from shell_runner.models import ExecuteRequest

    original = RuntimeError("lookup failed")

    def lookup(_command: str) -> None:
        raise original

    monkeypatch.setattr(srv.db, "get_deny_ban", lookup)
    monkeypatch.setattr(srv.db, "restore_approval", _failing_restore)
    req = ExecuteRequest(command=COMMAND, cwd=str(tmp_path), agent_id=AGENT)
    with pytest.raises(RuntimeError) as info:
        await srv._ban_guard(req, _ctx(), None, 0.0)
    assert info.value is original
    assert "could not restore approval p-1" in caplog.text


async def test_a_failing_restore_never_masks_a_cancellation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Cancelled while the ban lookup runs and the restore fails: still CancelledError."""
    import asyncio
    import threading

    from shell_runner.models import ExecuteRequest

    started, release = threading.Event(), threading.Event()
    restores: list[str] = []

    def slow_lookup(_command: str) -> None:
        started.set()
        release.wait(5)

    def failing_restore(prompt_id: str, **_kwargs: object) -> bool:
        restores.append(prompt_id)
        raise OSError("restore failed")

    monkeypatch.setattr(srv.db, "get_deny_ban", slow_lookup)
    monkeypatch.setattr(srv.db, "restore_approval", failing_restore)
    req = ExecuteRequest(command=COMMAND, cwd=str(tmp_path), agent_id=AGENT)
    task = asyncio.create_task(srv._ban_guard(req, _ctx(), None, 0.0))
    try:
        assert await asyncio.to_thread(started.wait, 5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    finally:
        release.set()
    assert restores == ["p-1"]  # the grant restore was attempted
    assert "could not restore approval p-1" in caplog.text


async def test_ban_during_the_reprompt_scan_creates_no_replacement_prompt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The scan race inside _reprompt_script_changed (not just initial prompt creation)."""
    import time

    from shell_runner.models import ExecuteRequest

    req = ExecuteRequest(command=COMMAND, cwd=str(tmp_path), agent_id=AGENT)
    cls = await srv.offload.classify_async(COMMAND, str(tmp_path), AGENT)
    real = srv._untrusted_dirs_for

    def scan_with_a_racing_deny(*args: object, **kwargs: object) -> object:
        _ban_now(COMMAND, tmp_path)  # the last preparation step before the replacement prompt
        return real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(srv, "_untrusted_dirs_for", scan_with_a_racing_deny)
    before = _prompt_count()
    resp = await srv._reprompt_script_changed(req, cls, time.monotonic())
    assert resp.decision == "denied"
    assert resp.prompt is None
    assert _prompt_count() == before
    with srv.db._conn() as conn:
        row = conn.execute(
            "SELECT decision, decision_path_json FROM shell_calls WHERE id = ?",
            (resp.telemetry_id,),
        ).fetchone()
    assert row["decision"] == "denied"
    assert "deny_ban" in row["decision_path_json"]


async def test_reprompt_without_a_ban_creates_the_replacement_prompt(tmp_path: Path) -> None:
    """Control for the scan-race test: the same call opens a replacement prompt."""
    import time

    from shell_runner.models import ExecuteRequest

    req = ExecuteRequest(command=COMMAND, cwd=str(tmp_path), agent_id=AGENT)
    cls = await srv.offload.classify_async(COMMAND, str(tmp_path), AGENT)
    before = _prompt_count()
    resp = await srv._reprompt_script_changed(req, cls, time.monotonic())
    assert resp.decision == "prompt_required"
    assert _prompt_count() == before + 1


@pytest.mark.parametrize("kind", ["template", "verb"])
async def test_denied_by_ban_writes_the_rule_columns_on_the_audit_row(
    tmp_path: Path, kind: str
) -> None:
    """_denied_by_ban itself (not via _ban_guard) forwards cls.approval_rule to the audit row,
    so dropping that forwarding fails this test."""
    import dataclasses
    import time

    from shell_runner.classifier import ApprovalRuleMatch
    from shell_runner.models import ExecuteRequest

    req = ExecuteRequest(command=COMMAND, cwd=str(tmp_path), agent_id=AGENT)
    cls = await srv.offload.classify_async(COMMAND, str(tmp_path), AGENT)
    rule = ApprovalRuleMatch(kind, 42, "expr <n> + <n>", "honoured")
    cls = dataclasses.replace(cls, approval_rule=rule)
    _ban_now(COMMAND, tmp_path)
    ban = srv.db.get_deny_ban(COMMAND)
    assert ban is not None
    resp = await srv._denied_by_ban(req, cls, ban, None, time.monotonic())
    assert resp.decision == "denied"
    with srv.db._conn() as conn:
        row = conn.execute(
            "SELECT decision, decision_path_json, approval_rule_kind, approval_rule_id, "
            "approval_rule_text, approval_rule_outcome FROM shell_calls WHERE id = ?",
            (resp.telemetry_id,),
        ).fetchone()
    assert row["decision"] == "denied"
    assert "deny_ban" in row["decision_path_json"]
    assert (
        row["approval_rule_kind"],
        row["approval_rule_id"],
        row["approval_rule_text"],
        row["approval_rule_outcome"],
    ) == (kind, 42, "expr <n> + <n>", "honoured")


def test_deny_of_a_closed_prompt_still_bans_and_says_so(client: TestClient, tmp_path: Path) -> None:
    pid = _execute(client, tmp_path)["prompt"]["id"]
    with srv.db._conn() as conn:
        conn.execute("UPDATE pending_prompts SET consumed_at = ? WHERE id = ?", ("2020", pid))
    resp = client.post(
        "/approve_pending",
        json={"prompt_id": pid, "decision": "deny", "approver_agent_id": "primary"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["ban_written"] is True
    assert resp.json()["applied"] is True
    assert _execute(client, tmp_path)["decision"] == "denied"
