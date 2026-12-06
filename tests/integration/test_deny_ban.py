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
    assert row["denied_by"] == "primary"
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


def test_whitespace_variant_is_still_banned(client: TestClient, tmp_path: Path) -> None:
    _banned_prompt(client, tmp_path)
    assert _execute(client, tmp_path, command="  expr   40\t+  2 ")["decision"] == "denied"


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


def test_revoke_requires_a_primary_identity_and_an_existing_ban(
    client: TestClient, tmp_path: Path
) -> None:
    _banned_prompt(client, tmp_path)
    body = {"command": COMMAND}
    assert client.post("/deny_bans/revoke", json=body).status_code == 403
    agent_body = {**body, "approver_agent_id": AGENT}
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


def test_classify_reports_banned(client: TestClient, tmp_path: Path) -> None:
    body = {"command": COMMAND, "cwd": str(tmp_path), "agent_id": AGENT}
    assert client.post("/classify", json=body).json()["banned"] is False
    _banned_prompt(client, tmp_path)
    data = client.post("/classify", json=body).json()
    assert data["banned"] is True
    assert data["decision_preview"] == "would_deny"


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
