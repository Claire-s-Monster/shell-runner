"""The MCP decision/revoke tools stay listed and always refuse (#183).

The autouse _human_peer seam is ACTIVE here on purpose: the refusal must not depend on it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import shell_runner.server as srv
from shell_runner import peer_auth
from shell_runner.persistence import Persistence


@pytest.fixture(autouse=True)
def _fresh_db(fresh_db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shell_runner.server.db", Persistence(db_path=fresh_db))


@pytest.fixture(autouse=True)
def _routes_never_called(monkeypatch: pytest.MonkeyPatch) -> None:
    async def boom(*_a: object, **_kw: object) -> None:
        raise AssertionError("a human-only route was reached from MCP")

    for name in ("approve_route", "revoke_script_approval_route", "revoke_extra_path_dir_route"):
        monkeypatch.setattr(srv, name, boom)


def _call(name: str, arguments: dict[str, Any]) -> dict:
    resp = TestClient(srv.app).post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    )
    assert resp.status_code == 200
    return json.loads(resp.json()["result"]["content"][0]["text"])


def test_tools_stay_listed() -> None:
    resp = TestClient(srv.app).post(
        "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    )
    names = {t["name"] for t in resp.json()["result"]["tools"]}
    assert {
        "shell_approve_pending",
        "shell_revoke_script_approval",
        "shell_revoke_extra_path_dir",
    } <= names


def test_shell_approve_pending_refuses() -> None:
    pid = srv.db.create_pending_prompt(
        agent_id="test-agent",
        cwd="/tmp",
        raw_cmd="pip install requests",
        normalized_template="pip install <pkg>",
        command_tier=4,
        matched_rule_category="package",
        decision_path=["T4 match"],
    )
    for decision in ("approve_once", "deny"):
        out = _call(
            "shell_approve_pending",
            {"prompt_id": pid, "decision": decision, "approver_agent_id": "primary"},
        )
        assert out == {"error": peer_auth.HUMAN_ONLY_DETAIL, "human_only": True}
    row = srv.db.get_pending_prompt(pid)
    assert row is not None
    assert row["approve_decision"] is None
    assert srv.db.get_deny_ban("pip install requests") is None


@pytest.mark.parametrize("name", [["shell_approve_pending"], {"a": 1}])
def test_unhashable_tool_name_is_an_unknown_tool_not_an_internal_error(name: Any) -> None:
    resp = TestClient(srv.app).post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": {}},
        },
    )
    assert resp.status_code == 200
    assert "human_only" not in resp.text


def test_shell_revoke_script_approval_refuses() -> None:
    out = _call("shell_revoke_script_approval", {"id": 1, "approver_agent_id": "primary"})
    assert out["human_only"] is True


def test_shell_revoke_extra_path_dir_refuses(tmp_path: Path) -> None:
    d = tmp_path / "bin"
    d.mkdir()
    row, _ = srv.db.add_extra_path_dir(str(d), added_by="banner")
    out = _call("shell_revoke_extra_path_dir", {"id": row["id"], "approver_agent_id": "primary"})
    assert out["human_only"] is True
    assert [r["id"] for r in srv.db.list_extra_path_dirs()] == [row["id"]]


def test_refusal_even_with_invalid_arguments() -> None:
    assert _call("shell_approve_pending", {})["human_only"] is True
