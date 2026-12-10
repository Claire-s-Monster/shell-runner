"""A prompt is bound to its creator by a per-prompt capability, not by agent_id (#183).

shell_wait(prompt_id) and the approve_token run both require the wait_secret that only the
creating shell_execute call received. Marked real_wait_secret: no test seam.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import shell_runner.server as srv
from shell_runner.models import ExecuteResponse, ShellWaitRequest
from shell_runner.persistence import Persistence, secret_sha
from shell_runner.server import app, shell_wait_route

pytestmark = pytest.mark.real_wait_secret

SECRET = "s3cret-capability"


@pytest.fixture(autouse=True)
def _fresh_db(fresh_db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shell_runner.server.db", Persistence(db_path=fresh_db))


def _approved_prompt(
    cwd: str, *, secret: str | None = SECRET, command: str = "echo approved"
) -> tuple[str, str]:
    pid = srv.db.create_pending_prompt(
        agent_id="victim",
        cwd=cwd,
        raw_cmd=command,
        normalized_template="echo <word>",
        command_tier=4,
        matched_rule_category=None,
        decision_path=["T4 match"],
        wait_secret_sha=secret_sha(secret) if secret else None,
    )
    token = srv.db.approve_prompt(
        prompt_id=pid, decision="approve_once", approver_agent_id="banner"
    )
    assert token
    return pid, token


async def test_shell_wait_needs_the_creators_secret(tmp_path: Path) -> None:
    pid, token = _approved_prompt(str(tmp_path))
    for secret in (None, "", "guess"):
        resp = await shell_wait_route(
            ShellWaitRequest(prompt_id=pid, agent_id="victim", wait_s=0, wait_secret=secret)
        )
        assert resp.state == "error"
        assert resp.approve_token is None  # knowing prompt id and agent_id is not enough
    ok = await shell_wait_route(
        ShellWaitRequest(prompt_id=pid, agent_id="victim", wait_s=0, wait_secret=SECRET)
    )
    assert ok.state == "approved"
    assert ok.approve_token == token


async def test_shell_wait_refuses_a_prompt_that_has_no_secret(tmp_path: Path) -> None:
    pid, _ = _approved_prompt(str(tmp_path), secret=None)
    resp = await shell_wait_route(
        ShellWaitRequest(prompt_id=pid, agent_id="victim", wait_s=0, wait_secret="x")
    )
    assert resp.state == "error"


def test_the_token_run_needs_the_secret_and_a_wrong_one_does_not_burn_it(tmp_path: Path) -> None:
    client = TestClient(app)
    _pid, token = _approved_prompt(str(tmp_path))
    body = {
        "command": "echo approved",
        "cwd": str(tmp_path),
        "agent_id": "victim",
        "approve_token": token,
    }
    for extra in ({}, {"wait_secret": "guess"}):
        resp = client.post("/execute", json={**body, **extra})
        assert resp.status_code == 403
    good = client.post("/execute", json={**body, "wait_secret": SECRET})
    assert good.status_code == 200
    assert good.json()["decision"] == "executed"


def test_the_tokenless_reissue_needs_the_secret_and_a_wrong_one_leaves_the_grant_unspent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ran: list[str] = []

    async def fake_run(req: Any, *_a: Any, **_kw: Any) -> ExecuteResponse:
        ran.append(req.command)
        return ExecuteResponse(
            decision="executed",
            tier=4,
            matched_rule=None,
            exit_code=0,
            stdout="",
            stderr="",
            stdout_full_path=None,
            stderr_full_path=None,
            duration_ms=0,
            telemetry_id="t",
        )

    monkeypatch.setattr(srv, "_execute_approved_command", fake_run)
    client = TestClient(app)
    pid, _token = _approved_prompt(str(tmp_path), command="pip install requests")
    body = {"command": "pip install requests", "cwd": str(tmp_path), "agent_id": "victim"}
    for extra in ({}, {"wait_secret": ""}, {"wait_secret": "guess"}):
        resp = client.post("/execute", json={**body, **extra})
        assert resp.status_code == 403  # same refusal as an unknown token
    row = srv.db.get_pending_prompt(pid)
    assert row is not None
    assert row["consumed_at"] is None  # the grant was not burned
    good = client.post("/execute", json={**body, "wait_secret": SECRET})
    assert good.status_code == 200
    assert good.json()["decision"] == "executed"
    assert ran == ["pip install requests"]  # only the creator's re-issue ran it, once
    again = client.post("/execute", json={**body, "wait_secret": SECRET})
    assert again.json()["decision"] == "prompt_required"  # single use


def _mcp(client: TestClient, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    resp = client.post(
        "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    )
    assert resp.status_code == 200
    return resp.json()["result"]


def _call(client: TestClient, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    result = _mcp(client, "tools/call", {"name": name, "arguments": arguments})
    return json.loads(result["content"][0]["text"])


def test_tools_list_advertises_wait_secret() -> None:
    tools = {t["name"]: t for t in _mcp(TestClient(app), "tools/list")["tools"]}
    for name in ("shell_execute", "shell_wait"):
        assert "wait_secret" in tools[name]["inputSchema"]["properties"]


@pytest.fixture
def fake_run(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    ran: list[str] = []

    async def run(req: Any, *_a: Any, **_kw: Any) -> ExecuteResponse:
        ran.append(req.command)
        return ExecuteResponse(
            decision="executed",
            tier=4,
            matched_rule=None,
            exit_code=0,
            stdout="",
            stderr="",
            stdout_full_path=None,
            stderr_full_path=None,
            duration_ms=0,
            telemetry_id="t",
        )

    monkeypatch.setattr(srv, "_execute_approved_command", run)
    return ran


def test_mcp_reissue_with_the_secret_runs_and_without_it_says_what_is_missing(
    tmp_path: Path, fake_run: list[str]
) -> None:
    client = TestClient(app)
    args = {"command": "pip install requests", "cwd": str(tmp_path), "agent_id": "a1"}

    first = _call(client, "shell_execute", args)
    secret = first["prompt"]["wait_secret"]
    pid = first["prompt"]["id"]
    assert secret
    assert srv.db.approve_prompt(prompt_id=pid, decision="approve_once", approver_agent_id="banner")

    missing = _call(client, "shell_execute", args)  # the stale-tool-list case: no secret sent
    assert missing["error"] == srv._MISSING_WAIT_SECRET_DETAIL
    assert "wait_secret" in missing["error"]
    assert "/mcp" in missing["error"]
    wrong = _call(client, "shell_execute", {**args, "wait_secret": "guess"})
    assert wrong["error"] == srv._BAD_TOKEN_DETAIL
    row = srv.db.get_pending_prompt(pid)
    assert row is not None
    assert row["consumed_at"] is None  # the grant stays unspent
    assert fake_run == []

    good = _call(client, "shell_execute", {**args, "wait_secret": secret})
    assert good["decision"] == "executed"
    assert fake_run == ["pip install requests"]


def test_the_token_run_without_the_secret_gets_the_missing_secret_detail(tmp_path: Path) -> None:
    client = TestClient(app)
    _pid, token = _approved_prompt(str(tmp_path))
    body = {
        "command": "echo approved",
        "cwd": str(tmp_path),
        "agent_id": "victim",
        "approve_token": token,
    }
    assert client.post("/execute", json=body).json()["detail"] == srv._MISSING_WAIT_SECRET_DETAIL
    wrong = client.post("/execute", json={**body, "wait_secret": "guess"})
    assert wrong.json()["detail"] == srv._BAD_TOKEN_DETAIL
    assert (
        client.post("/execute", json={**body, "approve_token": "nope"}).json()["detail"]
        == srv._BAD_TOKEN_DETAIL
    )


async def test_shell_wait_hints_only_when_no_secret_was_sent(tmp_path: Path) -> None:
    pid, _ = _approved_prompt(str(tmp_path))
    for prompt_id in (pid, "no-such-prompt"):  # the hint must not reveal which one exists
        bare = await shell_wait_route(
            ShellWaitRequest(prompt_id=prompt_id, agent_id="victim", wait_s=0)
        )
        assert bare.error == (
            f"prompt {prompt_id} not found for this agent_id" + srv._WAIT_NO_SECRET_HINT
        )
        assert "wait_secret" in bare.error
        assert "/mcp" in bare.error
        wrong = await shell_wait_route(
            ShellWaitRequest(prompt_id=prompt_id, agent_id="victim", wait_s=0, wait_secret="x")
        )
        assert wrong.error == f"prompt {prompt_id} not found for this agent_id"


def test_execute_hands_the_secret_only_to_the_creating_call(tmp_path: Path) -> None:
    client = TestClient(app)
    req = {"command": "pip install requests", "cwd": str(tmp_path), "agent_id": "a1"}
    first = client.post("/execute", json=req).json()["prompt"]
    again = client.post("/execute", json=req).json()["prompt"]
    assert first["wait_secret"]
    assert again["reattached"] is True
    assert again["wait_secret"] is None
    assert srv.db.wait_secret_matches(first["id"], first["wait_secret"])
    stored = srv.db.get_pending_prompt(first["id"])
    assert stored is not None
    assert first["wait_secret"] not in str(stored)  # only a digest is stored
