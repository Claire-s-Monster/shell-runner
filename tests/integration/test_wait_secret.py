"""A prompt is bound to its creator by a per-prompt capability, not by agent_id (#183).

shell_wait(prompt_id) and the approve_token run both require the wait_secret that only the
creating shell_execute call received. Marked real_wait_secret: no test seam.
"""

from __future__ import annotations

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
