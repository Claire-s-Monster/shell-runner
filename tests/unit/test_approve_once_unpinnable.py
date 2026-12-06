"""approve_once never depends on pinnability (issue #177).

A command whose script content cannot be bound (UNPINNABLE) is refused every reusable
and approve_script approval, but approve_once must still apply and let the command run
once, with the token or by a token-less retry.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from shell_runner import executor, script_pin
from shell_runner import server as srv
from shell_runner.models import ExecuteResponse
from shell_runner.persistence import Persistence

AGENT = "focused-code-modifier"  # AUTO_CAPPED cap
# the live #177 shape: -p WorkingDirectory= makes the command unpinnable
SDRUN = (
    "systemd-run --user --unit=sr-banner-test -p WorkingDirectory={tmp} "
    "-E PYTHONPATH={tmp}/src /usr/bin/python3 -m pkg"
)
COMMANDS = [SDRUN, 'python3 -m "$MOD"', "python3 -m pkg"]


@pytest.fixture(autouse=True)
def db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Persistence:
    fresh = Persistence(db_path=tmp_path / "test.sqlite3")
    monkeypatch.setattr(srv, "db", fresh)
    monkeypatch.setattr(executor, "_CWD_ROOTS", [tmp_path.resolve()])
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    (pkg / "__main__.py").write_text("print('ran-177')\n")
    return fresh


@pytest.fixture
def client() -> TestClient:
    return TestClient(srv.app)


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    recorded: list[Any] = []

    async def _spy(req: Any, ctx: Any, *args: Any, **kwargs: Any) -> ExecuteResponse:
        recorded.append(req)
        return ExecuteResponse(
            decision="executed",
            tier=ctx.final_tier,
            matched_rule=None,
            exit_code=0,
            stdout="",
            stderr="",
            stdout_full_path=None,
            stderr_full_path=None,
            duration_ms=0,
            telemetry_id="spy",
        )

    monkeypatch.setattr(srv, "_dispatch_approved", _spy)
    return recorded


def _execute(client: TestClient, command: str, cwd: Path, **extra: str) -> dict:
    body = {"command": command, "cwd": str(cwd), "agent_id": AGENT, **extra}
    resp = client.post("/execute", json=body)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _approve(client: TestClient, prompt_id: str, decision: str) -> Any:
    return client.post(
        "/approve_pending",
        json={"prompt_id": prompt_id, "decision": decision, "approver_agent_id": "primary"},
    )


def _prompt(client: TestClient, command: str, cwd: Path) -> dict:
    first = _execute(client, command, cwd)
    assert first["decision"] == "prompt_required", first
    return first["prompt"]


@pytest.mark.parametrize("template", [SDRUN, 'python3 -m "$MOD"'])
def test_prompt_is_stored_unpinnable(
    client: TestClient, db: Persistence, tmp_path: Path, template: str
) -> None:
    prompt = _prompt(client, template.format(tmp=tmp_path), tmp_path)
    row = db.get_pending_prompt(prompt["id"])
    assert row is not None
    assert row["script_sha256"] == script_pin.UNPINNABLE


@pytest.mark.parametrize("template", COMMANDS)
def test_approve_once_then_token_executes(
    client: TestClient, calls: list[Any], tmp_path: Path, template: str
) -> None:
    command = template.format(tmp=tmp_path)
    prompt = _prompt(client, command, tmp_path)
    resp = _approve(client, prompt["id"], "approve_once")
    assert resp.status_code == 200, resp.text
    token = resp.json()["approve_token"]
    assert token
    ran = _execute(client, command, tmp_path, approve_token=token)
    assert ran["decision"] == "executed", ran
    assert [c.command for c in calls] == [command]


@pytest.mark.parametrize("template", COMMANDS)
def test_approve_once_tokenless_retry_executes(
    client: TestClient, calls: list[Any], tmp_path: Path, template: str
) -> None:
    command = template.format(tmp=tmp_path)
    prompt = _prompt(client, command, tmp_path)
    assert _approve(client, prompt["id"], "approve_once").status_code == 200
    assert _execute(client, command, tmp_path)["decision"] == "executed"
    assert len(calls) == 1


@pytest.mark.parametrize("template", [SDRUN, 'python3 -m "$MOD"'])
def test_approve_script_still_refused_with_pin_message(
    client: TestClient, db: Persistence, calls: list[Any], tmp_path: Path, template: str
) -> None:
    command = template.format(tmp=tmp_path)
    prompt = _prompt(client, command, tmp_path)
    resp = _approve(client, prompt["id"], "approve_script")
    assert resp.status_code == 403
    assert "can't be pinned" in resp.json()["detail"]
    row = db.get_pending_prompt(prompt["id"])
    assert row is not None
    assert row["approved_at"] is None
    assert _execute(client, command, tmp_path)["decision"] == "prompt_required"
    assert calls == []
    # approve_once on the same prompt still works afterwards
    assert _approve(client, prompt["id"], "approve_once").status_code == 200


def test_unpinnable_approve_once_runs_for_real(
    client: TestClient, db: Persistence, tmp_path: Path
) -> None:
    command = 'M=pkg; python3 -m "$M"'
    prompt = _prompt(client, command, tmp_path)
    assert "UNPINNABLE" in prompt["why"]
    row = db.get_pending_prompt(prompt["id"])
    assert row is not None
    assert row["script_sha256"] == script_pin.UNPINNABLE
    assert _approve(client, prompt["id"], "approve_once").status_code == 200
    ran = _execute(client, command, tmp_path)
    assert ran["decision"] == "executed", ran
    assert ran["exit_code"] == 0
    assert "ran-177" in ran["stdout"]
