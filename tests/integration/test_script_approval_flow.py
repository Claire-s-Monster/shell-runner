"""End-to-end approve_script flow (issue #153): real execution through the TestClient.

A script approved with approve_script runs once, then runs again without a prompt for
any agent while its content is unchanged; an edit or a revoke brings the prompt back.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import shell_runner.server as server_module
from shell_runner.persistence import Persistence
from shell_runner.server import app

AGENT_A = "focused-code-modifier"  # AUTO_CAPPED cap
AGENT_B = "focused-ghc-ci-analyzer"  # ALWAYS_APPROVE cap


@pytest.fixture(autouse=True)
def _fresh_db_per_test(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shell_runner.server.db", Persistence(db_path=tmp_path / "t.sqlite3"))
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "")


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def _run(client: TestClient, cwd: Path, agent: str = AGENT_A) -> dict:
    resp = client.post(
        "/execute", json={"command": "bash ./job.sh", "cwd": str(cwd), "agent_id": agent}
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_approve_script_end_to_end(client: TestClient, tmp_path: Path) -> None:
    script = tmp_path / "job.sh"
    script.write_text("echo first-version\n")

    prompt = _run(client, tmp_path)
    assert prompt["decision"] == "prompt_required"
    approved = client.post(
        "/approve_pending",
        json={
            "prompt_id": prompt["prompt"]["id"],
            "decision": "approve_script",
            "approver_agent_id": "primary",
            "reason": "reviewed job.sh",
        },
    )
    assert approved.status_code == 200, approved.text
    approval_id = approved.json()["script_approval_id"]

    once = _run(client, tmp_path)  # consumes the one-run approval
    assert (once["decision"], once["stdout"].strip()) == ("executed", "first-version")
    again = _run(client, tmp_path)  # the persistent rule
    assert (again["decision"], again["stdout"].strip()) == ("executed", "first-version")
    other = _run(client, tmp_path, AGENT_B)  # global: another agent
    assert other["decision"] == "executed"

    rows = client.post(
        "/audit", json={"approval_rule_kind": "script", "approval_rule_outcome": "honoured"}
    ).json()["rows"]
    assert {r["approval_rule_id"] for r in rows} == {approval_id}
    assert len(rows) == 2
    # the global rule, not AGENT_B's ALWAYS_APPROVE cap, ran the other agent's command
    assert {r["agent_id"] for r in rows} == {AGENT_A, AGENT_B}

    script.write_text("echo second-version\n")
    changed = _run(client, tmp_path)
    assert changed["decision"] == "prompt_required"
    assert "not approved: content changed since approval" in changed["prompt"]["why"]
    assert "second-version" not in changed["stdout"]

    script.write_text("echo first-version\n")  # back to the approved content
    assert _run(client, tmp_path)["decision"] == "executed"
    revoked = client.post(
        "/script_approvals/revoke", json={"id": approval_id, "approver_agent_id": "primary"}
    )
    assert revoked.status_code == 200, revoked.text
    assert _run(client, tmp_path)["decision"] == "prompt_required"


def _path_of(telemetry_id: str) -> list[str]:
    with server_module.db._conn() as conn:
        row = conn.execute(
            "SELECT decision_path_json FROM shell_calls WHERE id = ?", (telemetry_id,)
        ).fetchone()
    return json.loads(row["decision_path_json"])


def _approve(client: TestClient, cwd: Path) -> None:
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


def test_a_lone_script_runs_sealed_with_its_arguments_and_exit_status(
    client: TestClient, tmp_path: Path
) -> None:
    (tmp_path / "job.sh").write_text("echo sealed-ok\nexit 5\n")
    _approve(client, tmp_path)
    first = _run(client, tmp_path)  # the one-run approval
    second = _run(client, tmp_path)  # the persistent rule
    for result in (first, second):
        assert (result["decision"], result["exit_code"]) == ("executed", 5)
        assert result["stdout"].strip() == "sealed-ok"
        assert server_module.SEALED in _path_of(result["telemetry_id"])


def test_a_script_with_a_neighbour_or_a_self_reference_runs_unsealed(
    client: TestClient, tmp_path: Path
) -> None:
    (tmp_path / "job.sh").write_text('echo "$0"\n')
    _approve(client, tmp_path)
    for _ in range(2):
        result = _run(client, tmp_path)
        assert result["stdout"].strip() == "./job.sh"
        assert server_module.SEALED not in _path_of(result["telemetry_id"])

    work = tmp_path / "other"
    work.mkdir()
    (work / "job.sh").write_text("echo alone\n")
    (work / "lib.sh").write_text("echo neighbour\n")  # pinned with it by the folder pin
    _approve(client, work)
    for _ in range(2):
        result = _run(client, work)
        assert result["stdout"].strip() == "alone"
        assert server_module.SEALED not in _path_of(result["telemetry_id"])
