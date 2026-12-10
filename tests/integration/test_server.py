"""Integration tests for shell-runner HTTP API via FastAPI TestClient."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from shell_runner import executor
from shell_runner.catalog import all_rules
from shell_runner.executor import validate_cwd
from shell_runner.persistence import Persistence
from shell_runner.server import app


@pytest.fixture(autouse=True)
def _fresh_db_per_test(fresh_db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Swap the module-level `db` singleton for a fresh instance per test."""
    fresh = Persistence(db_path=fresh_db)
    monkeypatch.setattr("shell_runner.server.db", fresh)


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


# ---------------------------------------------------------------------------
# /execute tests
# ---------------------------------------------------------------------------


def test_execute_ls_tmp_auto_executes(client: TestClient) -> None:
    """ls /tmp with a high-trust agent (ALWAYS_APPROVE cap) should execute."""
    resp = client.post(
        "/execute",
        json={
            "command": "ls /tmp",
            "cwd": "/tmp",
            "agent_id": "focused-ghc-ci-analyzer",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "executed"
    assert data["exit_code"] == 0


def test_execute_rm_rf_root_is_denied(client: TestClient) -> None:
    resp = client.post(
        "/execute",
        json={
            "command": "rm -rf /",
            "cwd": "/tmp",
            "agent_id": "focused-ghc-ci-analyzer",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "denied"
    assert data["tier"] == 0


@pytest.mark.parametrize("agent_id", ["primary", "primary-session-x"])
def test_execute_reserved_primary_gets_clear_message(client: TestClient, agent_id: str) -> None:
    resp = client.post("/execute", json={"command": "ls", "cwd": "/tmp", "agent_id": agent_id})
    data = resp.json()
    assert data["decision"] == "denied"
    assert "reserved" in data["stderr"]
    assert "session UUID" in data["stderr"]


def test_execute_rule_denial_still_names_rule(client: TestClient) -> None:
    resp = client.post(
        "/execute",
        json={"command": "rm -rf /", "cwd": "/tmp", "agent_id": "focused-ghc-ci-analyzer"},
    )
    assert resp.json()["stderr"].startswith("DENIED by")


def test_execute_pip_install_prompts(client: TestClient) -> None:
    resp = client.post(
        "/execute",
        json={
            "command": "pip install requests",
            "cwd": "/tmp",
            "agent_id": "focused-ghc-ci-analyzer",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "prompt_required"
    assert data["tier"] >= 3
    assert data["prompt"] is not None
    assert "id" in data["prompt"]


def test_execute_denied_prompt_cannot_be_reexecuted(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Issue #92: a denied T3 prompt must not be consumable by a token-less resubmit."""
    from shell_runner.executor import ExecutionResult

    executed: list[str] = []

    def _fake_execute(*, command: str, cwd: str, timeout_s: float, **_: object) -> ExecutionResult:
        executed.append(command)
        return ExecutionResult(0, "", "", None, None, 0, False)

    monkeypatch.setattr("shell_runner.server.execute", _fake_execute)
    # Disable the inline budget so the faked execute() is the only execution path
    # (never divert to a real background job).
    monkeypatch.setattr("shell_runner.server.inline_budget_s", lambda: 0)

    body = {"command": "pip install requests", "cwd": "/tmp", "agent_id": "focused-ghc-ci-analyzer"}
    first = client.post("/execute", json=body).json()
    assert first["decision"] == "prompt_required"

    resp = client.post(
        "/approve_pending",
        json={
            "prompt_id": first["prompt"]["id"],
            "decision": "deny",
            "approver_agent_id": "primary",
        },
    )
    assert resp.status_code == 200

    second = client.post("/execute", json=body).json()
    assert executed == []
    assert second["decision"] in ("prompt_required", "denied", "deny")


def test_execute_sudo_is_denied(client: TestClient) -> None:
    resp = client.post(
        "/execute",
        json={
            "command": "sudo apt update",
            "cwd": "/tmp",
            "agent_id": "focused-ghc-ci-analyzer",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "denied"


# ---------------------------------------------------------------------------
# /classify tests
# ---------------------------------------------------------------------------


def test_classify_ls_would_execute(client: TestClient) -> None:
    resp = client.post(
        "/classify",
        json={
            "command": "ls /tmp",
            "cwd": "/tmp",
            "agent_id": "focused-ghc-ci-analyzer",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision_preview"] == "would_execute"


def test_classify_pip_install_would_prompt(client: TestClient) -> None:
    resp = client.post(
        "/classify",
        json={
            "command": "pip install requests",
            "cwd": "/tmp",
            "agent_id": "focused-ghc-ci-analyzer",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision_preview"] == "would_prompt"


def test_classify_rm_rf_root_would_deny(client: TestClient) -> None:
    resp = client.post(
        "/classify",
        json={
            "command": "rm -rf /",
            "cwd": "/tmp",
            "agent_id": "focused-ghc-ci-analyzer",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision_preview"] == "would_deny"
    assert data["cwd_error"] is None


def _classify_cwd(client: TestClient, cwd: str) -> dict:
    resp = client.post(
        "/classify",
        json={"command": "ls /tmp", "cwd": cwd, "agent_id": "focused-ghc-ci-analyzer"},
    )
    assert resp.status_code == 200
    return resp.json()


def test_classify_cwd_outside_roots_would_deny(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Issue #121: same refusal /execute reports for a cwd outside the allowed roots."""
    jail = tmp_path / "jail"
    jail.mkdir()
    monkeypatch.setattr(executor, "_CWD_ROOTS", [jail.resolve()])
    outside = str(tmp_path)
    data = _classify_cwd(client, outside)
    assert data["decision_preview"] == "would_deny"
    assert data["cwd_error"] == validate_cwd(outside)
    assert "escapes allowed root" in data["cwd_error"]


def test_classify_missing_cwd_would_deny(client: TestClient, tmp_path: Path) -> None:
    missing = str(tmp_path / "nope")
    data = _classify_cwd(client, missing)
    assert data["decision_preview"] == "would_deny"
    assert data["cwd_error"] == validate_cwd(missing)
    assert data["cwd_error"] is not None


def test_classify_cwd_that_is_a_file_would_deny(client: TestClient, tmp_path: Path) -> None:
    a_file = tmp_path / "f.txt"
    a_file.write_text("x")
    data = _classify_cwd(client, str(a_file))
    assert data["decision_preview"] == "would_deny"
    assert data["cwd_error"] == validate_cwd(str(a_file))
    assert data["cwd_error"] is not None


def test_classify_t0_command_with_bad_cwd_reports_no_cwd_error(
    client: TestClient, tmp_path: Path
) -> None:
    """T0 denial wins over the cwd refusal in /execute, so the preview omits cwd_error."""
    resp = client.post(
        "/classify",
        json={
            "command": "rm -rf /",
            "cwd": str(tmp_path / "nope"),
            "agent_id": "focused-ghc-ci-analyzer",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision_preview"] == "would_deny"
    assert data["cwd_error"] is None


def test_classify_cwd_lookup_timeout_fails_closed(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stalled cwd lookup times out in the bounded pool (503) instead of hanging."""
    import time

    from shell_runner import server

    monkeypatch.setenv("SHELL_RUNNER_CLASSIFY_TIMEOUT_S", "0.05")
    monkeypatch.setattr(server, "validate_cwd", lambda _cwd: time.sleep(0.5))
    resp = client.post(
        "/classify",
        json={"command": "ls /tmp", "cwd": "/tmp", "agent_id": "focused-ghc-ci-analyzer"},
    )
    assert resp.status_code == 503


# ---------------------------------------------------------------------------
# /approve_pending tests
# ---------------------------------------------------------------------------


def test_approve_pending_approve_once_returns_token(client: TestClient, fresh_db: Path) -> None:
    import shell_runner.server as srv

    # Create a pending prompt directly
    db_inst: Persistence = srv.db
    pid = db_inst.create_pending_prompt(
        agent_id="test-agent",
        cwd="/tmp",
        raw_cmd="pip install x",
        normalized_template="pip install <pkg>",
        command_tier=4,
        matched_rule_category="package",
        decision_path=["T4 match"],
    )

    resp = client.post(
        "/approve_pending",
        json={"prompt_id": pid, "decision": "approve_once", "approver_agent_id": "primary"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["applied"] is True
    assert data["approve_token"] is not None
    assert len(data["approve_token"]) == 36


def test_approve_pending_deny_returns_no_token(client: TestClient, fresh_db: Path) -> None:
    import shell_runner.server as srv

    db_inst: Persistence = srv.db
    pid = db_inst.create_pending_prompt(
        agent_id="test-agent",
        cwd="/tmp",
        raw_cmd="pip install x",
        normalized_template="pip install <pkg>",
        command_tier=4,
        matched_rule_category=None,
        decision_path=[],
    )

    resp = client.post(
        "/approve_pending",
        json={"prompt_id": pid, "decision": "deny", "approver_agent_id": "primary"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["applied"] is True
    assert data["approve_token"] is None


# ---------------------------------------------------------------------------
# /approve_pending approver identity (issue #29; human-only since #183)
# ---------------------------------------------------------------------------


@pytest.mark.real_peer_auth
@pytest.mark.parametrize("claim", ["test-agent", "focused-shell-runner", "primary", None])
def test_approve_pending_over_tcp_refuses_every_claim(
    client: TestClient, fresh_db: Path, claim: str | None
) -> None:
    """Without the decision socket's peer verdict no self-asserted identity decides."""
    import shell_runner.server as srv

    db_inst: Persistence = srv.db
    pid = db_inst.create_pending_prompt(
        agent_id="test-agent",
        cwd="/tmp",
        raw_cmd="pip install x",
        normalized_template="pip install <pkg>",
        command_tier=4,
        matched_rule_category="package",
        decision_path=["T4 match"],
    )

    resp = client.post(
        "/approve_pending",
        json={"prompt_id": pid, "decision": "approve_once", "approver_agent_id": claim},
    )
    assert resp.status_code == 403
    assert resp.json()["detail"].startswith("human-only")


def test_approve_pending_primary_approver_succeeds(client: TestClient, fresh_db: Path) -> None:
    """approver_agent_id = 'primary' (DENY cap), distinct from executor -> succeeds."""
    import shell_runner.server as srv

    db_inst: Persistence = srv.db
    pid = db_inst.create_pending_prompt(
        agent_id="test-agent",
        cwd="/tmp",
        raw_cmd="pip install x",
        normalized_template="pip install <pkg>",
        command_tier=4,
        matched_rule_category="package",
        decision_path=["T4 match"],
    )

    resp = client.post(
        "/approve_pending",
        json={
            "prompt_id": pid,
            "decision": "approve_once",
            "approver_agent_id": "primary",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["applied"] is True
    assert data["approve_token"] is not None


def test_approve_pending_omitted_approver_is_fine(client: TestClient, fresh_db: Path) -> None:
    """approver_agent_id omitted -> decided as the authenticated surface (#183)."""
    import shell_runner.server as srv

    db_inst: Persistence = srv.db
    pid = db_inst.create_pending_prompt(
        agent_id="test-agent",
        cwd="/tmp",
        raw_cmd="pip install x",
        normalized_template="pip install <pkg>",
        command_tier=4,
        matched_rule_category="package",
        decision_path=["T4 match"],
    )

    resp = client.post(
        "/approve_pending",
        json={"prompt_id": pid, "decision": "approve_once"},
    )
    assert resp.status_code == 200, resp.text


# ---------------------------------------------------------------------------
# Full approve_token flow
# ---------------------------------------------------------------------------


def test_execute_with_valid_approve_token_executes(client: TestClient, fresh_db: Path) -> None:
    import shell_runner.server as srv

    db_inst: Persistence = srv.db
    pid = db_inst.create_pending_prompt(
        agent_id="test-agent",
        cwd="/tmp",
        raw_cmd="echo approved",
        normalized_template="echo <word>",
        command_tier=4,
        matched_rule_category=None,
        decision_path=[],
    )
    token = db_inst.approve_prompt(prompt_id=pid, decision="approve_once")
    assert token is not None

    resp = client.post(
        "/execute",
        json={
            "command": "echo approved",
            "cwd": "/tmp",
            "agent_id": "test-agent",
            "approve_token": token,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "executed"
    assert data["exit_code"] == 0
    assert "approved" in data["stdout"]


def test_execute_with_bad_approve_token_returns_403(client: TestClient) -> None:
    resp = client.post(
        "/execute",
        json={
            "command": "echo hi",
            "cwd": "/tmp",
            "agent_id": "test-agent",
            "approve_token": "00000000-0000-0000-0000-000000000000",
        },
    )
    assert resp.status_code == 403


def test_execute_approved_command_sqlite_busy_sets_approval_note_and_stays_consumed(
    client: TestClient, fresh_db: Path
) -> None:
    """issue #42 — a token spent on a SQLite-busy no-op is made legible, but the
    token is still consumed: a retry with the same token is still rejected.
    """
    import shell_runner.server as srv

    db_inst: Persistence = srv.db
    command = 'ls "/nonexistent/database is locked"'
    pid = db_inst.create_pending_prompt(
        agent_id="test-agent",
        cwd="/tmp",
        raw_cmd=command,
        normalized_template="ls <path>",
        command_tier=4,
        matched_rule_category=None,
        decision_path=[],
    )
    token = db_inst.approve_prompt(prompt_id=pid, decision="approve_once")
    assert token is not None

    resp = client.post(
        "/execute",
        json={
            "command": command,
            "cwd": "/tmp",
            "agent_id": "test-agent",
            "approve_token": token,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "executed"
    assert data["exit_code"] != 0
    assert data["approval_note"] is not None
    assert "consumed" in data["approval_note"]

    retry = client.post(
        "/execute",
        json={
            "command": command,
            "cwd": "/tmp",
            "agent_id": "test-agent",
            "approve_token": token,
        },
    )
    assert retry.status_code == 403


def test_execute_approved_command_ordinary_failure_has_no_approval_note(
    client: TestClient, fresh_db: Path
) -> None:
    import shell_runner.server as srv

    db_inst: Persistence = srv.db
    command = "ls /nonexistent-plain-path"
    pid = db_inst.create_pending_prompt(
        agent_id="test-agent",
        cwd="/tmp",
        raw_cmd=command,
        normalized_template="ls <path>",
        command_tier=4,
        matched_rule_category=None,
        decision_path=[],
    )
    token = db_inst.approve_prompt(prompt_id=pid, decision="approve_once")
    assert token is not None

    resp = client.post(
        "/execute",
        json={
            "command": command,
            "cwd": "/tmp",
            "agent_id": "test-agent",
            "approve_token": token,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "executed"
    assert data["exit_code"] != 0
    assert data["approval_note"] is None


# ---------------------------------------------------------------------------
# /health
# ---------------------------------------------------------------------------


def test_health_returns_ok(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["catalog_size"] == len(all_rules())
    assert isinstance(data["total_calls_24h"], int)
    assert data["sandbox"] in ("enforced", "absent", "disabled")


def test_health_sandbox_reflects_startup_canary(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shell_runner.server._sandbox_state", "enforced")
    assert client.get("/health").json()["sandbox"] == "enforced"
    assert client.get("/health").json()["status"] == "ok"
