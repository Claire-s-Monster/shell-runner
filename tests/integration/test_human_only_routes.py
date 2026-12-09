"""Decisions and revokes are human-only (#183).

On TCP (TestClient: no peer verdict in the scope) every decision/revoke route answers 403
with the human-only detail and changes nothing. A request carrying an accepted, MainPID-
confirmed verdict (what the decision socket injects) is decided as that surface; the
self-claimed approver_agent_id in the body is ignored.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import shell_runner.server as srv
from shell_runner import peer_auth
from shell_runner.peer_auth import PeerVerdict
from shell_runner.persistence import Persistence

HUMAN_ONLY = "human-only: decide in the desktop banner or web UI"
DECISIONS = [
    "approve_once",
    "approve_template",
    "approve_template_global",
    "approve_verb",
    "approve_script",
    "deny",
]


@pytest.fixture(autouse=True)
def _fresh_db_per_test(fresh_db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shell_runner.server.db", Persistence(db_path=fresh_db))


@pytest.fixture
def client() -> TestClient:
    return TestClient(srv.app)


def _peer_client(verdict: object) -> TestClient:
    """A client whose requests carry `verdict` the way the decision socket injects it."""

    async def app(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            extensions = dict(scope.get("extensions") or {})
            extensions[peer_auth.PEER_SCOPE_KEY] = verdict
            scope = {**scope, "extensions": extensions}
        await srv.app(scope, receive, send)

    return TestClient(app)


def _confirmed(approver: str, unit: str) -> PeerVerdict:
    return PeerVerdict(approver, unit, 4242, None, main_pid_confirmed=True)


UI = _confirmed("ui", "shell-runner-ui.service")
BANNER = _confirmed("banner", "shell-runner-banner.service")


def _prompt(agent_id: str = "test-agent", raw_cmd: str = "pip install requests") -> str:
    return srv.db.create_pending_prompt(
        agent_id=agent_id,
        cwd="/tmp",
        raw_cmd=raw_cmd,
        normalized_template="pip install <pkg>",
        command_tier=4,
        matched_rule_category="package",
        decision_path=["T4 match"],
    )


def _approver(pid: str) -> str | None:
    with srv.db._conn() as conn:
        row = conn.execute(
            "SELECT approver_agent_id FROM pending_prompts WHERE id = ?", (pid,)
        ).fetchone()
    return row["approver_agent_id"]


def _decision(pid: str) -> str | None:
    row = srv.db.get_pending_prompt(pid)
    assert row is not None
    return row["approve_decision"]


# --- /approve_pending -----------------------------------------------------------------------


@pytest.mark.real_peer_auth
@pytest.mark.parametrize("decision", DECISIONS)
def test_approve_pending_over_tcp_is_403(client: TestClient, decision: str) -> None:
    pid = _prompt()
    resp = client.post(
        "/approve_pending",
        json={
            "prompt_id": pid,
            "decision": decision,
            "approver_agent_id": "primary",
            "promote_to_tier": 2,
        },
    )
    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"].startswith(HUMAN_ONLY)
    assert _decision(pid) is None
    assert srv.db.get_deny_ban("pip install requests") is None


@pytest.mark.real_peer_auth
def test_approve_pending_unknown_prompt_over_tcp_is_403_not_404(client: TestClient) -> None:
    resp = client.post(
        "/approve_pending",
        json={"prompt_id": "nope", "decision": "approve_once", "approver_agent_id": "primary"},
    )
    assert resp.status_code == 403


@pytest.mark.real_peer_auth
def test_rejected_peer_verdict_detail() -> None:
    pid = _prompt()
    verdict = PeerVerdict(None, None, 1, "peer uid mismatch")
    resp = _peer_client(verdict).post(
        "/approve_pending", json={"prompt_id": pid, "decision": "approve_once"}
    )
    assert resp.status_code == 403
    assert resp.json()["detail"] == "human-only: peer uid mismatch"
    assert _decision(pid) is None


@pytest.mark.real_peer_auth
def test_unconfirmed_main_pid_is_rejected() -> None:
    pid = _prompt()
    verdict = PeerVerdict("banner", "shell-runner-banner.service", 7, None)
    resp = _peer_client(verdict).post(
        "/approve_pending", json={"prompt_id": pid, "decision": "approve_once"}
    )
    assert resp.status_code == 403
    assert _decision(pid) is None


@pytest.mark.real_peer_auth
def test_accepted_peer_records_unit_approver() -> None:
    pid = _prompt()
    resp = _peer_client(UI).post(
        "/approve_pending",
        json={"prompt_id": pid, "decision": "approve_once", "approver_agent_id": "primary"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["approve_token"]
    assert _approver(pid) == "ui"


def test_body_approver_is_ignored(client: TestClient) -> None:
    pid = _prompt(agent_id="focused-code-modifier")
    resp = client.post(
        "/approve_pending",
        json={
            "prompt_id": pid,
            "decision": "approve_once",
            "approver_agent_id": "focused-code-modifier",
        },
    )
    assert resp.status_code == 200, resp.text
    assert _approver(pid) == "banner"


def test_omitted_body_approver_is_fine(client: TestClient) -> None:
    pid = _prompt()
    resp = client.post("/approve_pending", json={"prompt_id": pid, "decision": "approve_once"})
    assert resp.status_code == 200, resp.text


@pytest.mark.parametrize("executor", ["banner", "ui", "primary", "primary-session-1"])
def test_reserved_executor_is_refused(client: TestClient, executor: str) -> None:
    """Defense in depth: a prompt whose agent is a reserved (human/primary) id is never
    approved, even by an authenticated surface."""
    pid = _prompt(agent_id=executor)
    resp = client.post("/approve_pending", json={"prompt_id": pid, "decision": "approve_once"})
    assert resp.status_code == 403
    assert "self-approval" in resp.json()["detail"]
    assert _decision(pid) is None


# --- revoke and PATH-trust routes -------------------------------------------------------------


def _ban() -> str:
    pid = _prompt(raw_cmd="rm -rf build")
    srv.db.decide_prompt(prompt_id=pid, decision="deny", approver_agent_id="banner")
    ban = srv.db.get_deny_ban("rm -rf build")
    assert ban is not None
    return ban["command_key"]


def _trusted_dir(tmp_path: Path) -> int:
    d = tmp_path / "bin"
    d.mkdir(exist_ok=True)
    row, _ = srv.db.add_extra_path_dir(str(d), added_by="banner")
    return int(row["id"])


@pytest.mark.real_peer_auth
def test_deny_ban_revoke_over_tcp_is_403(client: TestClient) -> None:
    key = _ban()
    resp = client.post(
        "/deny_bans/revoke", json={"command_key": key, "approver_agent_id": "primary"}
    )
    assert resp.status_code == 403
    assert resp.json()["detail"].startswith(HUMAN_ONLY)
    assert srv.db.get_deny_ban("rm -rf build") is not None


@pytest.mark.real_peer_auth
def test_script_approval_revoke_over_tcp_is_403(client: TestClient) -> None:
    resp = client.post("/script_approvals/revoke", json={"id": 1, "approver_agent_id": "primary"})
    assert resp.status_code == 403
    assert resp.json()["detail"].startswith(HUMAN_ONLY)


@pytest.mark.real_peer_auth
def test_extra_path_dir_add_over_tcp_is_403(client: TestClient, tmp_path: Path) -> None:
    d = tmp_path / "bin"
    d.mkdir()
    resp = client.post("/extra_path_dirs", json={"path": str(d), "approver_agent_id": "primary"})
    assert resp.status_code == 403
    assert resp.json()["detail"].startswith(HUMAN_ONLY)
    assert srv.db.list_extra_path_dirs() == []


@pytest.mark.real_peer_auth
def test_extra_path_dir_revoke_over_tcp_is_403(client: TestClient, tmp_path: Path) -> None:
    dir_id = _trusted_dir(tmp_path)
    resp = client.post(
        "/extra_path_dirs/revoke", json={"id": dir_id, "approver_agent_id": "primary"}
    )
    assert resp.status_code == 403
    assert [r["id"] for r in srv.db.list_extra_path_dirs()] == [dir_id]


@pytest.mark.real_peer_auth
def test_revokes_record_the_peer_approver(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="shell_runner.server")
    peer = _peer_client(BANNER)
    key = _ban()
    resp = peer.post("/deny_bans/revoke", json={"command_key": key, "approver_agent_id": "primary"})
    assert resp.status_code == 200, resp.text
    assert f"deny ban {key} lifted by banner" in caplog.text

    dir_id = _trusted_dir(tmp_path)
    resp = peer.post("/extra_path_dirs/revoke", json={"id": dir_id})
    assert resp.status_code == 200, resp.text
    assert resp.json()["dir"]["revoked_by"] == "banner"


@pytest.mark.real_peer_auth
def test_extra_path_dir_add_records_the_peer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    d = tmp_path / "tools"
    d.mkdir(mode=0o755)
    # /tmp ancestors are world-writable; dir validation is test_extra_path_dirs.py's job
    monkeypatch.setattr(srv, "_validate_extra_dir", lambda path, _cwd: path)
    resp = _peer_client(UI).post(
        "/extra_path_dirs", json={"path": str(d), "approver_agent_id": "primary"}
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["dir"]["added_by"] == "ui"
