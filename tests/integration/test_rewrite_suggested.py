"""Issue #219: shell_execute answers rewrite_suggested instead of opening a prompt."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from shell_runner import executor, offload
from shell_runner import server as srv
from shell_runner.persistence import Persistence
from shell_runner.server import app

AGENT = "test-agent"


@pytest.fixture(autouse=True)
def _fresh_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Persistence:
    fresh = Persistence(db_path=tmp_path / "test.sqlite3")
    monkeypatch.setattr("shell_runner.server.db", fresh)
    monkeypatch.setattr(executor, "_CWD_ROOTS", [tmp_path.resolve()])
    monkeypatch.setenv("SHELL_RUNNER_CONFIG_DIR", str(tmp_path / "no-rules"))
    return fresh


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def work(tmp_path: Path) -> Path:
    root = (tmp_path / "work").resolve()
    (root / "sub").mkdir(parents=True)
    (root / "notes.txt").write_text("x\n")
    return root


def _execute(client: TestClient, command: str, cwd: Path, **extra: Any) -> dict[str, Any]:
    body = {"command": command, "cwd": str(cwd), "agent_id": AGENT, **extra}
    resp = client.post("/execute", json=body)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _count(table: str) -> int:
    with srv.db._conn() as conn:
        return conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]  # noqa: S608


def test_git_c_is_suggested_end_to_end(client: TestClient, work: Path) -> None:
    got = _execute(client, "git -C sub rev-parse --abbrev-ref HEAD HEAD", work)
    sub = os.path.realpath(work / "sub")
    assert got["decision"] == "rewrite_suggested"
    assert got["suggested_command"] == "git rev-parse --abbrev-ref HEAD HEAD"
    assert got["suggested_cwd"] == sub
    assert got["suggested_commands"] is None
    assert got["rewrite_reason"] == "`git -C sub` is `git` run with cwd set to that directory"
    assert got["next_steps"] == (
        "Nothing was executed and no approval prompt was created. Re-issue exactly this call "
        f"with cwd={sub!r}: command='git rev-parse --abbrev-ref HEAD HEAD' "
        "(same agent_id and other parameters)."
    )
    assert (got["stdout"], got["stderr"], got["exit_code"], got["prompt"]) == ("", "", None, None)
    assert got["tier"] == 3


def test_no_prompt_and_no_execution(
    client: TestClient, work: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ran: list[str] = []

    async def _spy(*args: Any, **kwargs: Any) -> None:
        ran.append("execute")
        raise AssertionError("must not execute")

    monkeypatch.setattr(srv, "execute", _spy)
    monkeypatch.setattr(srv, "execute_background", _spy)
    got = _execute(client, "cat notes.txt 2>&1", work, approval_wait_s=15)
    assert got["decision"] == "rewrite_suggested"
    assert ran == []
    assert _count("pending_prompts") == 0


def test_telemetry_row_records_the_suggestion(client: TestClient, work: Path) -> None:
    got = _execute(client, "cat notes.txt 2>&1", work)
    with srv.db._conn() as conn:
        row = conn.execute(
            "SELECT decision, raw_cmd, final_tier, decision_path_json, exit_code FROM shell_calls "
            "WHERE id = ?",
            (got["telemetry_id"],),
        ).fetchone()
    assert row["decision"] == "rewrite_suggested"
    assert row["raw_cmd"] == "cat notes.txt 2>&1"
    assert row["final_tier"] == 3
    assert row["exit_code"] is None
    path = json.loads(row["decision_path_json"])
    assert path[-2:] == [
        "rewrite_suggested: drop_stderr_dup: the trailing `2>&1` is what keeps this command "
        "from running without approval; stderr is returned separately",
        "suggested_command: cat notes.txt",
    ]


def test_shell_audit_filters_on_rewrite_suggested(client: TestClient, work: Path) -> None:
    _execute(client, "cat notes.txt 2>&1", work)
    _execute(client, "ls", work)
    resp = client.post("/audit", json={"decision": "rewrite_suggested"})
    assert resp.status_code == 200, resp.text
    rows = resp.json()["rows"]
    assert [(r["decision"], r["raw_cmd"]) for r in rows] == [
        ("rewrite_suggested", "cat notes.txt 2>&1")
    ]
    summary = client.post("/audit", json={"mode": "summary"}).json()["summary"]
    assert summary[0]["by_decision"]["rewrite_suggested"] == 1


def test_suggestion_that_would_itself_prompt_uses_the_normal_prompt(
    client: TestClient, work: Path
) -> None:
    got = _execute(client, "zzz-unknown-tool 2>&1", work)
    assert got["decision"] == "prompt_required"
    assert got["suggested_command"] is None
    assert _count("pending_prompts") == 1


@pytest.mark.parametrize(
    "command",
    [
        "git -C missing status",
        "git -C sub reset --hard",
        "cat notes.txt > out.txt 2>&1",
        "FOO=1 cat notes.txt 2>&1",
    ],
)
def test_excluded_commands_get_the_normal_prompt(
    client: TestClient, work: Path, command: str
) -> None:
    got = _execute(client, command, work)
    assert got["decision"] == "prompt_required", command
    assert _count("pending_prompts") == 1


def test_detach_gets_the_normal_prompt(client: TestClient, work: Path) -> None:
    got = _execute(client, "cat notes.txt 2>&1", work, detach=True)
    assert got["decision"] == "prompt_required"


@pytest.mark.parametrize("command", ["sudo cat notes.txt 2>&1", "git -C sub push origin main"])
def test_denied_command_is_still_denied(client: TestClient, work: Path, command: str) -> None:
    got = _execute(client, command, work)
    assert got["decision"] == "denied"
    assert got["suggested_command"] is None


def test_banned_suggestion_falls_back_to_the_prompt(
    client: TestClient, work: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = srv.db.get_deny_ban
    monkeypatch.setattr(
        srv.db, "get_deny_ban", lambda c: {"banned": 1} if c == "cat notes.txt" else real(c)
    )
    got = _execute(client, "cat notes.txt 2>&1", work)
    assert got["decision"] == "prompt_required"


def test_split_suggestion_end_to_end(
    client: TestClient, work: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compound = "git status && git log --oneline -3; ls -l notes.txt"
    real = offload.classify_async

    async def whole_is_t3(command: str, cwd: str, agent_id: str, **kw: Any) -> Any:
        # stand-in for a compound whose whole is T3 though each part is T2 or lower
        return await real("zzz-unknown-tool" if command == compound else command, cwd, agent_id)

    monkeypatch.setattr(srv.offload, "classify_async", whole_is_t3)
    got = _execute(client, compound, work)
    assert got["decision"] == "rewrite_suggested"
    assert got["suggested_command"] is None
    assert got["suggested_commands"] == ["git status", "git log --oneline -3", "ls -l notes.txt"]
    assert "`&&`" in got["next_steps"]
    assert _count("pending_prompts") == 0


def test_mcp_tool_text_mentions_the_decision() -> None:
    from shell_runner.mcp_wrapper import TOOLS

    text = TOOLS["shell_execute"]["description"]
    assert "rewrite_suggested" in text
    assert "suggested_command" in text
    assert "suggested_commands" in text
    assert "rewrite_suggested" in TOOLS["shell_audit"]["description"]
