"""approve_script: persistent, sha256-pinned approvals of script runs (issue #153).

The rule is keyed on the normalized template plus the script content pin, is global
(every agent) and has no expiry. Nothing real runs: _dispatch_approved is spied.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from shell_runner import executor, peer_auth, rules, script_pin, script_store
from shell_runner import server as srv
from shell_runner.classifier import ApprovalRuleMatch, classify
from shell_runner.models import ExecuteRequest, ExecuteResponse
from shell_runner.persistence import SCHEMA_VERSION, Persistence, ScriptApprovalRule

AGENT = "focused-code-modifier"  # AUTO_CAPPED cap
OTHER_AGENT = "focused-ghc-ci-analyzer"  # ALWAYS_APPROVE cap (uncapped)
CAPPED_AGENT = "focused-shell-runner"  # APPROVE_ONCE cap
SCRIPT_CMD = "bash ./x.sh"


@pytest.fixture(autouse=True)
def _fresh_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Persistence:
    fresh = Persistence(db_path=tmp_path / "test.sqlite3")
    monkeypatch.setattr(srv, "db", fresh)
    return fresh


@pytest.fixture(autouse=True)
def _env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(executor, "_CWD_ROOTS", [tmp_path.resolve()])
    # no user tool dirs unless a test adds one: head resolution is then deterministic
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "")


@pytest.fixture
def db(_fresh_db: Persistence) -> Persistence:
    return _fresh_db


@pytest.fixture
def client() -> TestClient:
    return TestClient(srv.app)


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> list[tuple[Any, Any]]:
    recorded: list[tuple[Any, Any]] = []

    async def _spy(req: Any, ctx: Any, *args: Any, **kwargs: Any) -> ExecuteResponse:
        recorded.append((req, ctx))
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


@pytest.fixture
def script(tmp_path: Path) -> Path:
    path = tmp_path / "x.sh"
    path.write_text("echo original\n")
    return path


@pytest.fixture
def tool_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A configured user tool dir (like ~/.local/bin) holding stale-artifacts.sh."""
    bindir = tmp_path / "userbin"
    bindir.mkdir()
    tool = bindir / "stale-artifacts.sh"
    tool.write_text("#!/bin/sh\necho stale\n")
    tool.chmod(0o755)
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", str(bindir))
    return bindir


def _execute(client: TestClient, command: str, cwd: Path, agent: str = AGENT) -> dict:
    body = {"command": command, "cwd": str(cwd), "agent_id": agent}
    resp = client.post("/execute", json=body)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _decide(client: TestClient, prompt_id: str, decision: str = "approve_script") -> Any:
    return client.post(
        "/approve_pending",
        json={"prompt_id": prompt_id, "decision": decision, "approver_agent_id": "primary"},
    )


def _approve_script(client: TestClient, command: str, cwd: Path) -> dict:
    prompt = _execute(client, command, cwd)["prompt"]
    resp = _decide(client, prompt["id"])
    assert resp.status_code == 200, resp.text
    return resp.json()


def _rows(db: Persistence, table: str) -> list[dict]:
    with sqlite3.connect(db.db_path) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute(f"SELECT * FROM {table} ORDER BY id")]  # noqa: S608


def _active(db: Persistence) -> list[dict]:
    return [r for r in _rows(db, "script_approvals") if r["revoked_at"] is None]


def _last_call(db: Persistence) -> dict:
    with sqlite3.connect(db.db_path) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM shell_calls ORDER BY ts DESC LIMIT 1").fetchone()
    return dict(row)


def _approve_and_use_once(client: TestClient, command: str, cwd: Path) -> dict:
    """approve_script, then the waiting agent's re-run consumes the one-run approval."""
    approved = _approve_script(client, command, cwd)
    assert _execute(client, command, cwd)["decision"] == "executed"
    return approved


# --- the decision ---------------------------------------------------------------------


def test_approve_script_stores_a_global_row_and_runs_once(
    client: TestClient, db: Persistence, calls: list, script: Path, tmp_path: Path
) -> None:
    prompt = _execute(client, SCRIPT_CMD, tmp_path)["prompt"]
    pending = client.post("/pending", json={"prompt_id": prompt["id"]}).json()["prompts"][0]
    assert pending["script_pinned"] is True

    resp = _decide(client, prompt["id"])
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["approve_token"]
    assert body["template_promoted"] is False
    [row] = _rows(db, "script_approvals")
    assert body["script_approval_id"] == row["id"]
    assert row["template"] == prompt["template"]
    assert row["pin_sha256"] == script_pin.approval_pin(SCRIPT_CMD, str(tmp_path)).sha256
    assert json.loads(row["script_paths"]) == {
        str(script.resolve()): script_pin.compute_pin(SCRIPT_CMD, str(tmp_path)).sha256
    }
    assert row["approved_by"] == "banner"  # the authenticated surface (#183)
    assert row["source_prompt_id"] == prompt["id"]
    assert row["revoked_at"] is None
    assert _rows(db, "template_approvals") == []

    # the waiting agent proceeds: its re-run consumes the one-run approval
    assert _execute(client, SCRIPT_CMD, tmp_path)["decision"] == "executed"
    assert calls[-1][1].decision_path == ["approve_once consumed (token-less)"]


def test_the_next_identical_run_auto_executes_and_is_audited(
    client: TestClient, db: Persistence, calls: list, script: Path, tmp_path: Path
) -> None:
    approved = _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    result = _execute(client, SCRIPT_CMD, tmp_path)
    assert result["decision"] == "executed"
    assert result.get("prompt") is None
    ctx = calls[-1][1]
    assert ctx.approval_rule.kind == "script"
    assert ctx.approval_rule.rule_id == approved["script_approval_id"]
    assert ctx.approval_rule.outcome == "honoured"
    assert f"approved_script #{approved['script_approval_id']}" in ctx.decision_path[-1]
    assert ctx.final_tier == 2
    assert len(calls) == 2


def test_the_approval_is_global_another_agent_auto_executes(
    client: TestClient, calls: list, script: Path, tmp_path: Path
) -> None:
    _approve_script(client, SCRIPT_CMD, tmp_path)
    assert _execute(client, SCRIPT_CMD, tmp_path, OTHER_AGENT)["decision"] == "executed"
    assert calls[-1][1].approval_rule.kind == "script"


def test_changed_script_content_prompts_again_with_a_note(
    client: TestClient, db: Persistence, calls: list, script: Path, tmp_path: Path
) -> None:
    approved = _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    script.write_text("echo rewritten\n")
    result = _execute(client, SCRIPT_CMD, tmp_path)
    assert result["decision"] == "prompt_required"
    assert "not approved: content changed since approval" in result["prompt"]["why"]
    assert len(calls) == 1
    audit = _last_call(db)
    assert audit["approval_rule_kind"] == "script"
    assert audit["approval_rule_id"] == approved["script_approval_id"]
    assert audit["approval_rule_outcome"] == "script_changed"
    # approving the new content adds a second rule; both contents are then covered
    second = _decide(client, result["prompt"]["id"])
    assert second.status_code == 200, second.text
    assert len(_active(db)) == 2


def test_changed_arguments_are_a_different_template_and_prompt(
    client: TestClient, calls: list, script: Path, tmp_path: Path
) -> None:
    _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    result = _execute(client, f"{SCRIPT_CMD} --other-flag", tmp_path)
    assert result["decision"] == "prompt_required"
    assert "script changed" not in result["prompt"]["why"]
    assert len(calls) == 1


# --- the rule is bound to the script realpath(s) ----------------------------------------


def test_same_content_at_another_path_prompts(
    client: TestClient, calls: list, script: Path, tmp_path: Path
) -> None:
    _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "x.sh").write_text(script.read_text())
    other = "bash ./sub/x.sh"
    # same template and same content digest: only the realpath differs
    assert (
        classify(other, str(tmp_path), AGENT).template
        == classify(SCRIPT_CMD, str(tmp_path), AGENT).template
    )
    # identical bytes, but the approval pin digests the path map, so the pins differ
    pin_other = script_pin.approval_pin(other, str(tmp_path))
    pin_orig = script_pin.approval_pin(SCRIPT_CMD, str(tmp_path))
    assert pin_other is not None
    assert pin_orig is not None
    assert pin_other.sha256 != pin_orig.sha256
    assert set(pin_other.paths.values()) == set(pin_orig.paths.values())
    result = _execute(client, other, tmp_path)
    assert result["decision"] == "prompt_required"
    assert len(calls) == 1


def test_same_relative_script_in_another_cwd_prompts(
    client: TestClient, calls: list, tmp_path: Path
) -> None:
    repo_a, repo_b = tmp_path / "repo-a", tmp_path / "repo-b"
    for repo in (repo_a, repo_b):
        repo.mkdir()
        (repo / "x.sh").write_text("echo same content\n")
    _approve_and_use_once(client, SCRIPT_CMD, repo_a)
    assert _execute(client, SCRIPT_CMD, repo_a)["decision"] == "executed"  # the rule
    result = _execute(client, SCRIPT_CMD, repo_b)
    assert result["decision"] == "prompt_required"
    assert "not approved: different script path (approved #" in result["prompt"]["why"]
    assert "covers x.sh)" in result["prompt"]["why"]
    assert "content changed" not in result["prompt"]["why"]
    assert len(calls) == 2


def test_the_dispatch_recheck_compares_the_paths(script: Path, tmp_path: Path) -> None:
    pin = script_pin.approval_pin(SCRIPT_CMD, str(tmp_path))
    assert pin is not None
    cwd = str(tmp_path)
    assert script_pin.approval_pin_matches(SCRIPT_CMD, cwd, pin.sha256, pin.paths)
    moved = {"/elsewhere/x.sh": pin.sha256}
    assert not script_pin.approval_pin_matches(SCRIPT_CMD, cwd, pin.sha256, moved)


# --- env-assignment prefixes and env-style wrappers -------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "PATH=/tmp/x:$PATH stale-artifacts.sh",
        "FOO=1 ./x.sh",
        "FOO+=1 bash ./x.sh",
        "true && FOO=1 bash ./x.sh",
        "env bash ./x.sh",
        "env PATH=/tmp/x bash ./x.sh",
        "exec ./x.sh",
        "nice -n 5 env FOO=1 ./x.sh",
        "command -p bash ./x.sh",
        "export PATH=/tmp/x; stale-artifacts.sh",
        "PATH=/tmp/x; stale-artifacts.sh",
        "flock /tmp/l -c 'FOO=1 ./x.sh'",
        "bash -c 'PATH=/x x.sh'",
        "xargs env PATH=/x foo",
        "find . -exec env PATH=/x foo \\;",
        "declare -x FOO=1; ./x.sh",
        "set -a; ./x.sh",
        "(FOO=1 ./x.sh)",
        "timeout 5 env FOO=1 ./x.sh",
    ],
)
def test_env_altering_forms_are_detected(command: str) -> None:
    assert script_pin.env_altering_reason(command) is not None


@pytest.mark.parametrize(
    "command",
    [
        "bash ./x.sh",
        "./x.sh",
        "bash ./x.sh arg",
        "stale-artifacts.sh",
        "./x.sh --flag=1",
        "nice -n 5 ./x.sh",
        "timeout 5 ./x.sh",
        "timeout 5 bash ./x.sh",
        "source ./env.sh && ./x.sh",
    ],
)
def test_plain_forms_are_not_env_altering(command: str) -> None:
    assert script_pin.env_altering_reason(command) is None


def _raw_rule(db: Persistence, template: str, sha256: str, paths_json: str) -> int:
    """A script approval row plus the approve_script decision that (issue #155) makes it
    active, without going through a prompt."""
    with sqlite3.connect(db.db_path) as conn:
        cur = conn.execute(
            "INSERT INTO script_approvals (template, pin_sha256, script_paths, created_at, "
            "source_prompt_id) VALUES (?, ?, ?, 'now', 'raw-src')",
            (template, sha256, paths_json),
        )
        conn.execute(
            "INSERT INTO prompt_decisions (prompt_id, decided_at, requested_decision, "
            "effective_decision, prompt_state, prompt_updated, revoked_rules) "
            "VALUES ('raw-src', 'now', 'approve_script', 'approve_script', 'live', 1, 0)"
        )
        return int(cur.lastrowid or 0)


def _insert_rule_for(db: Persistence, command: str, pinned_command: str, cwd: Path) -> None:
    """A script approval with `command`'s template and `pinned_command`'s pin."""
    template = classify(command, str(cwd), AGENT).template
    pin = script_pin.approval_pin(pinned_command, str(cwd))
    assert pin is not None
    _raw_rule(db, template, pin.sha256, pin.paths_json)


@pytest.mark.parametrize(
    ("command", "base"),
    [
        ("PATH=/tmp/x:$PATH stale-artifacts.sh", "stale-artifacts.sh"),
        ("FOO=1 ./x.sh", "./x.sh"),
        ("env bash ./x.sh", "bash ./x.sh"),
    ],
)
def test_env_altering_commands_are_neither_matched_nor_approved(
    client: TestClient,
    db: Persistence,
    calls: list,
    script: Path,
    tool_dir: Path,
    tmp_path: Path,
    command: str,
    base: str,
) -> None:
    script.chmod(0o755)
    _insert_rule_for(db, command, base, tmp_path)
    result = _execute(client, command, tmp_path)
    assert result["decision"] != "executed"
    assert calls == []
    if result["decision"] == "prompt_required":
        prompt_id = result["prompt"]["id"]
        pending = client.post("/pending", json={"prompt_id": prompt_id}).json()["prompts"][0]
        assert pending["script_pinned"] is False
        resp = _decide(client, prompt_id)
        assert resp.status_code == 400
        assert "env" in resp.json()["detail"]
        assert len(_rows(db, "script_approvals")) == 1  # only the inserted one


def test_a_flock_body_form_is_neither_approvable_nor_auto_run(
    client: TestClient, db: Persistence, calls: list, script: Path, tmp_path: Path
) -> None:
    script.chmod(0o755)
    command = "flock /tmp/l -c 'FOO=1 ./x.sh'"
    _insert_rule_for(db, command, "./x.sh", tmp_path)
    result = _execute(client, command, tmp_path)
    assert result["decision"] != "executed"
    assert calls == []
    if result["decision"] == "prompt_required":
        resp = _decide(client, result["prompt"]["id"])
        assert resp.status_code == 400
        assert len(_rows(db, "script_approvals")) == 1


# --- bare / trusted-dir heads -----------------------------------------------------------


def test_resolve_head_pins_only_files_in_a_user_tool_dir(tool_dir: Path) -> None:
    tool = tool_dir / "stale-artifacts.sh"
    assert script_pin.resolve_head("stale-artifacts.sh") == str(tool)
    assert script_pin.resolve_head(str(tool)) == str(tool)
    assert script_pin.resolve_head("ls") is None  # a system binary
    assert script_pin.resolve_head("/usr/bin/ls") is None
    assert script_pin.resolve_head("no-such-tool-xyz") is None


def test_a_user_tool_dir_link_to_a_system_binary_is_not_pinned(
    tool_dir: Path, tmp_path: Path
) -> None:
    target = next(p for p in ("/usr/bin/ls", "/bin/ls") if os.path.exists(p))
    (tool_dir / "myls").symlink_to(target)
    assert script_pin.resolve_head("myls") is None
    assert script_pin.approval_pin("myls -la", str(tmp_path)) is None


def test_head_resolution_never_changes_the_approve_once_pin(tool_dir: Path, tmp_path: Path) -> None:
    assert script_pin.compute_pin("stale-artifacts.sh", str(tmp_path)) is None
    assert not classify("stale-artifacts.sh", str(tmp_path), AGENT).non_promotable
    pin = script_pin.approval_pin("stale-artifacts.sh", str(tmp_path))
    assert pin is not None
    assert list(pin.paths) == [str((tool_dir / "stale-artifacts.sh").resolve())]


def test_a_bare_head_in_a_user_tool_dir_is_pinned_and_auto_executes(
    client: TestClient, db: Persistence, calls: list, tool_dir: Path, tmp_path: Path
) -> None:
    prompt = _execute(client, "stale-artifacts.sh", tmp_path)["prompt"]
    pending = client.post("/pending", json={"prompt_id": prompt["id"]}).json()["prompts"][0]
    assert pending["script_pinned"] is True
    assert _decide(client, prompt["id"]).status_code == 200
    assert _execute(client, "stale-artifacts.sh", tmp_path)["decision"] == "executed"  # once
    assert _execute(client, "stale-artifacts.sh", tmp_path)["decision"] == "executed"  # rule
    assert calls[-1][1].approval_rule.kind == "script"
    # the trusted-dir path form shares the template and the file: also covered
    absolute = str(tool_dir / "stale-artifacts.sh")
    assert _execute(client, absolute, tmp_path)["decision"] == "executed"

    (tool_dir / "stale-artifacts.sh").write_text("#!/bin/sh\necho changed\n")
    result = _execute(client, "stale-artifacts.sh", tmp_path)
    assert result["decision"] == "prompt_required"
    assert "content changed since approval" in result["prompt"]["why"]


# --- refusals ---------------------------------------------------------------------------


def test_a_system_binary_head_cannot_be_script_approved(
    client: TestClient, db: Persistence, tmp_path: Path
) -> None:
    command = "curl https://example.com/data.json"
    prompt = _execute(client, command, tmp_path)["prompt"]
    pending = client.post("/pending", json={"prompt_id": prompt["id"]}).json()["prompts"][0]
    assert pending["script_pinned"] is False
    resp = _decide(client, prompt["id"])
    assert resp.status_code == 400
    assert "no script file" in resp.json()["detail"]
    assert _rows(db, "script_approvals") == []
    assert (
        client.post("/pending", json={"prompt_id": prompt["id"]}).json()["prompts"][0][
            "approve_decision"
        ]
        is None
    )  # never downgraded to a one-shot approval


@pytest.mark.parametrize("command", ["bash $SCRIPT", "bash ./*.sh", "bash -c 'echo hi'"])
def test_unpinnable_or_scriptless_commands_are_refused(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path, command: str
) -> None:
    prompt = _execute(client, command, tmp_path)["prompt"]
    resp = _decide(client, prompt["id"])
    assert resp.status_code in (400, 403)
    assert resp.json()["detail"]
    assert _rows(db, "script_approvals") == []


def test_content_changed_before_the_decision_is_refused(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    prompt = _execute(client, SCRIPT_CMD, tmp_path)["prompt"]
    script.write_text("echo swapped after the prompt\n")
    resp = _decide(client, prompt["id"])
    assert resp.status_code == 400
    assert "script changed" in resp.json()["detail"]
    assert _rows(db, "script_approvals") == []


def test_a_detached_prompt_cannot_be_script_approved(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    body = {"command": SCRIPT_CMD, "cwd": str(tmp_path), "agent_id": AGENT, "detach": True}
    prompt = client.post("/execute", json=body).json()["prompt"]
    resp = _decide(client, prompt["id"])
    assert resp.status_code == 400
    assert "detach" in resp.json()["detail"]
    assert _rows(db, "script_approvals") == []


# --- content changed between approval and dispatch --------------------------------------


def test_a_change_before_the_one_run_burns_it_and_reprompts(
    client: TestClient, calls: list, script: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _approve_script(client, SCRIPT_CMD, tmp_path)
    monkeypatch.setattr(script_pin, "approval_pin_matches", lambda *_a: False)
    result = _execute(client, SCRIPT_CMD, tmp_path)
    assert result["decision"] == "prompt_required"
    assert "changed" in result["prompt"]["why"]
    assert calls == []


def test_a_change_between_lookup_and_dispatch_does_not_run(
    client: TestClient, calls: list, script: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    # the lookup still sees the approved content, the re-check just before dispatch does not
    monkeypatch.setattr(script_pin, "approval_pin_matches", lambda *_a: False)
    result = _execute(client, SCRIPT_CMD, tmp_path)
    assert result["decision"] == "prompt_required"
    # nothing differs in the path/content split here: the generic text
    assert "script changed since approval" in result["prompt"]["why"]
    assert len(calls) == 1


def test_the_lookup_hashes_nothing_without_a_rule_for_the_template(
    script: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hashed: list[str] = []
    original = script_pin.approval_pin

    def _counting(command: str, cwd: str) -> Any:
        hashed.append(command)
        return original(command, cwd)

    monkeypatch.setattr(script_pin, "approval_pin", _counting)
    srv._match_script_approval("bash <cwd_path>", SCRIPT_CMD, str(tmp_path))
    assert hashed == []


# --- revoke and list --------------------------------------------------------------------


def test_list_shows_the_rows(client: TestClient, calls: list, script: Path, tmp_path: Path) -> None:
    approved = _approve_script(client, SCRIPT_CMD, tmp_path)
    [info] = client.post("/script_approvals", json={}).json()["approvals"]
    pin = script_pin.approval_pin(SCRIPT_CMD, str(tmp_path))
    assert info["id"] == approved["script_approval_id"]
    assert info["template"] == approved["approved"]["normalized_template"]
    assert info["paths"] == [str(script.resolve())]
    assert info["sha256"] == pin.sha256[:12]
    assert info["approved_by"] == "banner"  # the authenticated surface (#183)
    assert info["created_at"]


def test_revoke_makes_the_next_run_prompt_and_is_audited(
    client: TestClient, db: Persistence, calls: list, script: Path, tmp_path: Path
) -> None:
    approved = _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    approval_id = approved["script_approval_id"]
    resp = client.post(
        "/script_approvals/revoke",
        json={"id": approval_id, "approver_agent_id": "primary", "reason": "done"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["approval"]["revoked_at"]
    assert _execute(client, SCRIPT_CMD, tmp_path)["decision"] == "prompt_required"
    assert len(calls) == 1
    assert client.post("/script_approvals", json={}).json()["approvals"] == []
    listed = client.post("/script_approvals", json={"include_revoked": True}).json()
    assert [a["id"] for a in listed["approvals"]] == [approval_id]
    audit = client.post(
        "/audit", json={"mode": "revocations", "rule_kind": "script", "cause": "revoked"}
    ).json()
    [entry] = audit["rows"]
    assert (entry["rule_id"], entry["approver_agent_id"], entry["reason"]) == (
        approval_id,
        "banner",
        "done",
    )
    again = client.post(
        "/script_approvals/revoke", json={"id": approval_id, "approver_agent_id": "primary"}
    )
    assert again.status_code == 404


@pytest.mark.parametrize("approver", [None, AGENT, "primary"])
def test_revoke_needs_a_human_peer(
    client: TestClient,
    db: Persistence,
    script: Path,
    tmp_path: Path,
    approver: str | None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    approved = _approve_script(client, SCRIPT_CMD, tmp_path)

    def no_peer(_scope: object) -> str:  # TCP: no authenticated peer (#183)
        raise peer_auth.HumanOnlyError(peer_auth.HUMAN_ONLY_DETAIL)

    monkeypatch.setattr(peer_auth, "human_approver", no_peer)
    resp = client.post(
        "/script_approvals/revoke",
        json={"id": approved["script_approval_id"], "approver_agent_id": approver},
    )
    assert resp.status_code == 403
    assert len(_active(db)) == 1


def test_mcp_tools_list_but_revoke_refuses(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    approved = _approve_script(client, SCRIPT_CMD, tmp_path)

    def _call(name: str, arguments: dict) -> dict:
        body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
        resp = client.post("/mcp", json=body)
        return json.loads(resp.json()["result"]["content"][0]["text"])

    listed = _call("shell_list_script_approvals", {})
    assert [a["id"] for a in listed["approvals"]] == [approved["script_approval_id"]]
    refused = _call(
        "shell_revoke_script_approval",
        {"id": approved["script_approval_id"], "approver_agent_id": "primary"},
    )
    assert refused["human_only"] is True  # agents cannot revoke (#183)
    assert len(_active(db)) == 1


def test_deny_of_the_source_prompt_revokes_its_script_approval(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    approved = _approve_script(client, SCRIPT_CMD, tmp_path)
    assert _decide(client, approved["approved"]["id"], "deny").status_code == 200
    assert _active(db) == []
    [entry] = client.post("/audit", json={"mode": "revocations"}).json()["rows"]
    assert (entry["rule_kind"], entry["cause"]) == ("script", "deny")


# --- old-instance decisions (issue #155) ------------------------------------------------


def _old_instance_decision(
    db: Persistence, prompt_id: str, decision: str, *, state: str = "live"
) -> None:
    """What a pre-approve_script instance does to a prompt: append a prompt_decisions row
    (and set the live prompt's decision); it never touches script_approvals or rule_epoch."""
    with sqlite3.connect(db.db_path) as conn:
        conn.execute(
            "INSERT INTO prompt_decisions (prompt_id, decided_at, requested_decision, "
            "effective_decision, previous_decision, prompt_state, prompt_updated, "
            "revoked_rules) VALUES (?, '2000-01-01T00:00:00+00:00', ?, ?, 'approve_script', "
            "?, ?, 0)",
            (prompt_id, decision, decision, state, int(state == "live")),
        )
        if state == "live":
            conn.execute(
                "UPDATE pending_prompts SET approve_decision = ? WHERE id = ?",
                (decision, prompt_id),
            )


def _rule_of(db: Persistence) -> tuple[int, str, str]:
    [row] = _active(db)
    return row["id"], row["template"], row["source_prompt_id"]


def _assert_inactive(db: Persistence, rule_id: int, template: str, epoch: int) -> None:
    assert db.active_script_approvals(template) == []
    assert db.rule_still_active("script", rule_id) is False
    assert db.rule_epoch() == epoch  # nothing revoked it: only the predicate did


@pytest.mark.parametrize("decision", ["deny", "approve_once"])
def test_old_instance_decision_on_a_live_source_prompt_deactivates(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path, decision: str
) -> None:
    _approve_script(client, SCRIPT_CMD, tmp_path)
    rule_id, template, pid = _rule_of(db)
    assert db.rule_still_active("script", rule_id) is True
    epoch = db.rule_epoch()
    _old_instance_decision(db, pid, decision)
    _assert_inactive(db, rule_id, template, epoch)
    assert len(_active(db)) == 1  # the row itself is untouched


@pytest.mark.parametrize("state", ["consumed", "expired", "missing"])
def test_old_instance_deny_of_a_closed_source_prompt_deactivates(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path, state: str
) -> None:
    _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    rule_id, template, pid = _rule_of(db)
    epoch = db.rule_epoch()
    with sqlite3.connect(db.db_path) as conn:
        if state == "expired":  # genuinely expired and not consumed
            conn.execute(
                "UPDATE pending_prompts SET expires_at = '2000-01-01T00:00:00+00:00', "
                "consumed_at = NULL WHERE id = ?",
                (pid,),
            )
        elif state == "missing":  # the pending_prompts row is gone
            conn.execute("DELETE FROM pending_prompts WHERE id = ?", (pid,))
    _old_instance_decision(db, pid, "deny", state=state)
    _assert_inactive(db, rule_id, template, epoch)


def test_listing_marks_predicate_dead_rules_inactive(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    _approve_script(client, SCRIPT_CMD, tmp_path)
    rule_id, _template, pid = _rule_of(db)
    [live] = client.post("/script_approvals", json={}).json()["approvals"]
    assert live["active"] is True
    _old_instance_decision(db, pid, "deny")
    [dead] = client.post("/script_approvals", json={}).json()["approvals"]
    assert (dead["id"], dead["active"], dead["revoked_at"]) == (rule_id, False, None)


def test_latest_decision_lookup_uses_the_index_without_a_sort(db: Persistence) -> None:
    with sqlite3.connect(db.db_path) as conn:
        plan = " ".join(
            r[3]
            for r in conn.execute(
                "EXPLAIN QUERY PLAN SELECT effective_decision FROM prompt_decisions "
                "WHERE prompt_id = ? ORDER BY id DESC LIMIT 1",
                ("p",),
            )
        )
    assert "idx_prompt_decisions_prompt" in plan
    assert "TEMP B-TREE" not in plan.upper()


def test_consumed_or_expired_source_prompt_keeps_the_rule_active(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    _approve_and_use_once(client, SCRIPT_CMD, tmp_path)  # consumes the source prompt
    rule_id, template, pid = _rule_of(db)
    with sqlite3.connect(db.db_path) as conn:
        conn.execute(
            "UPDATE pending_prompts SET expires_at = '2000-01-01T00:00:00+00:00' WHERE id = ?",
            (pid,),
        )
    assert [r["id"] for r in db.active_script_approvals(template)] == [rule_id]
    assert db.rule_still_active("script", rule_id) is True


def test_the_latest_decision_by_id_decides_not_decided_at(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    _approve_script(client, SCRIPT_CMD, tmp_path)
    rule_id, _template, pid = _rule_of(db)
    _old_instance_decision(db, pid, "deny")  # decided_at is year 2000, but it is the newest id
    assert db.rule_still_active("script", rule_id) is False


def test_missing_decision_history_or_source_fails_closed(db: Persistence) -> None:
    with sqlite3.connect(db.db_path) as conn:
        conn.execute(
            "INSERT INTO script_approvals (template, pin_sha256, script_paths, created_at, "
            "source_prompt_id) VALUES ('t', 'p', '{}', 'now', 'no-history')"
        )
        conn.execute(
            "INSERT INTO script_approvals (template, pin_sha256, script_paths, created_at) "
            "VALUES ('t', 'q', '{}', 'now')"
        )
    assert db.active_script_approvals("t") == []
    assert [db.rule_still_active("script", i) for i in (1, 2)] == [False, False]


def test_old_instance_deny_stops_the_next_run_auto_executing(
    client: TestClient, db: Persistence, calls: list, script: Path, tmp_path: Path
) -> None:
    _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    assert _execute(client, SCRIPT_CMD, tmp_path)["decision"] == "executed"
    _old_instance_decision(db, _rule_of(db)[2], "deny", state="consumed")
    n_calls = len(calls)
    result = _execute(client, SCRIPT_CMD, tmp_path)
    assert result["decision"] != "executed"
    assert len(calls) == n_calls


def test_old_instance_deny_between_match_and_dispatch_blocks_the_run(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    rule_id, template, pid = _rule_of(db)
    req = ExecuteRequest(command=SCRIPT_CMD, cwd=str(tmp_path), agent_id=AGENT)
    rule = ApprovalRuleMatch("script", rule_id, template, "honoured", epoch=db.rule_epoch())
    assert asyncio.run(srv._recheck_rule_epoch(req, rule)) is rule

    guard = srv._epoch_guard(SimpleNamespace(approval_rule=rule))  # type: ignore[arg-type]
    assert guard is not None
    assert guard() is True

    _old_instance_decision(db, pid, "deny", state="consumed")  # epoch unchanged
    assert db.rule_epoch() == rule.epoch
    with pytest.raises(srv._RuleRevokedError):
        asyncio.run(srv._recheck_rule_epoch(req, rule))
    assert guard() is False


def test_user_version_is_the_schema_version_and_init_is_idempotent(tmp_path: Path) -> None:
    path = tmp_path / "v.sqlite3"
    Persistence(db_path=path)
    Persistence(db_path=path)

    def _version() -> int:
        with sqlite3.connect(path) as conn:
            return int(conn.execute("PRAGMA user_version").fetchone()[0])

    assert _version() == SCHEMA_VERSION


def _approved_prompt(db: Persistence, cmd: str) -> tuple[str, str]:
    pid = db.create_pending_prompt(
        agent_id="a",
        cwd="/tmp",
        raw_cmd=cmd,
        normalized_template="pip install <pkg>",
        command_tier=4,
        matched_rule_category="package",
        decision_path=["T4 match"],
    )
    token = db.approve_prompt(prompt_id=pid, decision="approve_once", approver_agent_id="primary")
    assert token
    return pid, token


@pytest.mark.parametrize("user_version", [0, 1])
def test_upgrade_expires_really_approved_legacy_grants_on_both_paths(
    tmp_path: Path, user_version: int
) -> None:
    """A one-run approval from before #183 (self-asserted approver) can be spent neither by
    its token nor token-lessly by command, in databases at user_version 0 and 1; the row is
    kept as history; a grant made after the migration survives a restart."""
    path = tmp_path / "legacy.sqlite3"
    db = Persistence(db_path=path)
    pid, token = _approved_prompt(db, "pip install x")
    _pid2, token2 = _approved_prompt(db, "pip install y")
    with sqlite3.connect(path) as conn:  # make it look like a database from before the change
        conn.execute("DELETE FROM legacy_grants_expired")
        conn.execute(f"PRAGMA user_version = {user_version}")
    db.close()

    db = Persistence(db_path=path)
    assert db.consume_approve_token(token=token) is None
    assert db.consume_approval_by_command(raw_cmd="pip install y", cwd="/tmp", agent_id="a") is None
    assert db.consume_approve_token(token=token2) is None
    kept = db.get_pending_prompt(pid)
    assert kept is not None
    assert kept["approve_decision"] == "approve_once"  # audit history is preserved
    assert kept["approved_at"] is not None

    # a grant made after the migration survives a restart (the migration runs once)
    _pid3, token3 = _approved_prompt(db, "pip install z")
    db.close()
    db = Persistence(db_path=path)
    assert db.peek_approve_token(token=token3) is not None
    assert db.consume_approval_by_command(raw_cmd="pip install z", cwd="/tmp", agent_id="a")


def test_an_erroring_epoch_guard_stops_a_script_run(
    client: TestClient,
    db: Persistence,
    script: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    rule_id, template, _pid = _rule_of(db)
    rule = ApprovalRuleMatch("script", rule_id, template, "honoured", epoch=db.rule_epoch())
    guard = srv._epoch_guard(SimpleNamespace(approval_rule=rule))  # type: ignore[arg-type]

    def _boom(*_a: Any) -> bool:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(db, "rule_still_active", _boom)
    msg = asyncio.run(executor._guard_stop_message_async(None, guard))
    assert msg == executor.GUARD_ERROR_MESSAGE


def test_replacing_a_predicate_dead_rule_keeps_only_the_new_one_active(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    _approve_script(client, SCRIPT_CMD, tmp_path)
    old_id, template, old_pid = _rule_of(db)
    _old_instance_decision(db, old_pid, "deny")
    assert db.rule_still_active("script", old_id) is False

    new_prompt = _execute(client, SCRIPT_CMD, tmp_path)["prompt"]
    assert _decide(client, new_prompt["id"]).status_code == 200
    [new] = _active(db)
    assert new["id"] != old_id
    assert db.rule_still_active("script", new["id"]) is True
    assert db.rule_still_active("script", old_id) is False
    assert [r["id"] for r in db.active_script_approvals(template)] == [new["id"]]


# --- what a script approval never lifts -------------------------------------------------


def _insert_rule(db: Persistence, command: str, cwd: Path, agent: str = AGENT) -> int:
    """A script approval for `command`'s template and current pin, without a prompt."""
    cls = classify(command, str(cwd), agent)
    pin = script_pin.approval_pin(command, str(cwd))
    assert pin is not None
    return _raw_rule(db, cls.template, pin.sha256, pin.paths_json)


def test_a_deny_rule_still_wins(
    client: TestClient, db: Persistence, calls: list, script: Path, tmp_path: Path
) -> None:
    command = "sudo bash ./x.sh"  # T0 (privilege) in the catalog
    _insert_rule(db, command, tmp_path)
    assert _execute(client, command, tmp_path)["decision"] == "denied"
    assert calls == []


@pytest.mark.parametrize(
    ("rules_toml", "command"),
    [
        (
            "[[deny]]\npattern = 'x\\.sh\\s+--forbidden'\nreason = 'test deny'\n",
            "bash ./x.sh --forbidden",
        ),
        ('[[protected]]\nglob = "{tmp}/frozen/**"\n', "bash ./x.sh > frozen/out"),
    ],
    ids=["deny_rule", "protected_path"],
)
def test_user_deny_rules_and_protected_paths_still_win(
    client: TestClient,
    db: Persistence,
    calls: list,
    script: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    rules_toml: str,
    command: str,
) -> None:
    (tmp_path / "frozen").mkdir()
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / "rules.toml").write_text(rules_toml.format(tmp=tmp_path))
    monkeypatch.setenv(rules.CONFIG_DIR_ENV, str(cfg))
    _insert_rule(db, command, tmp_path)
    assert _execute(client, command, tmp_path)["decision"] == "denied"
    assert calls == []


def test_a_path_guarded_command_is_never_covered(
    client: TestClient, db: Persistence, calls: list, script: Path, tmp_path: Path
) -> None:
    command = "bash ./x.sh > /etc/shell-runner-issue-153"
    assert classify(command, str(tmp_path), AGENT).path_guarded
    _insert_rule(db, command, tmp_path)
    result = _execute(client, command, tmp_path)
    assert result["decision"] in ("prompt_required", "denied")
    assert calls == []
    if result["decision"] == "prompt_required":
        assert _decide(client, result["prompt"]["id"]).status_code == 400


def test_the_agent_cap_still_applies(
    client: TestClient, db: Persistence, calls: list, script: Path, tmp_path: Path
) -> None:
    _insert_rule(db, SCRIPT_CMD, tmp_path)
    result = _execute(client, SCRIPT_CMD, tmp_path, CAPPED_AGENT)
    assert result["decision"] == "prompt_required"
    assert calls == []


def test_a_detached_run_is_never_covered(
    client: TestClient, db: Persistence, calls: list, script: Path, tmp_path: Path
) -> None:
    _insert_rule(db, SCRIPT_CMD, tmp_path)
    body = {"command": SCRIPT_CMD, "cwd": str(tmp_path), "agent_id": AGENT, "detach": True}
    assert client.post("/execute", json=body).json()["decision"] == "prompt_required"
    assert calls == []


# --- persistence ------------------------------------------------------------------------


def test_decide_prompt_requires_a_script_rule_for_approve_script(db: Persistence) -> None:
    prompt_id = db.create_pending_prompt(
        agent_id=AGENT,
        cwd="/tmp",
        raw_cmd="bash ./x.sh",
        normalized_template="bash <cwd_path>",
        command_tier=3,
        matched_rule_category=None,
        decision_path=[],
    )
    with pytest.raises(ValueError, match="script_rule"):
        db.decide_prompt(prompt_id=prompt_id, decision="approve_script")
    with pytest.raises(ValueError, match="script_rule"):
        db.decide_prompt(
            prompt_id=prompt_id,
            decision="approve_once",
            script_rule=ScriptApprovalRule("a" * 64, "{}"),
        )


def test_reapproving_the_same_key_replaces_the_active_row(db: Persistence) -> None:
    ids = []
    for _ in range(2):
        prompt_id = db.create_pending_prompt(
            agent_id=AGENT,
            cwd="/tmp",
            raw_cmd="bash ./x.sh",
            normalized_template="bash <cwd_path>",
            command_tier=3,
            matched_rule_category=None,
            decision_path=[],
        )
        outcome = db.decide_prompt(
            prompt_id=prompt_id,
            decision="approve_script",
            script_rule=ScriptApprovalRule("b" * 64, "{}", "primary"),
        )
        ids.append(outcome.script_approval_id)
    assert [r["id"] for r in db.active_script_approvals("bash <cwd_path>")] == [ids[1]]
    [entry] = db.audit_query(mode="revocations")["rows"]
    assert (entry["rule_kind"], entry["cause"], entry["rule_id"]) == ("script", "replaced", ids[0])


_OLD_RULE_REVOCATIONS = """
CREATE TABLE rule_revocations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    revoked_at TEXT NOT NULL,
    prompt_id TEXT NOT NULL,
    approver_agent_id TEXT,
    rule_kind TEXT NOT NULL CHECK(rule_kind IN ('template','template_global','verb')),
    rule_id INTEGER NOT NULL,
    rule_text TEXT NOT NULL,
    rule_agent_id TEXT,
    cwd_prefix TEXT,
    reason TEXT,
    cause TEXT NOT NULL CHECK(cause IN ('deny','approve_once','approve_template',
        'approve_template_global','approve_verb','replaced')),
    rule_prompt_id TEXT
)
"""


def test_migration_of_an_existing_db_without_the_table(tmp_path: Path) -> None:
    path = tmp_path / "old.sqlite3"
    with sqlite3.connect(path) as conn:
        conn.execute(_OLD_RULE_REVOCATIONS)
        conn.execute(
            "INSERT INTO rule_revocations (revoked_at, prompt_id, rule_kind, rule_id, "
            "rule_text, cause) VALUES ('then', 'p-old', 'verb', 7, 'make', 'deny')"
        )
        conn.execute(
            "CREATE TABLE pending_prompts (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, "
            "expires_at TEXT NOT NULL, agent_id TEXT NOT NULL, cwd TEXT NOT NULL, "
            "raw_cmd TEXT NOT NULL, normalized_template TEXT NOT NULL, "
            "command_tier INTEGER NOT NULL, matched_rule_category TEXT, "
            "decision_path_json TEXT, approve_token TEXT, approve_decision TEXT, "
            "approved_at TEXT, consumed_at TEXT)"
        )
    migrated = Persistence(db_path=path)
    Persistence(db_path=path)  # idempotent
    with sqlite3.connect(path) as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert "script_approvals" in tables
        assert "rule_revocations_new" not in tables
        columns = {r[1] for r in conn.execute("PRAGMA table_info(pending_prompts)")}
        assert "script_approval_sha256" in columns
        old = conn.execute("SELECT id, prompt_id, cause FROM rule_revocations").fetchall()
        assert old == [(1, "p-old", "deny")]
        indexes = {r[1] for r in conn.execute("PRAGMA index_list(rule_revocations)")}
        assert {"idx_rule_revocations_revoked_at", "idx_rule_revocations_prompt"} <= indexes
    # the new rule kind and causes are accepted after the rebuild
    prompt_id = migrated.create_pending_prompt(
        agent_id=AGENT,
        cwd="/tmp",
        raw_cmd="bash ./x.sh",
        normalized_template="bash <cwd_path>",
        command_tier=3,
        matched_rule_category=None,
        decision_path=[],
    )
    approval = migrated.decide_prompt(
        prompt_id=prompt_id,
        decision="approve_script",
        script_rule=ScriptApprovalRule("c" * 64, "{}", "primary"),
    ).script_approval_id
    assert approval is not None
    assert migrated.revoke_script_approval(approval, approver_agent_id="primary") is not None
    causes = [r["cause"] for r in migrated.audit_query(mode="revocations")["rows"]]
    assert causes == ["revoked", "deny"]


def test_migration_keeps_the_autoincrement_sequence(tmp_path: Path) -> None:
    path = tmp_path / "seq.sqlite3"
    with sqlite3.connect(path) as conn:
        conn.execute(_OLD_RULE_REVOCATIONS)
        for n in range(5):
            conn.execute(
                "INSERT INTO rule_revocations (revoked_at, prompt_id, rule_kind, rule_id, "
                "rule_text, cause) VALUES ('then', ?, 'verb', 7, 'make', 'deny')",
                (f"p-{n}",),
            )
        conn.execute("DELETE FROM rule_revocations WHERE id >= 4")  # seq stays 5
    migrated = Persistence(db_path=path)
    prompt_id = migrated.create_pending_prompt(
        agent_id=AGENT,
        cwd="/tmp",
        raw_cmd="bash ./x.sh",
        normalized_template="bash <cwd_path>",
        command_tier=3,
        matched_rule_category=None,
        decision_path=[],
    )
    approval = migrated.decide_prompt(
        prompt_id=prompt_id,
        decision="approve_script",
        script_rule=ScriptApprovalRule("d" * 64, "{}", "primary"),
    ).script_approval_id
    assert approval is not None
    migrated.revoke_script_approval(approval, approver_agent_id="primary")
    with sqlite3.connect(path) as conn:
        ids = [r[0] for r in conn.execute("SELECT id FROM rule_revocations ORDER BY id")]
    assert ids == [1, 2, 3, 6]  # 4 and 5 are never reused


def test_migration_of_a_pre_release_table_without_cause(tmp_path: Path) -> None:
    path = tmp_path / "older.sqlite3"
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE rule_revocations (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "revoked_at TEXT NOT NULL, prompt_id TEXT NOT NULL, approver_agent_id TEXT, "
            "rule_kind TEXT NOT NULL CHECK(rule_kind IN ('template','template_global','verb')), "
            "rule_id INTEGER NOT NULL, rule_text TEXT NOT NULL, rule_agent_id TEXT, "
            "cwd_prefix TEXT, reason TEXT)"
        )
        conn.execute(
            "INSERT INTO rule_revocations (revoked_at, prompt_id, rule_kind, rule_id, "
            "rule_text) VALUES ('then', 'p-old', 'template', 3, 'make test')"
        )
    db = Persistence(db_path=path)
    [row] = db.audit_query(mode="revocations")["rows"]
    assert (row["prompt_id"], row["cause"], row["rule_prompt_id"]) == ("p-old", "unknown", None)


# --- auto-revoke on a pin-guard trip, and the seal plan of a dispatch (#158 / #160) ----------


def _pin_ctx(
    cwd: Path,
    *,
    rule_id: int | None = None,
    prompt_id: str | None = None,
    epoch: int = 0,
) -> srv._DispatchContext:
    """A dispatch context of a script run, carrying the stats/paths its pin was hashed from."""
    pin = script_pin.approval_pin(SCRIPT_CMD, str(cwd))
    assert pin is not None
    rule = (
        ApprovalRuleMatch("script", rule_id, "t", "honoured", epoch)
        if rule_id is not None
        else None
    )
    return srv._DispatchContext(
        template="t",
        command_tier=2,
        final_tier=2,
        matched_rule_pattern=None,
        matched_rule_category=None,
        decision_path=[],
        normalizer_warnings=[],
        protected_path_match=None,
        flagged=0,
        approval_id=prompt_id,
        approval_rule=rule,
        script_stats=pin.stats,
        script_paths=pin.paths,
    )


def _revocations(db: Persistence) -> list[dict]:
    return _rows(db, "rule_revocations")


def test_a_trip_revokes_the_matched_rule_once_and_audits_it(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    approved = _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    rule_id = approved["script_approval_id"]
    ctx = _pin_ctx(tmp_path, rule_id=rule_id)
    epoch = db.rule_epoch()

    srv._revoke_on_pin_trip(ctx)
    srv._revoke_on_pin_trip(ctx)  # idempotent

    assert _active(db) == []
    assert not db.rule_still_active("script", rule_id)
    assert db.rule_epoch() == epoch + 1
    [row] = _revocations(db)
    assert (row["rule_kind"], row["rule_id"], row["cause"]) == ("script", rule_id, "revoked")
    assert (row["reason"], row["approver_agent_id"]) == ("pin_guard_tripped", srv.PIN_GUARD_AGENT)
    assert _execute(client, SCRIPT_CMD, tmp_path)["decision"] == "prompt_required"


def test_a_trip_without_a_rule_id_finds_the_rule_by_its_source_prompt(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    prompt = _execute(client, SCRIPT_CMD, tmp_path)["prompt"]
    assert _decide(client, prompt["id"]).status_code == 200  # the one-run grant is unspent
    assert db.active_script_approval_for_prompt(prompt["id"]) is not None
    ctx = _pin_ctx(tmp_path, prompt_id=prompt["id"])  # the first run: no ApprovalRuleMatch yet

    srv._revoke_on_pin_trip(ctx)
    srv._revoke_on_pin_trip(ctx)

    assert _active(db) == []
    assert db.active_script_approval_for_prompt(prompt["id"]) is None
    [row] = _revocations(db)
    assert (row["reason"], row["rule_prompt_id"]) == ("pin_guard_tripped", prompt["id"])


def test_a_trip_with_no_rule_behind_it_revokes_nothing(db: Persistence, tmp_path: Path) -> None:
    (tmp_path / "x.sh").write_text("echo hi\n")
    srv._revoke_on_pin_trip(_pin_ctx(tmp_path))
    srv._revoke_on_pin_trip(_pin_ctx(tmp_path, prompt_id="no-such-prompt"))
    assert _revocations(db) == []
    assert db.rule_epoch() == 0


def test_the_pin_guard_revokes_on_its_first_false_only(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    approved = _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    guard = srv._pin_guard(_pin_ctx(tmp_path, rule_id=approved["script_approval_id"]))
    assert guard is not None
    assert guard() is True
    assert _active(db) != []  # a clean check revokes nothing

    script.write_text("echo changed!\n")
    epoch = db.rule_epoch()
    assert guard() is False
    assert guard() is False
    assert _active(db) == []
    assert db.rule_epoch() == epoch + 1
    assert len(_revocations(db)) == 1


def test_a_database_error_while_revoking_is_logged_and_the_guard_still_fails_closed(
    client: TestClient,
    db: Persistence,
    script: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    approved = _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    guard = srv._pin_guard(_pin_ctx(tmp_path, rule_id=approved["script_approval_id"]))
    assert guard is not None

    def locked(*_args: Any, **_kwargs: Any) -> Any:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(db, "revoke_script_approval", locked)
    script.write_text("echo changed!\n")

    assert guard() is False  # fails closed, no exception
    assert "could not auto-revoke" in caplog.text
    assert len(_active(db)) == 1  # the rule is still there: the next trip tries again


def test_a_failed_revoke_is_retried_by_the_next_guard_check(
    client: TestClient,
    db: Persistence,
    script: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    approved = _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    guard = srv._pin_guard(_pin_ctx(tmp_path, rule_id=approved["script_approval_id"]))
    assert guard is not None
    real_revoke = db.revoke_script_approval

    def locked(*_args: Any, **_kwargs: Any) -> Any:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(db, "revoke_script_approval", locked)
    script.write_text("echo changed!\n")
    assert guard() is False
    assert len(_active(db)) == 1

    monkeypatch.setattr(db, "revoke_script_approval", real_revoke)
    assert guard() is False  # the later check retries and now revokes
    assert _active(db) == []


def test_a_sealed_guard_ignores_a_stat_only_change_but_not_a_content_change(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    approved = _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    ctx = _pin_ctx(tmp_path, rule_id=approved["script_approval_id"])
    sealed = srv._pin_guard(ctx, sealed_path=str(script.resolve()))
    detect_only = srv._pin_guard(ctx)
    assert sealed is not None
    assert detect_only is not None

    script.write_bytes(script.read_bytes())
    os.utime(script, ns=(1, 1))  # mtime / ctime change, bytes identical
    assert sealed() is True
    assert _active(db) != []
    assert detect_only() is False  # without the copy a stat change still fails closed

    script.write_text("echo changed!\n")
    assert sealed() is False


def test_a_sealed_guard_revokes_when_a_pinned_symlink_is_repointed_with_equal_bytes(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    approved = _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    ctx = _pin_ctx(tmp_path, rule_id=approved["script_approval_id"])
    real = str(script.resolve())
    link = tmp_path / "link.sh"
    link.symlink_to(script)
    twin = tmp_path / "twin.sh"
    twin.write_bytes(script.read_bytes())  # same bytes, another file
    key = f"{script_pin.LINK_PREFIX}{link}"
    ctx = dataclasses.replace(
        ctx,
        script_stats={**(ctx.script_stats or {}), key: real},
        script_paths={**(ctx.script_paths or {}), key: real},
    )
    sealed = srv._pin_guard(ctx, sealed_path=real)
    assert sealed is not None
    assert sealed() is True

    link.unlink()
    link.symlink_to(twin)  # re-pointed; the final file still hashes the same
    assert sealed() is False
    assert _active(db) == []


def test_a_sealed_guard_revokes_on_a_stat_change_of_a_non_final_pinned_file(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    approved = _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    ctx = _pin_ctx(tmp_path, rule_id=approved["script_approval_id"])
    other = tmp_path / "other.sh"
    other.write_text("echo other\n")
    key = str(other.resolve())
    stats = {**(ctx.script_stats or {}), key: script_pin._stat_key(os.stat(other))}
    paths = {**(ctx.script_paths or {}), key: script_pin._file_sha256(key, [1 << 20])}
    ctx = dataclasses.replace(ctx, script_stats=stats, script_paths=paths)
    sealed = srv._pin_guard(ctx, sealed_path=str(script.resolve()))
    assert sealed is not None
    assert sealed() is True

    os.utime(other, ns=(1, 1))  # stat-only change, same bytes
    assert sealed() is False


def test_the_executor_trip_handler_revokes_through_the_same_path(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    approved = _approve_and_use_once(client, SCRIPT_CMD, tmp_path)
    trip = srv._pin_trip(_pin_ctx(tmp_path, rule_id=approved["script_approval_id"]))
    assert trip is not None
    trip()
    assert _active(db) == []
    assert [r["reason"] for r in _revocations(db)] == ["pin_guard_tripped"]
    plain = _pin_ctx(tmp_path)
    assert srv._pin_trip(dataclasses.replace(plain, script_stats=None)) is None


def test_the_dispatch_plans_a_seal_only_for_a_script_run(
    script: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _pin_ctx(tmp_path)
    plan = srv._seal_plan_for(SCRIPT_CMD, str(tmp_path), ctx)
    assert plan is not None
    assert plan.real_path == str(script.resolve())
    assert ctx.script_paths is not None
    assert plan.sha256 == ctx.script_paths[str(script.resolve())]
    store = script_store.store_dir_for(srv.db.db_path)
    assert plan.store_path == f"{store}/{plan.sha256}.sh"
    no_pin = dataclasses.replace(ctx, script_stats=None)
    assert srv._seal_plan_for(SCRIPT_CMD, str(tmp_path), no_pin) is None
    assert srv._seal_plan_for("bash ./x.sh $HOME", str(tmp_path), ctx) is None

    def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("parser bug")

    monkeypatch.setattr(script_pin, "seal_plan", boom)
    with pytest.raises(HTTPException) as refused:  # fail closed: never run the original by path
        srv._seal_plan_for(SCRIPT_CMD, str(tmp_path), ctx)
    assert refused.value.status_code == 500


# --- the script store: written at approval, garbage-collected on revocation (#158 / #160) ---


def _entries(db: Persistence) -> list[str]:
    store = Path(script_store.store_dir_for(db.db_path))
    return sorted(p.name for p in store.iterdir()) if store.exists() else []


def _script_in(directory: Path, text: str) -> Path:
    directory.mkdir()
    path = directory / "x.sh"
    path.write_text(text)
    return path


def _revoke(client: TestClient, rule_id: int) -> None:
    resp = client.post(
        "/script_approvals/revoke", json={"id": rule_id, "approver_agent_id": "primary"}
    )
    assert resp.status_code == 200, resp.text


def test_approval_writes_the_copy_and_a_store_failure_refuses_it(
    client: TestClient,
    db: Persistence,
    script: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prompt = _execute(client, SCRIPT_CMD, tmp_path)["prompt"]
    real_write = script_store.write_entry

    def unwritable(*_args: Any) -> None:
        raise OSError(30, "Read-only file system")

    monkeypatch.setattr(script_store, "write_entry", unwritable)
    resp = _decide(client, prompt["id"])
    assert resp.status_code == 400, resp.text
    assert "could not be written to the script store" in resp.json()["detail"]
    assert _active(db) == []
    assert _entries(db) == []

    monkeypatch.setattr(script_store, "write_entry", real_write)
    assert _decide(client, prompt["id"]).status_code == 200  # the prompt is still pending
    digest = json.loads(_active(db)[0]["script_paths"])[str(script.resolve())]
    assert _entries(db) == [f"{digest}.sh"]


def test_revoking_rules_removes_copies_no_other_rule_shares(
    client: TestClient, db: Persistence, tmp_path: Path
) -> None:
    _script_in(tmp_path / "one", "echo same\n")
    _script_in(tmp_path / "two", "echo same\n")  # same bytes: one shared entry
    _script_in(tmp_path / "three", "echo other\n")
    ids = {
        name: _approve_script(client, SCRIPT_CMD, tmp_path / name)["script_approval_id"]
        for name in ("one", "two", "three")
    }
    assert len(_entries(db)) == 2

    _revoke(client, ids["one"])
    assert len(_entries(db)) == 2  # still pinned by rule "two"
    _revoke(client, ids["three"])
    assert len(_entries(db)) == 1
    _revoke(client, ids["two"])
    assert _entries(db) == []


def test_a_pin_trip_or_a_deny_garbage_collects_the_copy(
    client: TestClient, db: Persistence, tmp_path: Path
) -> None:
    script = _script_in(tmp_path / "tripped", "echo a\n")
    approved = _approve_and_use_once(client, SCRIPT_CMD, script.parent)
    _script_in(tmp_path / "denied", "echo b\n")
    prompt = _execute(client, SCRIPT_CMD, tmp_path / "denied")["prompt"]
    assert _decide(client, prompt["id"]).status_code == 200
    assert len(_entries(db)) == 2

    srv._revoke_on_pin_trip(_pin_ctx(script.parent, rule_id=approved["script_approval_id"]))
    assert len(_entries(db)) == 1
    assert _decide(client, prompt["id"], "deny").status_code == 200
    assert _entries(db) == []


def test_startup_gc_removes_unreferenced_copies_and_stale_files(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    _approve_script(client, SCRIPT_CMD, tmp_path)
    [kept] = _entries(db)
    store = Path(script_store.store_dir_for(db.db_path))
    (store / f"{'0' * 64}.sh").write_text("orphan\n")
    srv._gc_script_store()  # what the lifespan runs at startup
    assert _entries(db) == [kept]


def test_gc_deletes_nothing_when_the_rules_cannot_be_read(
    client: TestClient,
    db: Persistence,
    script: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _approve_script(client, SCRIPT_CMD, tmp_path)

    def locked(*_args: Any, **_kwargs: Any) -> Any:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(db, "list_script_approvals", locked)
    srv._gc_script_store()
    assert len(_entries(db)) == 1
