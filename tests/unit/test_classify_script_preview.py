"""/classify previews approve_script read-only (issue #247, part 1).

A prompting command whose template has script rules reports whether a rule would auto-run it,
whether the script changed, or that the answer is unknown. Nothing is executed to find out.
"""

from __future__ import annotations

import dataclasses
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from shell_runner import executor, script_pin
from shell_runner import server as srv
from shell_runner.classifier import Tier, classify
from shell_runner.models import ExecuteResponse
from shell_runner.persistence import Persistence

AGENT = "focused-code-modifier"  # AUTO_CAPPED cap
CAPPED_AGENT = "focused-shell-runner"  # APPROVE_ONCE cap
CMD = "bash ./x.sh"


@pytest.fixture(autouse=True)
def _fresh_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Persistence:
    fresh = Persistence(db_path=tmp_path / "test.sqlite3")
    monkeypatch.setattr(srv, "db", fresh)
    monkeypatch.setattr(executor, "_CWD_ROOTS", [tmp_path.resolve()])
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "")
    return fresh


@pytest.fixture
def db(_fresh_db: Persistence) -> Persistence:
    return _fresh_db


@pytest.fixture
def client() -> TestClient:
    return TestClient(srv.app)


@pytest.fixture
def script(tmp_path: Path) -> Path:
    path = tmp_path / "x.sh"
    path.write_text("echo original\n")
    return path


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    recorded: list[Any] = []

    async def _spy(req: Any, ctx: Any, *args: Any, **kwargs: Any) -> ExecuteResponse:
        recorded.append(ctx)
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


def _add_rule(db: Persistence, command: str, cwd: Path, *, pin_of: str | None = None) -> int:
    """An active script rule for `command`'s template, pinned to `pin_of` (default: command)."""
    template = classify(command, str(cwd), AGENT).template
    pin = script_pin.approval_pin(pin_of or command, str(cwd))
    assert pin is not None
    with sqlite3.connect(db.db_path) as conn:
        cur = conn.execute(
            "INSERT INTO script_approvals (template, pin_sha256, script_paths, created_at, "
            "source_prompt_id) VALUES (?, ?, ?, 'now', 'raw-src')",
            (template, pin.sha256, pin.paths_json),
        )
        conn.execute(
            "INSERT OR IGNORE INTO prompt_decisions (prompt_id, decided_at, requested_decision, "
            "effective_decision, prompt_state, prompt_updated, revoked_rules) "
            "VALUES ('raw-src', 'now', 'approve_script', 'approve_script', 'live', 1, 0)"
        )
        return int(cur.lastrowid or 0)


def _classify(client: TestClient, command: str, cwd: Path, agent: str = AGENT) -> dict:
    resp = client.post("/classify", json={"command": command, "cwd": str(cwd), "agent_id": agent})
    assert resp.status_code == 200, resp.text
    return resp.json()


def _execute(client: TestClient, command: str, cwd: Path) -> dict:
    resp = client.post("/execute", json={"command": command, "cwd": str(cwd), "agent_id": AGENT})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_baseline_without_rows_has_no_preview_fields(
    client: TestClient, script: Path, tmp_path: Path
) -> None:
    body = _classify(client, CMD, tmp_path)
    assert body["decision_preview"] == "would_prompt"
    assert body["script_approval"] is None
    assert body["script_approval_id"] is None


def test_no_rows_hashes_nothing(
    client: TestClient, script: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _boom(*_a: Any, **_k: Any) -> None:
        raise AssertionError("script hashed or pinned without rows")

    # instrument the hashing itself, not only approval_pin: nothing under /classify may hash
    monkeypatch.setattr(script_pin, "approval_pin", _boom)
    monkeypatch.setattr(script_pin, "compute_pin", _boom)
    monkeypatch.setattr(script_pin, "_file_sha256", _boom)
    assert _classify(client, CMD, tmp_path)["script_approval"] is None
    cls = classify(CMD, str(tmp_path), AGENT)  # the helper in isolation
    assert srv._script_approval_preview(cls, CMD, str(tmp_path)) == (cls, None, None)


def test_matching_rule_is_reported_and_would_execute(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    rule_id = _add_rule(db, CMD, tmp_path)
    body = _classify(client, CMD, tmp_path)
    assert body["script_approval"] == "would_auto_run"
    assert body["script_approval_id"] == rule_id
    assert body["decision_preview"] == "would_execute"
    assert body["effective_tier"] == 2


def test_changed_script_reports_script_changed_and_still_prompts(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    rule_id = _add_rule(db, CMD, tmp_path)
    script.write_text("echo rewritten\n")
    body = _classify(client, CMD, tmp_path)
    assert body["script_approval"] == "script_changed"
    assert body["script_approval_id"] == rule_id
    assert body["decision_preview"] == "would_prompt"


def test_another_agents_cap_blocks_the_preview(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    _add_rule(db, CMD, tmp_path)
    body = _classify(client, CMD, tmp_path, CAPPED_AGENT)
    assert body["script_approval"] is None
    assert body["decision_preview"] == "would_prompt"


def test_env_altering_command_gets_no_preview(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    _add_rule(db, "env bash ./x.sh", tmp_path, pin_of=CMD)
    body = _classify(client, "env bash ./x.sh", tmp_path)
    assert body["script_approval"] is None
    assert body["decision_preview"] != "would_execute"


def test_unpinnable_and_other_refusals_get_no_preview(
    db: Persistence, script: Path, tmp_path: Path
) -> None:
    _add_rule(db, CMD, tmp_path)
    cls = classify(CMD, str(tmp_path), AGENT)
    assert srv._script_approval_preview(cls, CMD, str(tmp_path))[1] == "would_auto_run"
    for refusal in (
        {"script_unpinnable": True},
        {"path_guarded": True},
        {"non_durable_reason": "x"},
    ):
        refused = dataclasses.replace(cls, **refusal)
        assert srv._script_approval_preview(refused, CMD, str(tmp_path))[1:] == (None, None)


def test_preview_never_runs_anything_for_a_module_probe(
    client: TestClient, db: Persistence, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # an installed (non-local) module: pinning it normally runs `interp -I -c <probe>`
    cmd = f"{sys.executable} -I -m json.tool"
    cls = classify(cmd, str(tmp_path), AGENT)  # the classifier's own analysis, before patching
    assert not cls.script_unpinnable
    assert srv._script_approval_refusal(cls) is None
    assert script_pin.env_altering_reason(cmd) is None
    assert cls.tier in (Tier.APPROVE_ONCE, Tier.ALWAYS_APPROVE)
    template = cls.template

    async def _classified(*_a: Any, **_k: Any) -> Any:
        return cls

    monkeypatch.setattr(srv.offload, "classify_async", _classified)
    with sqlite3.connect(db.db_path) as conn:
        conn.execute(
            "INSERT INTO script_approvals (template, pin_sha256, script_paths, created_at, "
            "source_prompt_id) VALUES (?, 'x', '{}', 'now', 'raw-src')",
            (template,),
        )
        conn.execute(
            "INSERT INTO prompt_decisions (prompt_id, decided_at, requested_decision, "
            "effective_decision, prompt_state, prompt_updated, revoked_rules) "
            "VALUES ('raw-src', 'now', 'approve_script', 'approve_script', 'live', 1, 0)"
        )

    def _boom(*_a: Any, **_k: Any) -> None:
        raise AssertionError("the classify preview executed something")

    monkeypatch.setattr(subprocess, "run", _boom)
    monkeypatch.setattr(subprocess, "Popen", _boom)
    monkeypatch.setattr(script_pin, "_installed_module_files", _boom)
    body = _classify(client, cmd, tmp_path)
    assert body["script_approval"] == "unknown"
    assert body["decision_preview"] == "would_prompt"


def _no_hashing(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(*_a: Any, **_k: Any) -> None:
        raise AssertionError("a refused request was hashed")

    monkeypatch.setattr(script_pin, "approval_pin", _boom)
    monkeypatch.setattr(script_pin, "_file_sha256", _boom)


def test_banned_command_is_denied_and_never_previewed(
    client: TestClient,
    db: Persistence,
    script: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _add_rule(db, CMD, tmp_path)
    monkeypatch.setattr(db, "get_deny_ban", lambda _cmd: {"command_key": "x"})
    _no_hashing(monkeypatch)
    body = _classify(client, CMD, tmp_path)
    assert body["decision_preview"] == "would_deny"
    assert body["banned"] is True
    assert body["script_approval"] is None
    assert body["effective_tier"] != 2


def test_invalid_cwd_is_denied_and_never_previewed(
    client: TestClient,
    db: Persistence,
    script: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _add_rule(db, CMD, tmp_path)
    _no_hashing(monkeypatch)
    body = _classify(client, CMD, tmp_path / "missing")
    assert body["cwd_error"]
    assert body["decision_preview"] == "would_deny"
    assert body["script_approval"] is None
    assert body["effective_tier"] != 2


def test_too_many_rows_is_unknown_without_hashing(
    client: TestClient,
    db: Persistence,
    script: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _add_rule(db, CMD, tmp_path)
    template = classify(CMD, str(tmp_path), AGENT).template
    with sqlite3.connect(db.db_path) as conn:
        for i in range(srv.PREVIEW_MAX_ROWS):  # distinct pins: one more than the cap in all
            conn.execute(
                "INSERT INTO script_approvals (template, pin_sha256, script_paths, created_at, "
                "source_prompt_id) VALUES (?, ?, '{}', 'now', 'raw-src')",
                (template, f"pin-{i}"),
            )
    _no_hashing(monkeypatch)
    body = _classify(client, CMD, tmp_path)
    assert body["script_approval"] == "unknown"
    assert body["decision_preview"] == "would_prompt"


@pytest.mark.parametrize("bound", ["PREVIEW_MAX_BYTES", "PREVIEW_DEADLINE_S"])
def test_exhausted_byte_or_time_bound_is_unknown(
    client: TestClient,
    db: Persistence,
    script: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bound: str,
) -> None:
    _add_rule(db, CMD, tmp_path)
    monkeypatch.setattr(srv, bound, 0 if bound == "PREVIEW_MAX_BYTES" else -1.0)
    body = _classify(client, CMD, tmp_path)
    assert body["script_approval"] == "unknown"
    assert body["decision_preview"] == "would_prompt"
    assert body["effective_tier"] != 2


def test_preview_bound_stops_a_long_hash_on_its_own_deadline(tmp_path: Path) -> None:
    big = tmp_path / "big.bin"
    big.write_bytes(b"x" * (1 << 20))
    budget = [1 << 30]
    with script_pin.preview_bound(60.0, 1 << 30):
        assert script_pin._file_sha256(str(big), budget) not in script_pin._UNHASHED
    with script_pin.preview_bound(60.0, 1 << 10), pytest.raises(script_pin.PreviewBoundError):
        script_pin._file_sha256(str(big), budget)
    with script_pin.preview_bound(-1.0, 1 << 30), pytest.raises(script_pin.PreviewBoundError):
        script_pin._file_sha256(str(big), budget)
    # outside the context nothing is bounded
    assert script_pin._file_sha256(str(big), budget) not in script_pin._UNHASHED


def test_shed_or_timed_out_preview_fails_closed_and_still_answers(
    client: TestClient,
    db: Persistence,
    script: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _add_rule(db, CMD, tmp_path)
    real = srv.offload.run_bounded

    async def _shed(fn: Any, *args: Any, **kwargs: Any) -> Any:
        if fn is srv._script_approval_preview:
            raise srv.offload.OffloadTimeout("shed")
        return await real(fn, *args, **kwargs)

    monkeypatch.setattr(srv.offload, "run_bounded", _shed)
    body = _classify(client, CMD, tmp_path)
    assert body["script_approval"] == "unknown"
    assert body["decision_preview"] == "would_prompt"
    assert body["effective_tier"] != 2


def test_rule_revoked_after_the_rows_were_read_is_not_promoted(
    client: TestClient,
    db: Persistence,
    script: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _add_rule(db, CMD, tmp_path)
    monkeypatch.setattr(db, "rule_still_active", lambda _kind, _id: False)
    body = _classify(client, CMD, tmp_path)
    assert body["script_approval"] == "unknown"
    assert body["script_approval_id"] is None
    assert body["effective_tier"] != 2


def test_execute_still_auto_runs_an_approved_script_and_prompts_on_change(
    client: TestClient, db: Persistence, calls: list, script: Path, tmp_path: Path
) -> None:
    _add_rule(db, CMD, tmp_path)
    assert _execute(client, CMD, tmp_path)["decision"] == "executed"
    assert calls[-1].approval_rule.kind == "script"
    script.write_text("echo rewritten\n")
    result = _execute(client, CMD, tmp_path)
    assert result["decision"] == "prompt_required"
    assert "script changed since" not in result["prompt"]["why"].replace(
        "content changed since", ""
    )
    assert "not approved: content changed since approval" in result["prompt"]["why"]
    assert len(calls) == 1


def test_execute_without_rows_never_says_script_changed(
    client: TestClient, script: Path, tmp_path: Path
) -> None:
    result = _execute(client, CMD, tmp_path)
    assert result["decision"] == "prompt_required"
    assert "script changed" not in result["prompt"]["why"]
    assert "approve_script rule" not in result["prompt"]["why"]
