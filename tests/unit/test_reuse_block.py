"""A template with a generic path placeholder is never reusable (template/global/verb)."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from shell_runner import executor
from shell_runner.normalizer import PATH_PLACEHOLDERS, reuse_block_reason
from shell_runner.persistence import Persistence
from shell_runner.server import _prompt_detail, app

AGENT = "focused-code-modifier"


@pytest.mark.parametrize("placeholder", PATH_PLACEHOLDERS)
def test_helper_blocks_every_placeholder(placeholder: str) -> None:
    reason = reuse_block_reason(f"cat {placeholder}")
    assert reason is not None
    assert placeholder in reason


def test_glob_is_a_path_placeholder_but_n_is_not() -> None:
    assert "<glob>" in PATH_PLACEHOLDERS
    assert "<n>" not in PATH_PLACEHOLDERS
    assert reuse_block_reason("kill -9 <n>") is None


def test_variant_cfg_is_reusable_but_abs_path_still_blocks() -> None:
    base = "rattler-build build --render-only --recipe recipe -m <variant_cfg>"
    assert "<variant_cfg>" not in PATH_PLACEHOLDERS
    assert reuse_block_reason(base) is None
    reason = reuse_block_reason(f"{base} --output-dir <abs_path>")
    assert reason is not None
    assert "<abs_path>" in reason


@pytest.mark.parametrize("template", ["pixi run test", "", None])
def test_helper_allows_plain_templates(template: str | None) -> None:
    assert reuse_block_reason(template) is None


@pytest.fixture
def db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Persistence:
    fresh = Persistence(db_path=tmp_path / "t.sqlite3")
    monkeypatch.setattr("shell_runner.server.db", fresh)
    monkeypatch.setattr(executor, "_CWD_ROOTS", [tmp_path.resolve()])
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "")
    return fresh


@pytest.fixture
def client(db: Persistence) -> TestClient:
    return TestClient(app)


def _row(db: Persistence, prompt_id: str) -> dict:
    row = db.get_pending_prompt(prompt_id)
    assert row is not None
    return row


def _prompt(db: Persistence, template: str, cwd: Path, raw_cmd: str = "bash /home/u/x.sh") -> str:
    return db.create_pending_prompt(
        agent_id=AGENT,
        cwd=str(cwd),
        raw_cmd=raw_cmd,
        normalized_template=template,
        command_tier=3,
        matched_rule_category=None,
        decision_path=[],
    )


def test_prompt_detail_fields(db: Persistence, tmp_path: Path) -> None:
    blocked = _prompt_detail(_row(db, _prompt(db, "bash <home_path>", tmp_path)))
    assert blocked.reuse_blocked is True
    assert blocked.reuse_block_reason and "<home_path>" in blocked.reuse_block_reason
    plain = _prompt_detail(_row(db, _prompt(db, "pixi run test", tmp_path)))
    assert plain.reuse_blocked is False
    assert plain.reuse_block_reason is None


def test_pending_json_carries_the_fields(
    client: TestClient, db: Persistence, tmp_path: Path
) -> None:
    pid = _prompt(db, "bash <glob>", tmp_path)
    body = client.post("/pending", json={"prompt_id": pid}).json()
    prompt = body["prompts"][0]
    assert prompt["reuse_blocked"] is True
    assert "<glob>" in prompt["reuse_block_reason"]


def _decide(client: TestClient, pid: str, decision: str) -> object:
    return client.post(
        "/approve_pending",
        json={"prompt_id": pid, "decision": decision, "approver_agent_id": "primary"},
    )


@pytest.mark.parametrize(
    "decision", ["approve_template", "approve_template_global", "approve_verb"]
)
def test_placeholder_template_refuses_reusable_decisions(
    client: TestClient, db: Persistence, tmp_path: Path, decision: str
) -> None:
    pid = _prompt(db, "bash <home_path>", tmp_path)
    resp = _decide(client, pid, decision)
    assert resp.status_code == 409, resp.text
    assert decision in resp.json()["detail"]
    assert "<home_path>" in resp.json()["detail"]
    row = _row(db, pid)
    assert row["approve_decision"] is None  # still pending, nothing downgraded
    assert db.match_template_approval("bash <home_path>", AGENT).tier is None


def test_placeholder_template_still_allows_approve_once_and_deny(
    client: TestClient, db: Persistence, tmp_path: Path
) -> None:
    once = _decide(client, _prompt(db, "bash <home_path>", tmp_path), "approve_once")
    assert once.status_code == 200, once.text
    assert once.json()["approve_token"]
    denied = _decide(client, _prompt(db, "bash <home_path>", tmp_path), "deny")
    assert denied.status_code == 200, denied.text


def test_placeholder_template_still_allows_approve_script(
    client: TestClient, db: Persistence, tmp_path: Path
) -> None:
    script = tmp_path / "job.sh"
    script.write_text("echo hi\n")
    run = client.post(
        "/execute",
        json={"command": f"bash {script}", "cwd": str(tmp_path), "agent_id": AGENT},
    ).json()
    assert run["decision"] == "prompt_required"
    pid = run["prompt"]["id"]
    detail = _prompt_detail(_row(db, pid))
    assert detail.script_pinned
    if detail.reuse_blocked:
        assert _decide(client, pid, "approve_template").status_code == 409
    resp = _decide(client, pid, "approve_script")
    assert resp.status_code == 200, resp.text
    assert resp.json()["script_approval_id"] is not None


def test_plain_template_still_allows_approve_template(
    client: TestClient, db: Persistence, tmp_path: Path
) -> None:
    pid = _prompt(db, "pixi run test", tmp_path, raw_cmd="pixi run test")
    resp = _decide(client, pid, "approve_template")
    assert resp.status_code == 200, resp.text
    assert resp.json()["template_promoted"] is True
