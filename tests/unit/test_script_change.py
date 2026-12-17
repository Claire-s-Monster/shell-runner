"""PendingPromptDetail.script_pins / script_change: how a prompt's script differs from the
nearest active approve_script rule (issue #192)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from shell_runner import executor
from shell_runner import server as srv
from shell_runner.persistence import Persistence

TEMPLATE = "bash <cwd_path>/x.sh"
A, B, C = "/w/a.sh", "/w/b.sh", "/w/c.sh"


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


def _rule(db: Persistence, paths: dict[str, str], when: str = "2026-01-02T03:04:05") -> int:
    """An active script approval of TEMPLATE pinning `paths` (with the decision that makes
    it active, like the real flow)."""
    src = f"src-{len(json.dumps(paths))}-{when}-{len(db.active_script_approvals(TEMPLATE))}"
    with sqlite3.connect(db.db_path) as conn:
        cur = conn.execute(
            "INSERT INTO script_approvals (template, pin_sha256, script_paths, created_at, "
            "source_prompt_id) VALUES (?, 'x', ?, ?, ?)",
            (TEMPLATE, json.dumps(paths), when, src),
        )
        conn.execute(
            "INSERT INTO prompt_decisions (prompt_id, decided_at, requested_decision, "
            "effective_decision, prompt_state, prompt_updated, revoked_rules) "
            "VALUES (?, 'now', 'approve_script', 'approve_script', 'live', 1, 0)",
            (src,),
        )
        return int(cur.lastrowid or 0)


def _row(pins: dict[str, str] | None) -> dict[str, Any]:
    return {
        "id": "p1",
        "agent_id": "a",
        "cwd": "/w",
        "raw_cmd": "bash /w/a.sh",
        "normalized_template": TEMPLATE,
        "command_tier": 3,
        "script_paths": json.dumps(pins) if pins is not None else None,
    }


def test_no_rules_means_no_change() -> None:
    detail = srv._prompt_detail(_row({A: "1"}))
    assert detail.script_pins == {A: "1"}
    assert detail.script_change is None


def test_a_prompt_without_pins_has_neither_field() -> None:
    detail = srv._prompt_detail(_row(None))
    assert detail.script_pins is None
    assert detail.script_change is None


def test_a_changed_sha_is_detected(db: Persistence) -> None:
    rule_id = _rule(db, {A: "old", B: "same"})
    change = srv._prompt_detail(_row({A: "new", B: "same"})).script_change
    assert change is not None
    assert change.approval_id == rule_id
    assert change.approved_at == "2026-01-02T03:04:05"
    assert (change.changed, change.added, change.removed) == ([A], [], [])


def test_identical_pins_are_no_change(db: Persistence) -> None:
    _rule(db, {A: "1"})
    assert srv._prompt_detail(_row({A: "1"})).script_change is None


def test_added_and_removed_paths_are_sorted_realpaths(db: Persistence) -> None:
    _rule(db, {A: "1", C: "3"})
    change = srv._prompt_detail(_row({A: "1", B: "2", "/w/0.sh": "0"})).script_change
    assert change is not None
    assert change.changed == []
    assert change.added == ["/w/0.sh", B]
    assert change.removed == [C]


def test_a_different_script_under_the_same_template_has_no_changed_path(db: Persistence) -> None:
    rule_id = _rule(db, {A: "1"})
    change = srv._prompt_detail(_row({B: "1"})).script_change  # same bytes, other path
    assert change is not None
    assert change.approval_id == rule_id
    assert (change.changed, change.added, change.removed) == ([], [B], [A])
    assert change.old_sha256 == {}


def test_a_mixed_change_reports_changed_added_and_removed(db: Persistence) -> None:
    _rule(db, {A: "old", C: "3"})
    change = srv._prompt_detail(_row({A: "new", B: "2"})).script_change
    assert change is not None
    assert (change.changed, change.added, change.removed) == ([A], [B], [C])


def test_the_why_for_a_different_script_path_names_the_approved_one() -> None:
    why = srv._describe_script_diff(7, {A: "1"}, {B: "1"})
    assert why == "different script path (approved #7 covers a.sh)"


def test_the_why_for_changed_content_says_so() -> None:
    assert srv._describe_script_diff(7, {A: "1"}, {A: "2"}) == (
        "content changed since approval #7 (a.sh)"
    )


def test_the_why_for_a_mixed_change_says_changed_and_names_the_new_path() -> None:
    assert srv._describe_script_diff(7, {A: "1", C: "3"}, {A: "2", B: "2"}) == (
        "content changed since approval #7 (a.sh), and a new script path (b.sh)"
    )


def test_the_why_lists_a_bounded_number_of_names() -> None:
    stored = {f"/w/{i}.sh": "1" for i in range(6)}
    why = srv._describe_script_diff(7, stored, {B: "1"})
    assert why == "different script path (approved #7 covers 0.sh, 1.sh, 2.sh +3)"


def test_the_why_is_none_when_nothing_differs() -> None:
    assert srv._describe_script_diff(7, {A: "1"}, {A: "1"}) is None


def test_the_execute_why_falls_back_to_generic_text(
    db: Persistence, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    script = tmp_path / "x.sh"
    script.write_text("echo hi\n")
    command, cwd = "bash ./x.sh", str(tmp_path)
    # no rule: generic
    assert srv._script_changed_why(TEMPLATE, command, cwd) == srv._SCRIPT_CHANGED_WHY
    # a rule for another path: specific
    _rule(db, {A: "1"})
    why = srv._script_changed_why(TEMPLATE, command, cwd)
    assert "not approved: different script path (approved #" in why
    assert "covers a.sh)" in why

    def boom(_template: str) -> list[dict]:
        raise sqlite3.OperationalError("locked")

    monkeypatch.setattr(db, "active_script_approvals", boom)
    assert srv._script_changed_why(TEMPLATE, command, cwd) == srv._SCRIPT_CHANGED_WHY


def test_the_rules_listing_carries_each_pinned_file_and_its_digest() -> None:
    row = {
        "id": 3,
        "template": TEMPLATE,
        "pin_sha256": "f" * 64,
        "script_paths": json.dumps({B: "b" * 64, A: "a" * 64}),
        "created_at": "2026-01-02T03:04:05",
        "approved_by": None,
        "source_prompt_id": None,
        "revoked_at": None,
    }
    info = srv._script_approval_info(row)
    assert info.sha256 == "f" * 12  # the combined folder pin digest
    assert info.paths == [A, B]
    assert info.pins == {A: "a" * 64, B: "b" * 64}
    assert info.pins_omitted == 0


def test_the_rule_with_the_largest_overlap_wins(db: Persistence) -> None:
    _rule(db, {A: "1"})
    wide = _rule(db, {A: "1", B: "old", C: "3"})
    _rule(db, {C: "3"})  # newest, but the least overlap
    change = srv._prompt_detail(_row({A: "1", B: "2", C: "3"})).script_change
    assert change is not None
    assert change.approval_id == wide
    assert change.changed == [B]


def test_an_identical_path_set_beats_a_larger_overlap_and_a_newer_rule(
    db: Persistence,
) -> None:
    same_set = _rule(db, {A: "old", B: "old"})
    _rule(db, {A: "1", B: "2", C: "3"})  # superset: newer, overlap also 2
    change = srv._prompt_detail(_row({A: "1", B: "2"})).script_change
    assert change is not None
    assert change.approval_id == same_set
    assert change.changed == [A, B]


def test_ties_go_to_the_newest_rule(db: Persistence) -> None:
    _rule(db, {A: "old1"})
    newest = _rule(db, {A: "old2"})
    change = srv._prompt_detail(_row({A: "1"})).script_change
    assert change is not None
    assert change.approval_id == newest


def test_a_lookup_error_yields_none(
    db: Persistence, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def boom(_template: str) -> list[dict]:
        raise sqlite3.OperationalError("locked")

    monkeypatch.setattr(db, "active_script_approvals", boom)
    with caplog.at_level("WARNING", logger=srv.logger.name):
        detail = srv._prompt_detail(_row({A: "1"}))
    assert detail.script_change is None
    assert detail.script_pins == {A: "1"}
    assert any("lookup failed" in r.getMessage() for r in caplog.records)  # operator-visible


def test_both_hashes_are_reported(db: Persistence) -> None:
    _rule(db, {A: "old", B: "same"})
    change = srv._prompt_detail(_row({A: "new", B: "same", C: "added"})).script_change
    assert change is not None
    assert change.old_sha256 == {A: "old"}
    assert change.new_sha256 == {A: "new", C: "added"}


def test_a_later_approval_is_not_blamed_for_an_earlier_prompt(db: Persistence) -> None:
    earlier = _rule(db, {A: "old"}, when="2026-01-01T00:00:00+00:00")
    _rule(db, {A: "1"}, when="2026-03-01T00:00:00+00:00")  # approved after the prompt
    row = {**_row({A: "1"}), "created_at": "2026-02-01T00:00:00+00:00"}
    change = srv._prompt_detail(row).script_change
    assert change is not None
    assert change.approval_id == earlier
    only_later = {**row, "created_at": "2025-01-01T00:00:00+00:00"}
    assert srv._prompt_detail(only_later).script_change is None


def test_pins_are_bounded_and_the_rest_counted() -> None:
    pins = {f"/w/{i:03}.sh": "h" for i in range(srv.MAX_PENDING_PINS + 5)}
    detail = srv._prompt_detail(_row(pins))
    assert detail.script_pins is not None
    assert len(detail.script_pins) == srv.MAX_PENDING_PINS
    assert detail.script_pins_omitted == 5


def test_pending_loads_each_template_once(db: Persistence, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    real = db.active_script_approvals

    def spy(template: str) -> list[dict]:
        calls.append(template)
        return real(template)

    monkeypatch.setattr(db, "active_script_approvals", spy)
    rules = srv._load_script_rules([_row({A: "1"}), _row({B: "2"}), _row(None)])
    assert calls == [TEMPLATE]
    assert rules == {TEMPLATE: []}
    srv._prompt_detail(_row({A: "1"}), rules)
    assert calls == [TEMPLATE]  # the batch is reused, no further lookup


def test_pending_response_includes_script_pins(tmp_path: Path) -> None:
    script = tmp_path / "x.sh"
    script.write_text("echo hi\n")
    client = TestClient(srv.app)
    body = {"command": "bash ./x.sh", "cwd": str(tmp_path), "agent_id": "focused-code-modifier"}
    assert client.post("/execute", json=body).status_code == 200
    resp = client.post("/pending", json={})
    assert resp.status_code == 200, resp.text
    [prompt] = resp.json()["prompts"]
    assert list(prompt["script_pins"]) == [str(script.resolve())]
    assert prompt["script_change"] is None
