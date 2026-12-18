"""shell_audit mode='placeholder_rules' lists stored rules with a path placeholder (issue #221)."""

# ruff: noqa: F811  (fixtures imported from test_deny_revokes_rules are used as arguments)

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from shell_runner.persistence import Persistence
from tests.unit.test_deny_revokes_rules import client, db  # noqa: F401  (fixtures)

PH_TEMPLATE = "rm -f <cwd_path>"
PH_TEMPLATE_2 = "cat <home_path> <glob>"


def _prompt(db: Persistence, template: str, agent: str = "worker") -> str:
    return db.create_pending_prompt(
        agent_id=agent,
        cwd="/tmp",
        raw_cmd="x",
        normalized_template=template,
        command_tier=4,
        matched_rule_category=None,
        decision_path=[],
    )


def _template_rule(
    db: Persistence, template: str, agent: str | None, pid: str | None = None
) -> int:
    with db._write_conn() as conn:
        return Persistence._insert_template_approval(
            conn,
            template=template,
            agent_id=agent,
            approved_tier=2,
            approved_via_prompt_id=pid,
            approved_by="primary",
        )


def _verb_rule(db: Persistence, verb: str, pid: str | None, agent: str | None = "worker") -> int:
    with db._write_conn() as conn:
        return Persistence._insert_verb_approval(
            conn,
            verb=verb,
            cwd_prefix="/work",
            agent_id=agent,
            approved_tier=2,
            approved_via_prompt_id=pid,
            approved_by="primary",
        )


def _hit(db: Persistence, kind: str, rule_id: int, outcome: str = "honoured") -> None:
    db.record_call(
        agent_id="worker",
        cwd="/tmp",
        raw_cmd="x",
        normalized_template="x",
        command_tier=3,
        final_tier=2,
        decision="executed" if outcome == "honoured" else "prompt_required",
        matched_rule_pattern=None,
        matched_rule_category=None,
        exit_code=0,
        stdout_bytes=0,
        stderr_bytes=0,
        duration_ms=1,
        decision_path=[],
        normalizer_warnings=[],
        approval_rule_kind=kind,
        approval_rule_id=rule_id,
        approval_rule_text="snap",
        approval_rule_outcome=outcome,
    )


def _max_ts(db: Persistence) -> str:
    with db._conn() as conn:
        return conn.execute("SELECT MAX(ts) FROM shell_calls").fetchone()[0]


def _audit(db: Persistence, **kw: Any) -> dict[str, Any]:
    return db.audit_query(mode="placeholder_rules", **kw)


def test_lists_scoped_and_global_placeholder_rules_with_hits(db: Persistence) -> None:
    scoped = _template_rule(db, PH_TEMPLATE, "worker")
    glob = _template_rule(db, PH_TEMPLATE_2, None)
    _hit(db, "template", scoped, "honoured")
    _hit(db, "template", scoped, "honoured")
    last = _max_ts(db)
    _hit(db, "template_global", glob, "honoured")

    out = _audit(db)

    assert out["mode"] == "placeholder_rules"
    assert out["truncated"] is False
    by_kind = {r["kind"]: r for r in out["rows"]}
    assert set(by_kind) == {"template", "template_global"}
    s = by_kind["template"]
    assert (s["rule_id"], s["template"], s["agent_id"]) == (scoped, PH_TEMPLATE, "worker")
    assert s["tokens"] == ["<cwd_path>"]
    assert s["hits"] == 2
    assert s["last_used"] == last
    assert s["approved_by"] == "primary"
    assert s["approved_at"]
    g = by_kind["template_global"]
    assert (g["rule_id"], g["agent_id"], g["hits"]) == (glob, None, 1)
    assert g["tokens"] == ["<home_path>", "<glob>"]
    assert [r["kind"] for r in out["rows"]] == ["template", "template_global"]  # hits DESC


def test_non_placeholder_rule_is_not_listed_but_counted_in_totals(db: Persistence) -> None:
    _template_rule(db, "git status", "worker")
    ph = _template_rule(db, PH_TEMPLATE, "worker")

    out = _audit(db)

    assert [r["rule_id"] for r in out["rows"]] == [ph]
    assert out["totals"] == {
        "by_kind": {"template": 1, "template_global": 0, "verb": 0},
        "placeholder_rules": 1,
        "active_template_rules": 2,
        "active_verb_rules": 0,
        "inert_placeholder_rules": 0,
        "unidentifiable_verb_rules": 0,
    }


def test_unused_rule_has_zero_hits_and_null_last_used(db: Persistence) -> None:
    _template_rule(db, PH_TEMPLATE, "worker")
    row = _audit(db)["rows"][0]
    assert row["hits"] == 0
    assert row["last_used"] is None


def test_manifest_not_approved_is_not_a_hit(db: Persistence) -> None:
    rid = _template_rule(db, PH_TEMPLATE, "worker")
    _hit(db, "template", rid, "honoured")
    _hit(db, "template", rid, "manifest_not_approved")
    _hit(db, "template", rid, "manifest_not_approved")
    assert _audit(db)["rows"][0]["hits"] == 1


def test_hits_are_keyed_by_kind_and_id(db: Persistence) -> None:
    tmpl = _template_rule(db, PH_TEMPLATE, "worker")
    verb = _verb_rule(db, "rm", _prompt(db, PH_TEMPLATE))
    assert tmpl == verb  # separate tables share the number; the kind must disambiguate
    _hit(db, "verb", verb)
    rows = {r["kind"]: r["hits"] for r in _audit(db)["rows"]}
    assert rows == {"template": 0, "verb": 1}


def test_deleted_rule_is_not_listed(db: Persistence) -> None:
    rid = _template_rule(db, PH_TEMPLATE, "worker")
    keep = _template_rule(db, PH_TEMPLATE_2, "worker")
    with db._write_conn() as conn:
        conn.execute("DELETE FROM template_approvals WHERE id = ?", (rid,))
    out = _audit(db)
    assert [r["rule_id"] for r in out["rows"]] == [keep]
    assert out["totals"]["active_template_rules"] == 1


def test_limit_truncation_and_ordering(db: Persistence) -> None:
    ids = [_template_rule(db, f"rm <cwd_path> {i}", "worker") for i in range(3)]
    _hit(db, "template", ids[2])
    _hit(db, "template", ids[2])
    _hit(db, "template", ids[1])

    out = _audit(db, limit=2)
    assert out["count"] == 2
    assert out["truncated"] is True
    assert [r["rule_id"] for r in out["rows"]] == [ids[2], ids[1]]
    assert out["totals"]["placeholder_rules"] == 3  # totals ignore limit

    full = _audit(db, limit=10)
    assert full["truncated"] is False
    assert [r["rule_id"] for r in full["rows"]] == [ids[2], ids[1], ids[0]]


def test_agent_filters_use_the_rules_agent(db: Persistence) -> None:
    mine = _template_rule(db, PH_TEMPLATE, "worker")
    _template_rule(db, PH_TEMPLATE_2, "other")
    _template_rule(db, "ls <tmp_path>", None)

    assert [r["rule_id"] for r in _audit(db, agent_id="worker")["rows"]] == [mine]
    assert {r["agent_id"] for r in _audit(db, agent_id_prefix="wor")["rows"]} == {"worker"}
    assert len(_audit(db)["rows"]) == 3


def test_inapplicable_filters_are_noted(db: Persistence) -> None:
    out = _audit(db, decision="executed", flagged_only=True, prompt_id="p", rule_kind="verb")
    notes = " ".join(out["notes"])
    for name in ("decision", "flagged_only", "prompt_id", "rule_kind"):
        assert f"{name} ignored" in notes


def test_verb_rule_is_listed_when_its_prompt_template_has_a_placeholder(db: Persistence) -> None:
    risky = _verb_rule(db, "rm", _prompt(db, PH_TEMPLATE))
    _verb_rule(db, "ls", _prompt(db, "ls -la"))
    _verb_rule(db, "cat", None)  # no prompt link: cannot be identified
    _hit(db, "verb", risky)

    out = _audit(db)

    assert [r["kind"] for r in out["rows"]] == ["verb"]
    v = out["rows"][0]
    assert (v["rule_id"], v["verb"], v["cwd_prefix"]) == (risky, "rm", "/work")
    assert v["template"] == PH_TEMPLATE
    assert v["tokens"] == ["<cwd_path>"]
    assert v["hits"] == 1
    assert out["totals"]["by_kind"]["verb"] == 1
    assert out["totals"]["active_verb_rules"] == 3


def test_verb_rule_with_purged_prompt_is_not_a_placeholder_row(db: Persistence) -> None:
    _verb_rule(db, "rm", "gone-prompt-id")
    assert _audit(db)["rows"] == []


def test_unidentifiable_verb_rules_are_counted_listed_and_noted(db: Persistence) -> None:
    unlinked = _verb_rule(db, "cat", None, agent="a1")
    purged = _verb_rule(db, "rm", "gone-prompt-id")
    _verb_rule(db, "ls", _prompt(db, "ls -la"))  # identified, no placeholder
    _hit(db, "verb", purged)

    out = _audit(db)

    assert out["rows"] == []
    assert out["totals"]["unidentifiable_verb_rules"] == 2
    assert any("auto-approve" in n for n in out["notes"])
    listed = {r["rule_id"]: r for r in out["verb_rules_unidentified"]}
    assert set(listed) == {unlinked, purged}
    assert listed[purged]["hits"] == 1
    assert listed[purged]["last_used"]
    assert listed[unlinked]["agent_id"] == "a1"
    assert listed[unlinked]["verb"] == "cat"
    assert listed[unlinked]["cwd_prefix"] == "/work"
    assert listed[unlinked]["approved_at"]


def test_no_unidentified_note_when_all_verb_rules_identified(db: Persistence) -> None:
    _verb_rule(db, "rm", _prompt(db, PH_TEMPLATE))
    out = _audit(db)
    assert out["totals"]["unidentifiable_verb_rules"] == 0
    assert not any("auto-approve" in n for n in out["notes"])


def test_unidentified_list_is_bounded_by_limit(db: Persistence) -> None:
    for i in range(3):
        _verb_rule(db, f"v{i}", None)
    out = _audit(db, limit=2)
    assert out["totals"]["unidentifiable_verb_rules"] == 3
    assert len(out["verb_rules_unidentified"]) == 2


def test_unidentified_list_respects_agent_filters_but_totals_stay_global(db: Persistence) -> None:
    mine = _verb_rule(db, "cat", None, agent="worker")
    _verb_rule(db, "rm", None, agent="other")
    _verb_rule(db, "ls", None, agent=None)

    out = _audit(db, agent_id="worker")
    assert [r["rule_id"] for r in out["verb_rules_unidentified"]] == [mine]
    assert out["totals"]["unidentifiable_verb_rules"] == 3

    pre = _audit(db, agent_id_prefix="oth")
    assert {r["agent_id"] for r in pre["verb_rules_unidentified"]} == {"other"}


def test_unidentified_truncation_is_reported_and_order_is_deterministic(db: Persistence) -> None:
    ids = [_verb_rule(db, f"v{i}", None) for i in range(3)]
    _hit(db, "verb", ids[2])

    out = _audit(db, limit=2)

    assert out["truncated"] is True
    assert out["verb_rules_unidentified_truncated"] is True
    assert out["rows"] == []
    assert [r["rule_id"] for r in out["verb_rules_unidentified"]] == [ids[2], ids[0]]
    full = _audit(db, limit=5)
    assert full["truncated"] is False
    assert full["verb_rules_unidentified_truncated"] is False


def test_verb_rule_with_sentinel_source_prompt_is_inert_and_not_active(db: Persistence) -> None:
    from shell_runner.shellprep import SENTINEL_PREFIX

    live = _verb_rule(db, "rm", _prompt(db, PH_TEMPLATE))
    inert = _verb_rule(db, "cat", _prompt(db, f"cat <cwd_path> {SENTINEL_PREFIX}1"))

    out = _audit(db)

    rows = {r["rule_id"]: r for r in out["rows"]}
    assert rows[inert]["inert"] is True
    assert rows[live]["inert"] is False
    assert out["totals"]["placeholder_rules"] == 1
    assert out["totals"]["inert_placeholder_rules"] == 1
    assert out["totals"]["active_verb_rules"] == 1


def test_inert_sentinel_template_without_placeholder_is_not_an_active_rule(
    db: Persistence,
) -> None:
    from shell_runner.shellprep import SENTINEL_PREFIX

    rid = _template_rule(db, "git status", "worker")
    _template_rule(db, "ls", "worker")
    with db._write_conn() as conn:
        conn.execute(
            "UPDATE template_approvals SET template = ? WHERE id = ?",
            (f"echo {SENTINEL_PREFIX}1", rid),
        )
    assert _audit(db)["totals"]["active_template_rules"] == 1


def test_hits_ignore_unrelated_and_out_of_scope_rules(db: Persistence) -> None:
    mine = _template_rule(db, PH_TEMPLATE, "worker")
    other = _template_rule(db, PH_TEMPLATE_2, "other")
    _hit(db, "template", mine)
    _hit(db, "template", other)
    _hit(db, "template", 9999)  # deleted rule
    out = _audit(db, agent_id="worker")
    assert [(r["rule_id"], r["hits"]) for r in out["rows"]] == [(mine, 1)]


def test_audit_leaves_no_open_transaction_and_writes_nothing(db: Persistence) -> None:
    _template_rule(db, PH_TEMPLATE, "worker")
    _verb_rule(db, "cat", None)
    before = db.audit_query(mode="rows", limit=100)["count"]
    _audit(db)
    with db._write_conn() as conn:
        assert conn.in_transaction is False
    assert db.audit_query(mode="rows", limit=100)["count"] == before


def test_sentinel_plus_placeholder_row_is_inert_and_not_active(db: Persistence) -> None:
    from shell_runner.shellprep import SENTINEL_PREFIX

    live = _template_rule(db, PH_TEMPLATE, "worker")
    inert = _template_rule(db, "rm <cwd_path> legacy", "worker")
    with db._write_conn() as conn:  # a legacy row: the insert path now refuses sentinels
        conn.execute(
            "UPDATE template_approvals SET template = ? WHERE id = ?",
            (f"rm <cwd_path> {SENTINEL_PREFIX}1", inert),
        )
    assert inert != live

    out = _audit(db)

    rows = {r["rule_id"]: r for r in out["rows"]}
    assert set(rows) == {live, inert}
    assert rows[inert]["inert"] is True
    assert rows[inert]["inert_reason"]
    assert rows[live]["inert"] is False
    assert out["totals"]["placeholder_rules"] == 1
    assert out["totals"]["inert_placeholder_rules"] == 1
    assert out["totals"]["by_kind"]["template"] == 1


def test_empty_agent_id_follows_the_matcher_not_truthiness(db: Persistence) -> None:
    rid = _template_rule(db, PH_TEMPLATE, "")
    _hit(db, "template", rid)

    out = _audit(db)

    row = out["rows"][0]
    assert row["kind"] == "template"
    assert row["hits"] == 1
    assert out["totals"]["by_kind"] == {"template": 1, "template_global": 0, "verb": 0}


def test_route_exposes_totals(client: TestClient, db: Persistence, tmp_path: Path) -> None:
    rid = _template_rule(db, PH_TEMPLATE, "worker")
    _hit(db, "template", rid)
    resp = client.post("/audit", json={"mode": "placeholder_rules"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["mode"] == "placeholder_rules"
    assert body["rows"][0]["hits"] == 1
    assert body["totals"]["placeholder_rules"] == 1


def test_route_exposes_unidentified_verb_rules(client: TestClient, db: Persistence) -> None:
    _verb_rule(db, "cat", None)
    body = client.post("/audit", json={"mode": "placeholder_rules"}).json()
    assert [r["verb"] for r in body["verb_rules_unidentified"]] == ["cat"]
    assert body["verb_rules_unidentified_truncated"] is False


def test_route_keeps_ignored_notes_for_empty_time_bounds(
    client: TestClient, db: Persistence
) -> None:
    resp = client.post("/audit", json={"mode": "placeholder_rules", "since": "", "until": ""})
    assert resp.status_code == 200, resp.text
    notes = " ".join(resp.json()["notes"])
    assert "since ignored" in notes
    assert "until ignored" in notes


def test_route_ignores_malformed_since_until(client: TestClient, db: Persistence) -> None:
    _template_rule(db, PH_TEMPLATE, "worker")
    resp = client.post(
        "/audit", json={"mode": "placeholder_rules", "since": "not-a-time", "until": "??"}
    )
    assert resp.status_code == 200, resp.text
    notes = " ".join(resp.json()["notes"])
    assert "since ignored" in notes
    assert "until ignored" in notes


def test_route_still_rejects_malformed_since_in_other_modes(client: TestClient) -> None:
    resp = client.post("/audit", json={"mode": "rows", "since": "not-a-time"})
    assert resp.status_code == 400
