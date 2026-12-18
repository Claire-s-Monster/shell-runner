"""Issue #219 phase 2: the human "Should be routine" decision, end to end."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from shell_runner import executor, rewrite
from shell_runner import server as srv
from shell_runner.persistence import Persistence, RoutineOutcome
from shell_runner.server import app

AGENT = "test-agent"
GLOB_CMD = "cat *.txt"  # T3 as written; `cat notes.txt` runs without approval
NO_FORM_CMD = "expr 40 + 2"  # unknown verb: T3, no routine form, harmless to run


@pytest.fixture(autouse=True)
def _fresh_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Persistence:
    fresh = Persistence(db_path=tmp_path / "test.sqlite3")
    monkeypatch.setattr("shell_runner.server.db", fresh)
    monkeypatch.setattr(executor, "_CWD_ROOTS", [tmp_path.resolve()])
    monkeypatch.setenv("SHELL_RUNNER_CONFIG_DIR", str(tmp_path / "no-rules"))
    srv._routine_eligible_cache.clear()
    return fresh


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def work(tmp_path: Path) -> Path:
    root = (tmp_path / "work").resolve()
    root.mkdir()
    (root / "notes.txt").write_text("x\n")
    return root


def _execute(
    client: TestClient, command: str, cwd: Path, agent: str = AGENT, **extra: Any
) -> dict[str, Any]:
    body = {"command": command, "cwd": str(cwd), "agent_id": agent, **extra}
    resp = client.post("/execute", json=body)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _prompt(client: TestClient, command: str, cwd: Path, agent: str = AGENT, **extra: Any) -> str:
    got = _execute(client, command, cwd, agent, **extra)
    assert got["decision"] == "prompt_required", got
    _SECRETS[got["prompt"]["id"]] = got["prompt"]["wait_secret"]
    return got["prompt"]["id"]


_SECRETS: dict[str, str] = {}  # prompt id -> the wait_secret returned with it


def _decide(client: TestClient, pid: str, decision: str = "routine") -> Any:
    return client.post("/approve_pending", json={"prompt_id": pid, "decision": decision})


def _pending(client: TestClient, pid: str) -> dict[str, Any]:
    resp = client.post("/pending", json={"prompt_id": pid})
    assert resp.status_code == 200, resp.text
    return resp.json()["prompts"][0]


def _count(table: str) -> int:
    with srv.db._conn() as conn:
        return conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]  # noqa: S608


def _no_rules_created() -> None:
    assert (_count("template_approvals"), _count("verb_approvals"), _count("script_approvals")) == (
        0,
        0,
        0,
    )


@pytest.fixture
def never_runs(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    ran: list[str] = []

    async def _spy(*args: Any, **kwargs: Any) -> None:
        ran.append("execute")
        raise AssertionError("must not execute")

    for name in ("execute", "execute_background", "execute_detached"):
        monkeypatch.setattr(srv, name, _spy)
    return ran


# --- the eligibility gate on /pending -------------------------------------------------------


def test_pending_marks_a_plain_prompt_eligible(client: TestClient, work: Path) -> None:
    pid = _prompt(client, GLOB_CMD, work)
    assert _pending(client, pid)["routine_eligible"] is True
    listed = client.post("/pending", json={}).json()["prompts"]
    assert [(p["id"], p["routine_eligible"]) for p in listed] == [(pid, True)]


@pytest.mark.parametrize(
    ("command", "extra"),
    [
        ("cat notes.txt > out.txt", {}),  # write target
        ("FOO=1 cat notes.txt", {}),  # env-altering
        (GLOB_CMD, {"detach": True}),  # detached run
    ],
)
def test_pending_hides_the_action_for_each_exclusion(
    client: TestClient, work: Path, command: str, extra: dict[str, Any]
) -> None:
    pid = _prompt(client, command, work, **extra)
    assert _pending(client, pid)["routine_eligible"] is False


def test_pending_hides_the_action_once_decided(client: TestClient, work: Path) -> None:
    pid = _prompt(client, GLOB_CMD, work)
    assert _decide(client, pid, "approve_once").status_code == 200
    assert _pending(client, pid)["routine_eligible"] is False


def test_pending_hides_the_action_for_a_banned_command(client: TestClient, work: Path) -> None:
    pid = _prompt(client, GLOB_CMD, work)
    twin = srv.db.create_pending_prompt(
        agent_id="other",
        cwd=str(work),
        raw_cmd=GLOB_CMD,
        normalized_template="cat <glob>",
        command_tier=3,
        matched_rule_category=None,
        decision_path=[],
    )
    srv.db.decide_prompt(prompt_id=twin, decision="deny")  # bans the exact command
    assert _pending(client, pid)["routine_eligible"] is False


# --- refusals (409) -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "extra"),
    [("cat notes.txt > out.txt", {}), ("FOO=1 cat notes.txt", {}), (GLOB_CMD, {"detach": True})],
)
def test_an_ineligible_prompt_is_refused_and_stays_pending(
    client: TestClient, work: Path, command: str, extra: dict[str, Any]
) -> None:
    pid = _prompt(client, command, work, **extra)
    resp = _decide(client, pid)
    assert resp.status_code == 409
    assert resp.json()["detail"].startswith("routine refused:")
    row = srv.db.get_pending_prompt(pid)
    assert row is not None
    assert row["approve_decision"] is None
    assert _count("routine_candidates") == 0


def test_a_decided_prompt_is_refused(client: TestClient, work: Path) -> None:
    pid = _prompt(client, GLOB_CMD, work)
    assert _decide(client, pid, "approve_once").status_code == 200
    resp = _decide(client, pid)
    assert resp.status_code == 409
    assert srv.db.get_pending_prompt(pid)["approve_decision"] == "approve_once"  # type: ignore[index]


def test_an_unknown_prompt_is_a_404(client: TestClient) -> None:
    assert _decide(client, "no-such-prompt").status_code == 404


@pytest.mark.real_peer_auth
def test_over_tcp_the_decision_is_human_only(client: TestClient, work: Path) -> None:
    pid = _prompt(client, GLOB_CMD, work)
    resp = _decide(client, pid)
    assert resp.status_code == 403
    assert srv.db.get_pending_prompt(pid)["approve_decision"] is None  # type: ignore[index]


def test_the_mcp_tool_refuses_the_routine_decision(
    client: TestClient, work: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from shell_runner import peer_auth

    pid = _prompt(client, GLOB_CMD, work)

    async def boom(*_a: object, **_kw: object) -> None:
        raise AssertionError("a human-only route was reached from MCP")

    monkeypatch.setattr(srv, "approve_route", boom)
    resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "shell_approve_pending",
                "arguments": {"prompt_id": pid, "decision": "routine"},
            },
        },
    )
    out = json.loads(resp.json()["result"]["content"][0]["text"])
    assert out == {"error": peer_auth.HUMAN_ONLY_DETAIL, "human_only": True}
    assert srv.db.get_pending_prompt(pid)["approve_decision"] is None  # type: ignore[index]
    assert _count("routine_candidates") == 0


# --- the match path -------------------------------------------------------------------------------


def test_a_match_resolves_the_prompt_and_the_reissued_call_gets_the_suggestion(
    client: TestClient, work: Path, never_runs: list[str]
) -> None:
    pid = _prompt(client, GLOB_CMD, work)
    resp = _decide(client, pid)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert (body["routine_outcome"], body["routine_canonical"]) == ("match", "cat notes.txt")
    assert body["approve_token"] is None
    assert body["template_promoted"] is False
    assert body["approved"]["approve_decision"] == "routine"
    assert body["approved"]["routine_eligible"] is False

    for _ in range(2):  # the suggestion is not consumed: the agent may poll more than once
        got = _execute(client, GLOB_CMD, work, approval_wait_s=15, wait_secret=_SECRETS[pid])
        assert got["decision"] == "rewrite_suggested"
        assert got["suggested_command"] == "cat notes.txt"
        assert got["suggested_cwd"] is None
        assert got["prompt"] is None
        assert "cat notes.txt" in got["next_steps"]
        assert (got["stdout"], got["stderr"], got["exit_code"]) == ("", "", None)
    assert never_runs == []
    _no_rules_created()
    assert _count("pending_prompts") == 1  # no fresh prompt for the re-issued call

    with srv.db._conn() as conn:
        row = conn.execute(
            "SELECT decision, decision_path_json FROM shell_calls WHERE id = ?",
            (got["telemetry_id"],),
        ).fetchone()
    assert row["decision"] == "rewrite_suggested"
    path = json.loads(row["decision_path_json"])
    assert f"routine_decision: prompt {pid}" in path
    assert "suggested_command: cat notes.txt" in path


def test_the_match_is_recorded_as_a_candidate_and_a_decision(
    client: TestClient, work: Path
) -> None:
    pid = _prompt(client, GLOB_CMD, work)
    _decide(client, pid)
    with srv.db._conn() as conn:
        cand = conn.execute("SELECT * FROM routine_candidates").fetchone()
        decision = conn.execute("SELECT * FROM prompt_decisions").fetchone()
    assert (cand["raw_cmd"], cand["agent_id"], cand["cwd"], cand["outcome"]) == (
        GLOB_CMD,
        AGENT,
        str(work),
        "match",
    )
    assert (cand["suggestion"], cand["prompt_id"]) == ("cat notes.txt", pid)
    assert cand["normalized_template"]
    assert (decision["requested_decision"], decision["effective_decision"]) == ("routine",) * 2
    assert decision["approver_agent_id"] == "banner"


def test_another_agent_is_not_given_the_suggestion(client: TestClient, work: Path) -> None:
    pid = _prompt(client, GLOB_CMD, work)
    _decide(client, pid)
    other = _execute(client, GLOB_CMD, work, agent="someone-else")
    assert other["decision"] == "prompt_required"


def test_a_waiting_call_is_answered_with_the_suggestion(
    client: TestClient, work: Path, monkeypatch: pytest.MonkeyPatch, never_runs: list[str]
) -> None:
    form = rewrite.Suggestion("expand_glob", "why", command="cat notes.txt")
    outcome = RoutineOutcome(True, form.canonical(), form.to_json())
    original = srv.db.get_pending_prompt
    seen: list[str] = []

    def hooked(prompt_id: str) -> dict | None:
        if not seen:  # the human clicks "Routine" while the agent waits
            seen.append(prompt_id)
            srv.db.decide_prompt(prompt_id=prompt_id, decision="routine", routine=outcome)
        return original(prompt_id)

    monkeypatch.setattr(srv.db, "get_pending_prompt", hooked)
    got = _execute(client, GLOB_CMD, work, approval_wait_s=5)
    assert got["decision"] == "rewrite_suggested"
    assert got["suggested_command"] == "cat notes.txt"
    assert got["prompt"] is None
    assert never_runs == []


def test_shell_wait_reports_the_suggestion(client: TestClient, work: Path) -> None:
    pid = _prompt(client, GLOB_CMD, work)
    _decide(client, pid)
    body = _wait(client, pid)
    assert body["state"] == "rewrite_suggested"
    assert body["approve_token"] is None
    assert "cat notes.txt" in body["next_steps"]
    assert body["suggested_command"] == "cat notes.txt"  # structured, not only prose
    assert body["rewrite_reason"]


def _wait(client: TestClient, pid: str) -> dict[str, Any]:
    resp = client.post(
        "/tools/shell_wait",
        json={"prompt_id": pid, "agent_id": AGENT, "wait_s": 0, "wait_secret": _SECRETS[pid]},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _ban_cat_notes(work: Path) -> None:
    twin = srv.db.create_pending_prompt(
        agent_id="x",
        cwd=str(work),
        raw_cmd="cat notes.txt",
        normalized_template="cat <cwd_path>",
        command_tier=3,
        matched_rule_category=None,
        decision_path=[],
    )
    srv.db.decide_prompt(prompt_id=twin, decision="deny")


def test_a_suggestion_that_became_banned_is_not_served(client: TestClient, work: Path) -> None:
    pid = _prompt(client, GLOB_CMD, work)
    _decide(client, pid)
    _ban_cat_notes(work)
    got = _execute(client, GLOB_CMD, work, wait_secret=_SECRETS[pid])
    assert got["decision"] == "prompt_required"


def test_shell_wait_does_not_point_at_a_banned_suggestion(client: TestClient, work: Path) -> None:
    pid = _prompt(client, GLOB_CMD, work)
    _decide(client, pid)
    _ban_cat_notes(work)
    body = _wait(client, pid)
    assert body["suggested_command"] is None
    assert "cat notes.txt" not in (body["next_steps"] or "")


def test_the_suggestion_needs_the_prompts_wait_secret(client: TestClient, work: Path) -> None:
    pid = _prompt(client, GLOB_CMD, work)
    _decide(client, pid)
    assert _execute(client, GLOB_CMD, work, wait_secret="wrong")["decision"] == "prompt_required"


def test_a_decision_that_landed_during_the_search_is_not_overwritten(
    client: TestClient, work: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid = _prompt(client, GLOB_CMD, work)
    real = srv.routine.find

    async def deny_meanwhile(*args: Any, **kwargs: Any) -> Any:
        srv.db.decide_prompt(prompt_id=pid, decision="deny")
        return await real(*args, **kwargs)

    monkeypatch.setattr(srv.routine, "find", deny_meanwhile)
    resp = _decide(client, pid)
    assert resp.status_code == 409, resp.text
    assert srv.db.get_pending_prompt(pid)["approve_decision"] == "deny"  # type: ignore[index]
    assert _count("routine_candidates") == 0


def test_a_classification_timeout_before_the_search_is_no_match(
    client: TestClient, work: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid = _prompt(client, NO_FORM_CMD, work)
    real = srv.offload.classify_async
    calls = 0

    async def flaky(*args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls == 1:  # the preliminary classification of the Routine request
            raise srv.offload.OffloadTimeout("slow")
        return await real(*args, **kwargs)

    monkeypatch.setattr(srv.offload, "classify_async", flaky)
    body = _decide(client, pid).json()
    assert body["routine_outcome"] == "no_match"
    assert body["approve_token"]


# --- the no-match path ------------------------------------------------------------------------------


def test_no_match_approves_once_and_logs_a_candidate(client: TestClient, work: Path) -> None:
    pid = _prompt(client, NO_FORM_CMD, work)
    resp = _decide(client, pid)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert (body["routine_outcome"], body["routine_canonical"]) == ("no_match", None)
    assert body["approve_token"]
    assert body["approved"]["approve_decision"] == "approve_once"
    _no_rules_created()

    ran = _execute(client, NO_FORM_CMD, work)
    assert ran["decision"] == "executed"
    assert ran["stdout"].strip() == "42"
    again = _execute(client, NO_FORM_CMD, work)
    assert again["decision"] == "prompt_required"  # one run only, no reusable approval
    _no_rules_created()

    with srv.db._conn() as conn:
        cand = conn.execute("SELECT * FROM routine_candidates").fetchone()
        decision = conn.execute("SELECT * FROM prompt_decisions").fetchone()
    assert (cand["outcome"], cand["suggestion"], cand["raw_cmd"]) == (
        "no_match",
        None,
        NO_FORM_CMD,
    )
    assert (decision["requested_decision"], decision["effective_decision"]) == (
        "routine",
        "approve_once",
    )


def test_an_exhausted_search_is_no_match(
    client: TestClient, work: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid = _prompt(client, GLOB_CMD, work)

    async def nothing(*_a: object, **_kw: object) -> None:
        return None  # what routine.find answers on timeout or an exhausted budget

    monkeypatch.setattr(srv.routine, "find", nothing)
    body = _decide(client, pid).json()
    assert body["routine_outcome"] == "no_match"
    assert body["approve_token"]


# --- shell_audit(mode='routine_candidates') -------------------------------------------------------------


def test_audit_mode_aggregates_candidates_and_proposes_a_rule(
    client: TestClient, work: Path
) -> None:
    for agent in ("a1", "a2", "a3"):
        assert _decide(client, _prompt(client, NO_FORM_CMD, work, agent)).status_code == 200
    _decide(client, _prompt(client, GLOB_CMD, work, "a1"))

    resp = client.post("/audit", json={"mode": "routine_candidates"})
    assert resp.status_code == 200, resp.text
    out = resp.json()
    assert out["mode"] == "routine_candidates"
    entries = {e["example_raw_cmd"]: e for e in out["summary"]}
    nof = entries[NO_FORM_CMD]
    assert (nof["count"], nof["no_match_count"], nof["match_count"]) == (3, 3, 0)
    assert nof["distinct_agents"] == 3
    assert nof["proposed_rule"] and nof["proposed_rule"].startswith(r"^\s*expr\s+")
    globbed = entries[GLOB_CMD]
    assert (globbed["match_count"], globbed["top_suggestion"]) == (1, "cat notes.txt")
    assert globbed["proposed_rule"] is None

    limited = client.post("/audit", json={"mode": "routine_candidates", "limit": 1}).json()
    assert limited["count"] == 1
    assert limited["truncated"] is True
    future = client.post("/audit", json={"mode": "routine_candidates", "since": "0m"}).json()
    assert future["summary"] == []


def test_mcp_audit_is_read_only_and_listed(client: TestClient, work: Path) -> None:
    _decide(client, _prompt(client, NO_FORM_CMD, work))
    before = _count("routine_candidates")
    resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "shell_audit", "arguments": {"mode": "routine_candidates"}},
        },
    )
    out = json.loads(resp.json()["result"]["content"][0]["text"])
    assert out["mode"] == "routine_candidates"
    assert [e["count"] for e in out["summary"]] == [1]
    assert _count("routine_candidates") == before
    _no_rules_created()


def test_mcp_audit_placeholder_rules_mode(client: TestClient) -> None:
    with srv.db._write_conn() as conn:
        Persistence._insert_template_approval(
            conn,
            template="rm -f <cwd_path>",
            agent_id=None,
            approved_tier=2,
            approved_via_prompt_id=None,
            approved_by="primary",
        )
        Persistence._insert_verb_approval(
            conn,
            verb="cat",
            cwd_prefix="/work",
            agent_id=None,
            approved_tier=2,
            approved_via_prompt_id=None,
            approved_by="primary",
        )
    resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "shell_audit", "arguments": {"mode": "placeholder_rules"}},
        },
    )
    out = json.loads(resp.json()["result"]["content"][0]["text"])
    assert out["mode"] == "placeholder_rules"
    assert [(r["verb"], r["cwd_prefix"]) for r in out["verb_rules_unidentified"]] == [
        ("cat", "/work")
    ]
    assert out["verb_rules_unidentified_truncated"] is False
    assert [(r["kind"], r["hits"], r["tokens"]) for r in out["rows"]] == [
        ("template_global", 0, ["<cwd_path>"])
    ]
    assert out["totals"]["placeholder_rules"] == 1


def test_the_tool_texts_describe_the_new_decision_and_mode() -> None:
    from shell_runner.mcp_wrapper import TOOLS

    audit = TOOLS["shell_audit"]
    assert "routine_candidates" in audit["schema"]["properties"]["mode"]["enum"]
    assert "placeholder_rules" in audit["schema"]["properties"]["mode"]["enum"]
    assert "proposed_rule" in audit["description"]
    assert "routine" in audit["schema"]["properties"]["effective_decision"]["enum"]
    approve = TOOLS["shell_approve_pending"]
    assert "routine" in approve["schema"]["properties"]["decision"]["enum"]
