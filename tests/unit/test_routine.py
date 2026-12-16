"""Issue #219 phase 2: the human "Should be routine" search, its storage and its audit."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import re
import time
from collections.abc import Iterable
from pathlib import Path

import pytest

from shell_runner import executor, offload, rewrite, routine
from shell_runner.catalog import Rule, Tier
from shell_runner.classifier import ApprovalRuleMatch, ClassificationResult, classify
from shell_runner.persistence import Persistence, PromptClosedError, RoutineOutcome

AGENT = "some-agent"
ENV = {"HOME": "/nonexistent-home"}
T2, T3 = Tier.AUTO_CAPPED, Tier.APPROVE_ONCE


@pytest.fixture(autouse=True)
def _roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(executor, "_CWD_ROOTS", [tmp_path.resolve()])
    monkeypatch.setenv("SHELL_RUNNER_CONFIG_DIR", str(tmp_path / "no-rules"))
    monkeypatch.setenv("LC_ALL", "C")  # glob expansion is only suggested in byte order


@pytest.fixture
def work(tmp_path: Path) -> Path:
    root = (tmp_path / "work").resolve()
    root.mkdir()
    return root


def _base(cwd: Path) -> ClassificationResult:
    return classify("ls", str(cwd), AGENT, env=ENV)


def _high(cwd: Path, **changes: object) -> ClassificationResult:
    """A classification that prompts (T3) with every guard quiet."""
    return dataclasses.replace(_base(cwd), tier=T3, command_tier=T3, template="t", **changes)


class Stub:
    """A classify() stand-in: `ok` commands are T2 with quiet guards, the rest prompt."""

    def __init__(self, cwd: Path, ok: Iterable[str] = (), **low_changes: object) -> None:
        self.cwd = cwd
        self.ok = set(ok)
        self.calls: list[str] = []
        self.low = dataclasses.replace(_base(cwd), tier=T2, command_tier=T2, **low_changes)
        self.high = _high(cwd)

    async def __call__(self, command: str, cwd: str, agent_id: str) -> ClassificationResult:
        self.calls.append(command)
        return self.low if command in self.ok else self.high


async def _find(command: str, cwd: Path, stub: Stub, **kw: object) -> rewrite.Suggestion | None:
    return await routine.find(command, str(cwd), AGENT, _high(cwd), classify=stub, **kw)  # type: ignore[arg-type]


# --- eligibility gate (mirrors rewrite.py) --------------------------------------------


def test_a_plain_prompting_command_is_eligible(work: Path) -> None:
    assert routine.eligible("cat notes.txt", str(work), _high(work), False)


@pytest.mark.parametrize(
    ("label", "command", "changes", "detach"),
    [
        ("detached", "cat notes.txt", {}, True),
        ("already low", "cat notes.txt", {"tier": T2}, False),
        ("T0", "cat notes.txt", {"tier": Tier.DENY, "command_tier": Tier.DENY}, False),
        ("flagged", "cat notes.txt", {"flagged": True}, False),
        ("protected path", "cat notes.txt", {"protected_matches": ("x",)}, False),
        ("path guarded", "cat notes.txt", {"path_guarded": True}, False),
        ("inline code", "cat notes.txt", {"non_promotable": True}, False),
        ("unpinnable script", "cat notes.txt", {"script_unpinnable": True}, False),
        ("non durable env", "cat notes.txt", {"non_durable_reason": "PYTHONPATH"}, False),
        ("write target", "cat notes.txt > out.txt", {}, False),
        ("env assignment", "FOO=1 cat notes.txt", {}, False),
        ("state change", "cd sub && cat notes.txt", {}, False),
        ("env wrapper", "env FOO=1 cat notes.txt", {}, False),
    ],
)
def test_each_exclusion_makes_the_prompt_ineligible(
    work: Path, label: str, command: str, changes: dict, detach: bool
) -> None:
    cls = dataclasses.replace(_high(work), **changes)
    assert not routine.eligible(command, str(work), cls, detach), label


def test_an_agent_gate_category_is_ineligible(work: Path) -> None:
    gate = Rule(r"^x$", T3, "agent_gate_merge")
    cls = dataclasses.replace(_high(work), matched_rule=gate)
    assert not routine.eligible("git merge x", str(work), cls, False)


async def test_find_returns_nothing_for_an_ineligible_prompt_without_classifying(
    work: Path,
) -> None:
    stub = Stub(work, {"cat a"})
    cls = dataclasses.replace(_high(work), flagged=True)
    assert await routine.find("cat a b", str(work), AGENT, cls, classify=stub) is None  # type: ignore[arg-type]
    assert stub.calls == []


# --- variant kinds ---------------------------------------------------------------------


async def test_phase_one_rewrites_come_first(work: Path) -> None:
    stub = Stub(work, {"cat notes.txt"})
    got = await _find("cat notes.txt 2>&1", work, stub)
    assert got is not None
    assert (got.kind, got.command) == ("drop_stderr_dup", "cat notes.txt")


@pytest.mark.parametrize(
    ("command", "accepted", "kind"),
    [
        ("git --no-pager log -5", "git log -5", "drop_cosmetic"),
        ("ls --color=auto dir", "ls dir", "drop_cosmetic"),
        ("grep --color=auto --no-pager foo f 2>&1", "grep foo f", "drop_cosmetic"),
        ("git --no-color diff", "git diff", "drop_cosmetic"),
    ],
)
async def test_each_variant_kind_finds_a_match(
    work: Path, command: str, accepted: str, kind: str
) -> None:
    got = await _find(command, work, Stub(work, {accepted}))
    assert got is not None, command
    assert (got.kind, got.command) == (kind, accepted)
    assert got.cwd is None


async def test_a_glob_operand_is_replaced_by_its_expansion(work: Path) -> None:
    (work / "a.txt").write_text("x")
    (work / "b.txt").write_text("x")
    got = await _find("cat *.txt", work, Stub(work, {"cat a.txt b.txt"}))
    assert got is not None
    assert (got.kind, got.command) == ("expand_glob", "cat a.txt b.txt")
    assert "2 path(s)" in got.reason


async def test_an_expansion_over_twenty_paths_is_not_offered(work: Path) -> None:
    for i in range(21):
        (work / f"f{i:02}.txt").write_text("x")
    stub = Stub(work, {"cat " + " ".join(f"f{i:02}.txt" for i in range(21))})
    assert await _find("cat *.txt", work, stub) is None
    assert not any(c.startswith("cat f") for c in stub.calls)


async def test_twenty_paths_are_still_offered(work: Path) -> None:
    for i in range(20):
        (work / f"f{i:02}.txt").write_text("x")
    names = " ".join(f"f{i:02}.txt" for i in range(20))
    got = await _find("cat *.txt", work, Stub(work, {f"cat {names}"}))
    assert got is not None
    assert got.command == f"cat {names}"


async def test_a_glob_without_matches_is_not_offered(work: Path) -> None:
    stub = Stub(work, {"cat *.txt"})
    assert await _find("cat *.txt", work, stub) is None


async def test_a_glob_reaching_outside_cwd_is_not_offered(work: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("x")
    (work / "link.txt").symlink_to(outside / "secret.txt")
    stub = Stub(work, {"cat link.txt"})
    assert await _find("cat *.txt", work, stub) is None
    assert await _find("cat ../outside/*.txt", work, stub) is None


async def test_a_glob_match_that_looks_like_an_option_is_not_offered(work: Path) -> None:
    (work / "-rf.txt").write_text("x")
    assert await _find("cat *.txt", work, Stub(work, {"cat -rf.txt"})) is None


@pytest.mark.parametrize(
    ("command", "lookalikes"),
    [
        # a flag that takes a value must never be separated from it, split or merged
        ("head -n 5 f", {"head -n f 5", "head 5 -n f", "head f -n 5", "head -n -5 f", "head f"}),
        ("head -n5 f", {"head -n 5 f", "head -n -5 f", "head f -n5", "head -n f 5"}),
        ("tar -xzf a.tgz", {"tar -x -z -f a.tgz", "tar -xz -f a.tgz", "tar a.tgz -xzf"}),
        ("ls dir -la", {"ls -la dir", "ls -l -a dir"}),
        ("ls -la dir", {"ls -l -a dir", "ls -al dir", "ls dir -la"}),
        ("ls -l -a dir", {"ls -la dir", "ls -a -l dir"}),
        ("grep foo file -i", {"grep -i foo file"}),
    ],
)
async def test_flags_are_never_reordered_split_or_merged(
    work: Path, command: str, lookalikes: set[str]
) -> None:
    stub = Stub(work, lookalikes)  # every reordered or split spelling would classify low
    assert await _find(command, work, stub) is None
    assert stub.calls == []  # no such variant is even tried


async def test_only_the_explicit_cosmetic_flags_are_dropped(work: Path) -> None:
    stub = Stub(work)
    await _find("git --no-pager log --oneline -n 3 --color=auto 2>&1", work, stub)
    assert stub.calls
    for call in stub.calls:
        assert {"log", "--oneline", "-n", "3"} <= set(call.split()), call


async def test_a_variant_must_classify_low_with_every_guard_quiet(work: Path) -> None:
    for quiet_breaker in ({"flagged": True}, {"protected_matches": ("x",)}, {"path_guarded": True}):
        stub = Stub(work, {"ls dir"}, **quiet_breaker)
        assert await _find("ls --color=auto dir", work, stub) is None, quiet_breaker


async def test_a_variant_that_still_prompts_is_not_offered(work: Path) -> None:
    assert await _find("ls --color=auto dir", work, Stub(work)) is None


async def test_variants_are_only_built_for_one_simple_command(work: Path) -> None:
    # every variant a broken implementation would build is accepted by the stub
    stub = Stub(work, {"ls dir | wc", "ls dir; ls", "ls dir > out", "ls dir >out"})
    assert await _find("ls --color=auto dir | wc", work, stub) is None
    assert await _find("ls --color=auto dir > out", work, stub) is None
    assert stub.calls == []  # no candidate was even classified for a non-simple command


@pytest.mark.parametrize(
    "command",
    [
        "grep -e --color file",  # the spelling is the value of -e
        "grep -- --color file",  # an operand after --
        "grep foo -- --no-pager",
        "rg --regexp --color src",
    ],
)
async def test_a_cosmetic_spelling_used_as_an_operand_or_value_is_kept(
    work: Path, command: str
) -> None:
    dropped = " ".join(w for w in command.split() if w not in ("--color", "--no-pager"))
    stub = Stub(work, {dropped})
    assert await _find(command, work, stub) is None
    assert stub.calls == []


async def test_a_trailing_stderr_merge_is_still_dropped_after_double_dash(work: Path) -> None:
    got = await _find("cat -- notes.txt 2>&1", work, Stub(work, {"cat -- notes.txt"}))
    assert got is not None
    assert got.command == "cat -- notes.txt"


async def test_several_glob_matches_need_the_c_collation(
    work: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (work / "a.txt").write_text("x")
    (work / "B.txt").write_text("x")
    stub = Stub(work, {"cat B.txt a.txt"})
    monkeypatch.setenv("LC_ALL", "en_US.UTF-8")
    assert await _find("cat *.txt", work, stub) is None
    monkeypatch.setenv("LC_ALL", "C")
    assert (await _find("cat *.txt", work, stub)) is not None


async def test_glob_expansion_is_skipped_while_the_glob_pool_is_busy(
    work: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (work / "a.txt").write_text("x")
    monkeypatch.setattr(routine, "_glob_busy", routine._GLOB_WORKERS)
    assert await _find("cat *.txt", work, Stub(work, {"cat a.txt"})) is None
    monkeypatch.setattr(routine, "_glob_busy", 0)
    assert await _find("cat *.txt", work, Stub(work, {"cat a.txt"})) is not None
    assert routine._glob_busy == 0  # released after the job


async def test_the_original_is_never_reclassified_as_a_variant(work: Path) -> None:
    stub = Stub(work)
    await _find("ls --color=auto dir", work, stub)
    assert "ls --color=auto dir" not in stub.calls


# --- rule proximity --------------------------------------------------------------------


def _rule_cls(cwd: Path, template: str, *, honoured: bool = True) -> ClassificationResult:
    rule = ApprovalRuleMatch("template", 7, template, "honoured" if honoured else "x", 0)
    return dataclasses.replace(
        _base(cwd), tier=T2, command_tier=T2, template=template, approval_rule=rule
    )


class RuleStub:
    def __init__(self, cwd: Path, promoted: dict[str, str]) -> None:
        self.cwd = cwd
        self.promoted = promoted  # command -> template of the rule that promotes it
        self.calls: list[str] = []

    async def __call__(self, command: str, cwd: str, agent_id: str) -> ClassificationResult:
        self.calls.append(command)
        if command in self.promoted:
            return _rule_cls(self.cwd, self.promoted[command])
        return _high(self.cwd)


def _scope(stub: RuleStub, *templates: str, verb_rule: bool = False) -> routine.RuleScope:
    return routine.RuleScope(tuple(templates), verb_rule, stub)


async def _near(
    command: str, template: str, cwd: Path, scope: routine.RuleScope
) -> rewrite.Suggestion | None:
    cls = dataclasses.replace(_high(cwd), template=template)
    return await routine.find(command, str(cwd), AGENT, cls, classify=Stub(cwd), scope=scope)


def test_template_distance_counts_token_edits() -> None:
    assert routine.distance("a b c", "a b c") == 0
    assert routine.distance("a b c", "a c") == 1
    assert routine.distance("a b c", "a x c") == 1
    assert routine.distance("a b c", "a") == 2
    assert routine.distance("a b c", "x y z") == 3


async def test_the_nearest_rule_form_is_suggested_when_it_matches_the_rule(work: Path) -> None:
    stub = RuleStub(work, {"pytest tests -q": "pytest tests -q"})
    got = await _near(
        "pytest --no-pager tests -q",
        "pytest --no-pager tests -q",
        work,
        _scope(stub, "pytest tests -q", "pytest other"),
    )
    assert got is not None
    assert (got.kind, got.command) == ("rule_proximity", "pytest tests -q")
    assert "template: pytest tests -q" in got.reason
    assert "1 token(s)" in got.reason


async def test_a_non_cosmetic_token_is_never_deleted_to_reach_a_rule(work: Path) -> None:
    stub = RuleStub(work, {"pytest tests -q": "pytest tests -q", "pytest tests": "pytest tests"})
    got = await _near(
        "pytest -x tests -q", "pytest -x tests -q", work, _scope(stub, "pytest tests -q")
    )
    assert got is None
    assert stub.calls == []  # nothing cosmetic to drop: no candidate at all


async def test_a_deleted_form_the_rule_does_not_promote_is_not_offered(work: Path) -> None:
    stub = RuleStub(work, {})
    got = await _near(
        "pytest --no-pager tests -q",
        "pytest --no-pager tests -q",
        work,
        _scope(stub, "pytest tests -q"),
    )
    assert got is None
    assert stub.calls  # it did look


async def test_a_rule_two_tokens_away_still_counts(work: Path) -> None:
    stub = RuleStub(work, {"pytest tests": "pytest tests"})
    got = await _near(
        "pytest --no-pager --color=yes tests",
        "pytest --no-pager --color=yes tests",
        work,
        _scope(stub, "pytest tests"),
    )
    assert got is not None
    assert got.command == "pytest tests"


async def test_a_rule_three_tokens_away_is_not_searched(work: Path) -> None:
    stub = RuleStub(work, {"pytest tests": "pytest tests"})
    got = await _near(
        "pytest --no-pager --color=yes --no-color tests",
        "pytest --no-pager --color=yes --no-color tests",
        work,
        _scope(stub, "pytest tests"),
    )
    assert got is None
    assert stub.calls == []  # distance 3: no rule is near, so no candidate was classified


async def test_a_rule_of_another_verb_is_not_near(work: Path) -> None:
    stub = RuleStub(work, {"ruff check": "ruff check"})
    assert (
        await _near(
            "ruff --no-pager check", "ruff --no-pager check", work, _scope(stub, "pytest check")
        )
        is None
    )
    assert stub.calls == []


async def test_a_promotion_whose_template_drifted_is_rejected(work: Path) -> None:
    stub = RuleStub(work, {"pytest tests -q": "something entirely different here"})
    got = await _near(
        "pytest --no-pager tests -q",
        "pytest --no-pager tests -q",
        work,
        _scope(stub, "pytest tests -q"),
    )
    assert got is None


async def test_a_blocked_rule_is_not_a_match(work: Path) -> None:
    class Blocked(RuleStub):
        async def __call__(self, command: str, cwd: str, agent_id: str) -> ClassificationResult:
            self.calls.append(command)
            return _rule_cls(self.cwd, "pytest tests -q", honoured=False)

    got = await _near(
        "pytest --no-pager tests -q",
        "pytest --no-pager tests -q",
        work,
        _scope(Blocked(work, {}), "pytest tests -q"),
    )
    assert got is None


async def test_a_verb_rule_enables_the_search_without_a_near_template(work: Path) -> None:
    rule = ApprovalRuleMatch("verb", 3, "pytest", "honoured", 0)

    class VerbStub(RuleStub):
        async def __call__(self, command: str, cwd: str, agent_id: str) -> ClassificationResult:
            self.calls.append(command)
            if command == "pytest tests":
                return dataclasses.replace(_rule_cls(self.cwd, "pytest tests"), approval_rule=rule)
            return _high(self.cwd)

    stub = VerbStub(work, {})
    got = await _near(
        "pytest --no-pager tests", "pytest --no-pager tests", work, _scope(stub, verb_rule=True)
    )
    assert got is not None
    assert got.command == "pytest tests"
    assert "verb: pytest" in got.reason


# --- the search bound ---------------------------------------------------------------------


async def test_at_most_max_candidates_classifications_are_spent(work: Path) -> None:
    words = " ".join(f"--color={c}" for c in "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOP")
    stub = Stub(work)
    assert await _find(f"ls {words} dir", work, stub) is None
    assert 0 < len(stub.calls) <= routine.MAX_CANDIDATES


async def test_the_budget_is_shared_with_the_rule_stage(work: Path) -> None:
    rules = RuleStub(work, {})
    base = Stub(work)
    cmd = "pytest " + " ".join(f"--color=a{i}" for i in range(30))
    cls = dataclasses.replace(_high(work), template="pytest a")
    scope = _scope(rules, "pytest b")
    got = await routine.find(
        cmd,
        str(work),
        AGENT,
        cls,
        classify=base,
        scope=scope,
        max_candidates=7,  # type: ignore[arg-type]
    )
    assert got is None
    assert len(base.calls) + len(rules.calls) == 7


async def test_a_small_budget_stops_the_search(work: Path) -> None:
    stub = Stub(work, {"git log"})  # only the 3rd candidate (all dropped) would match
    assert await _find("git --no-pager --color=a log", work, stub, max_candidates=1) is None
    assert len(stub.calls) == 1


async def test_a_slow_classification_hits_the_time_budget(work: Path) -> None:
    class Slow(Stub):
        async def __call__(self, command: str, cwd: str, agent_id: str) -> ClassificationResult:
            await asyncio.sleep(5)
            return await super().__call__(command, cwd, agent_id)

    started = time.monotonic()
    assert await _find("ls --color=a dir", work, Slow(work, {"ls dir"}), budget_s=0.05) is None
    assert time.monotonic() - started < 2


async def test_an_offload_timeout_is_no_match(work: Path) -> None:
    class Overloaded(Stub):
        async def __call__(self, command: str, cwd: str, agent_id: str) -> ClassificationResult:
            raise offload.OffloadOverloaded("busy")

    assert await _find("ls --color=a dir", work, Overloaded(work)) is None


# --- suggestion storage ------------------------------------------------------------------


def test_a_suggestion_survives_its_json_round_trip() -> None:
    single = rewrite.Suggestion("git_c", "why", command="git status", cwd="/x")
    many = rewrite.Suggestion("split", "why", commands=("a", "b"), note="n")
    for original in (single, many):
        assert rewrite.Suggestion.from_json(original.to_json()) == original
    assert many.canonical() == "a ; b"
    assert single.canonical() == "git status"


@pytest.mark.parametrize(
    "raw", [None, "", "not json", "[]", "{}", '{"kind": "k", "reason": "r"}', '{"kind": 1}']
)
def test_a_malformed_stored_suggestion_is_none(raw: str | None) -> None:
    assert rewrite.Suggestion.from_json(raw) is None


# --- persistence: decide_prompt, candidates, audit ---------------------------------------------


@pytest.fixture
def db(tmp_path: Path) -> Persistence:
    return Persistence(db_path=tmp_path / "t.sqlite3")


def _prompt(db: Persistence, cmd: str = "cat *.txt", agent: str = AGENT, **kw: object) -> str:
    return db.create_pending_prompt(
        agent_id=agent,
        cwd="/work",
        raw_cmd=cmd,
        normalized_template=kw.pop("template", "cat <glob>"),  # type: ignore[arg-type]
        command_tier=3,
        matched_rule_category=None,
        decision_path=["T3"],
        **kw,  # type: ignore[arg-type]
    )


def _match(command: str = "cat a.txt") -> RoutineOutcome:
    found = rewrite.Suggestion("expand_glob", "why", command=command)
    return RoutineOutcome(True, found.canonical(), found.to_json())


def _rows(db: Persistence, table: str) -> list[dict]:
    with db._conn() as conn:
        return [dict(r) for r in conn.execute(f"SELECT * FROM {table}")]  # noqa: S608


def test_a_match_resolves_the_prompt_without_a_token_or_a_rule(db: Persistence) -> None:
    pid = _prompt(db)
    result = db.decide_prompt(
        prompt_id=pid, decision="routine", approver_agent_id="banner", routine=_match()
    )
    assert result.token is None
    assert result.prompt_updated
    row = db.get_pending_prompt(pid)
    assert row is not None
    assert (row["approve_decision"], row["approve_token"]) == ("routine", None)
    assert rewrite.Suggestion.from_json(row["routine_suggestion"]).command == "cat a.txt"  # type: ignore[union-attr]
    assert _rows(db, "template_approvals") == _rows(db, "verb_approvals") == []
    assert _rows(db, "script_approvals") == []
    (cand,) = _rows(db, "routine_candidates")
    assert (cand["outcome"], cand["suggestion"], cand["prompt_id"]) == ("match", "cat a.txt", pid)
    assert (cand["raw_cmd"], cand["normalized_template"], cand["cwd"], cand["agent_id"]) == (
        "cat *.txt",
        "cat <glob>",
        "/work",
        AGENT,
    )
    (decision,) = _rows(db, "prompt_decisions")
    assert (decision["requested_decision"], decision["effective_decision"]) == ("routine",) * 2


def test_a_match_is_never_consumed_as_an_approval(db: Persistence) -> None:
    pid = _prompt(db)
    db.decide_prompt(prompt_id=pid, decision="routine", routine=_match())
    assert db.consume_approval_by_command(raw_cmd="cat *.txt", cwd="/work", agent_id=AGENT) is None
    assert db.consume_approve_token(token="whatever") is None


def test_the_stored_suggestion_is_found_by_the_identical_call(db: Persistence) -> None:
    pid = _prompt(db)
    db.decide_prompt(prompt_id=pid, decision="routine", routine=_match())
    found = db.find_routine_suggestion(raw_cmd="cat *.txt", cwd="/work", agent_id=AGENT)
    assert found is not None
    assert found["id"] == pid
    for other in (
        {"raw_cmd": "cat *.md", "cwd": "/work", "agent_id": AGENT},
        {"raw_cmd": "cat *.txt", "cwd": "/other", "agent_id": AGENT},
        {"raw_cmd": "cat *.txt", "cwd": "/work", "agent_id": "someone-else"},
        {"raw_cmd": "cat *.txt", "cwd": "/work", "agent_id": AGENT, "detach": True},
    ):
        assert db.find_routine_suggestion(**other) is None, other  # type: ignore[arg-type]


def test_the_stored_suggestion_expires(db: Persistence) -> None:
    pid = _prompt(db)
    db.decide_prompt(prompt_id=pid, decision="routine", routine=_match())
    with db._write_conn() as conn:
        conn.execute(
            "UPDATE pending_prompts SET expires_at = '2000-01-01T00:00:00+00:00' WHERE id = ?",
            (pid,),
        )
    assert db.find_routine_suggestion(raw_cmd="cat *.txt", cwd="/work", agent_id=AGENT) is None


def test_a_routine_decision_on_an_expired_prompt_is_refused(db: Persistence) -> None:
    pid = _prompt(db)
    with db._write_conn() as conn:
        conn.execute(
            "UPDATE pending_prompts SET expires_at = '2000-01-01T00:00:00+00:00' WHERE id = ?",
            (pid,),
        )
    with pytest.raises(PromptClosedError):  # closed prompts take no decision but a deny
        db.decide_prompt(prompt_id=pid, decision="routine", routine=_match())
    assert _rows(db, "routine_candidates") == []


def test_no_match_approves_once_and_records_a_candidate(db: Persistence) -> None:
    pid = _prompt(db, "expr 1 + 1", template="expr <n> + <n>")
    result = db.decide_prompt(
        prompt_id=pid,
        decision="approve_once",
        requested_decision="routine",
        routine=RoutineOutcome(matched=False),
    )
    assert result.token is not None
    row = db.get_pending_prompt(pid)
    assert row is not None
    assert (row["approve_decision"], row["routine_suggestion"]) == ("approve_once", None)
    assert _rows(db, "template_approvals") == _rows(db, "verb_approvals") == []
    (cand,) = _rows(db, "routine_candidates")
    assert (cand["outcome"], cand["suggestion"]) == ("no_match", None)
    (decision,) = _rows(db, "prompt_decisions")
    assert (decision["requested_decision"], decision["effective_decision"]) == (
        "routine",
        "approve_once",
    )
    # the one run it grants works as any approve_once
    assert db.consume_approval_by_command(raw_cmd="expr 1 + 1", cwd="/work", agent_id=AGENT)


@pytest.mark.parametrize(
    ("decision", "routine"),
    [
        ("routine", None),
        ("routine", RoutineOutcome(matched=False)),
        ("routine", RoutineOutcome(True, None, None)),
        ("approve_once", _match()),
        ("deny", RoutineOutcome(matched=False)),
        ("approve_template", RoutineOutcome(matched=False)),
    ],
)
def test_inconsistent_routine_arguments_are_refused(
    db: Persistence, decision: str, routine: RoutineOutcome | None
) -> None:
    pid = _prompt(db)
    with pytest.raises(ValueError, match="routine|RoutineOutcome"):
        db.decide_prompt(prompt_id=pid, decision=decision, routine=routine)
    assert _rows(db, "routine_candidates") == []
    assert db.get_pending_prompt(pid)["approve_decision"] is None  # type: ignore[index]


def test_routine_candidates_table_and_column_exist_on_a_migrated_database(tmp_path: Path) -> None:
    import sqlite3

    path = tmp_path / "old.sqlite3"
    conn = sqlite3.connect(path)
    conn.executescript(
        "CREATE TABLE pending_prompts (id TEXT PRIMARY KEY, created_at TEXT NOT NULL,"
        " expires_at TEXT NOT NULL, agent_id TEXT NOT NULL, cwd TEXT NOT NULL,"
        " raw_cmd TEXT NOT NULL, normalized_template TEXT NOT NULL, command_tier INTEGER NOT NULL,"
        " matched_rule_category TEXT, decision_path_json TEXT, approve_token TEXT,"
        " approve_decision TEXT, approved_at TEXT, consumed_at TEXT, approver_agent_id TEXT);"
    )
    conn.close()
    migrated = Persistence(db_path=path)
    with migrated._conn() as c:
        cols = {r["name"] for r in c.execute("PRAGMA table_info(pending_prompts)")}
        tables = {r["name"] for r in c.execute("SELECT name FROM sqlite_master")}
    assert "routine_suggestion" in cols
    assert "routine_candidates" in tables


def test_active_template_texts_lists_the_agent_and_global_rules(db: Persistence) -> None:
    db.create_template_approval(template="pytest tests", agent_id=AGENT, approved_tier=2)
    db.create_template_approval(template="ruff check", agent_id=None, approved_tier=2)
    db.create_template_approval(template="mine only", agent_id="other", approved_tier=2)
    assert sorted(db.active_template_texts(AGENT)) == ["pytest tests", "ruff check"]


# --- audit aggregation -----------------------------------------------------------------------


def _candidate(
    db: Persistence,
    template: str,
    outcome: str,
    *,
    agent: str = AGENT,
    ts: str = "2026-12-01T10:00:00+00:00",
    cmd: str | None = None,
    suggestion: str | None = None,
) -> None:
    with db._write_conn() as conn:
        conn.execute(
            "INSERT INTO routine_candidates (ts, prompt_id, agent_id, cwd, raw_cmd, "
            "normalized_template, outcome, suggestion) VALUES (?, 'p', ?, '/w', ?, ?, ?, ?)",
            (ts, agent, cmd or template, template, outcome, suggestion),
        )


def _audit(db: Persistence, **kw: object) -> dict:
    return db.audit_query(mode="routine_candidates", **kw)  # type: ignore[arg-type]


def test_audit_aggregates_by_template(db: Persistence) -> None:
    for day, agent, outcome, sugg in (
        ("01", "a1", "match", "cat a.txt"),
        ("02", "a2", "match", "cat a.txt"),
        ("03", "a1", "match", "cat b.txt"),
        ("04", "a1", "no_match", None),
    ):
        _candidate(
            db,
            "cat <glob>",
            outcome,
            agent=agent,
            ts=f"2026-12-{day}T10:00:00+00:00",
            suggestion=sugg,
            cmd=f"cat *.{day}",
        )
    _candidate(db, "other <abs_path>", "no_match")
    out = _audit(db)
    assert out["mode"] == "routine_candidates"
    first, second = out["summary"]
    assert first["template"] == "cat <glob>"  # busiest first
    assert (first["count"], first["match_count"], first["no_match_count"]) == (4, 3, 1)
    assert first["distinct_agents"] == 2
    assert first["agents"] == ["a1", "a2"]
    assert (first["first_ts"], first["last_ts"]) == (
        "2026-12-01T10:00:00+00:00",
        "2026-12-04T10:00:00+00:00",
    )
    assert first["top_suggestion"] == "cat a.txt"
    assert first["example_raw_cmd"] == "cat *.04"
    assert first["proposed_rule"] is None  # one no-match hit only
    assert second["template"] == "other <abs_path>"
    assert second["top_suggestion"] is None
    assert (out["count"], out["truncated"]) == (2, False)


def test_a_proposed_rule_needs_three_no_match_hits(db: Persistence) -> None:
    for _ in range(2):
        _candidate(db, "git status <cwd_path>", "no_match")
        _candidate(db, "git status <cwd_path>", "match", suggestion="git status")
    assert _audit(db)["summary"][0]["proposed_rule"] is None
    _candidate(db, "git status <cwd_path>", "no_match")
    entry = _audit(db)["summary"][0]
    assert entry["no_match_count"] == 3
    rule = entry["proposed_rule"]
    assert rule == r"^\s*git\s+status\s+\S+\s*$"
    assert re.match(rule, "git status /home/x")
    assert not re.match(rule, "git status")
    assert not re.match(rule, "git status /x && rm -rf /")


def test_the_rule_sketch_escapes_literals_and_anchors_like_the_catalog() -> None:
    from shell_runner.persistence import routine_rule_sketch

    sketch = routine_rule_sketch("ls -la <glob> 2>&1")
    assert sketch.startswith(r"^\s*") and sketch.endswith(r"\s*$")
    assert re.match(sketch, "ls -la src/* 2>&1")
    assert not re.match(sketch, "ls -laX src/* 2>&1")


def test_audit_filters_by_window_agent_and_limit(db: Persistence) -> None:
    _candidate(db, "t1", "no_match", agent="alpha-1", ts="2026-11-01T00:00:00+00:00")
    _candidate(db, "t2", "no_match", agent="beta-1", ts="2026-12-01T00:00:00+00:00")
    _candidate(db, "t2", "no_match", agent="beta-1", ts="2026-12-02T00:00:00+00:00")
    _candidate(db, "t3", "no_match", agent="beta-2", ts="2026-12-03T00:00:00+00:00")
    assert [e["template"] for e in _audit(db, since="2026-12-01T00:00:00+00:00")["summary"]] == [
        "t2",
        "t3",
    ]
    assert [e["template"] for e in _audit(db, until="2026-11-30T00:00:00+00:00")["summary"]] == [
        "t1"
    ]
    assert [e["template"] for e in _audit(db, agent_id="beta-2")["summary"]] == ["t3"]
    assert {e["template"] for e in _audit(db, agent_id_prefix="beta")["summary"]} == {"t2", "t3"}
    limited = _audit(db, limit=1)
    assert [e["template"] for e in limited["summary"]] == ["t2"]
    assert (limited["count"], limited["truncated"]) == (1, True)


def test_audit_notes_the_filters_that_do_not_apply(db: Persistence) -> None:
    _candidate(db, "t1", "no_match", agent="a1", ts="2026-12-01T00:00:00+00:00")
    out = _audit(db, decision="executed", flagged_only=True, prompt_id="p")
    assert [e["template"] for e in out["summary"]] == ["t1"]  # ignored filters hide nothing
    assert sorted(n.split(" ")[0] for n in out["notes"]) == [
        "decision",
        "flagged_only",
        "prompt_id",
    ]


def test_audit_is_read_only(db: Persistence) -> None:
    _candidate(db, "t1", "no_match")
    _prompt(db)
    with db._conn() as conn:
        tables = sorted(
            r["name"]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            )
        )

    def snapshot() -> dict[str, list[dict]]:
        return {t: _rows(db, t) for t in tables}

    before = snapshot()
    assert before["pending_prompts"] and before["routine_candidates"]
    for _ in range(4):
        _audit(db)
    assert snapshot() == before  # every table, including prompt_decisions and the rules


def test_proposed_rule_json_is_serializable(db: Persistence) -> None:
    for _ in range(3):
        _candidate(db, "make <abs_path>", "no_match")
    assert json.dumps(_audit(db))
