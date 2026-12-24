"""Agent gate (issue #244): a write to a policy.toml ``mode = "flag"`` protected path adds a
non-blocking advisory note. It is never a verdict: tier and decision are unchanged."""

# ruff: noqa: F811
from __future__ import annotations

import time
from pathlib import Path

import pytest

import shell_runner.server as server_module
from shell_runner import agent_gate
from shell_runner.executor import ExecutionResult
from shell_runner.classifier import Tier
from shell_runner.models import ClassifyRequest, ExecuteRequest
from shell_runner.persistence import Persistence

from .test_agent_gate import _assert_gate, _cls, _write, gate  # noqa: F401  (fixture)
from .test_agent_gate_protected_commit import FLAG_ONLY, _remote_repo

AGENT = "focused-ghc-ci-analyzer"
NOTE = "agent-gate: src/a.py in o/r is a flagged protected path (mode=flag)"
DENY_AND_FLAG = (
    "version = 1\n"
    '[[protected]]\nrepo = "o/r"\nmode = "deny"\npaths = ["src/**"]\n'
    '[[protected]]\nrepo = "o/r"\nmode = "flag"\npaths = ["src/**"]\n'
)
NO_FLAG = 'version = 1\n[[protected]]\nrepo = "o/r"\nmode = "deny"\npaths = ["docs/**"]\n'


@pytest.fixture
def repo(tmp_path: Path, gate: Path) -> Path:  # noqa: F811
    return _remote_repo(tmp_path / "repo")


def test_flagged_write_adds_one_note_without_changing_decision(
    repo: Path,
    gate: Path,  # noqa: F811
) -> None:
    command = "echo x > src/a.py"
    baseline = _cls(command, repo)  # no policy.toml
    assert baseline.flag_notes == ()
    _write(gate / "policy.toml", FLAG_ONLY)
    cls = _cls(f"{command} && echo y > src/a.py", repo)
    assert cls.flag_notes == (NOTE,)  # deduplicated
    flagged = _cls(command, repo)
    assert flagged.flag_notes == (NOTE,)
    assert (flagged.tier, flagged.command_tier) == (baseline.tier, baseline.command_tier)
    assert flagged.matched_rule == baseline.matched_rule
    assert flagged.decision_path == baseline.decision_path


@pytest.mark.parametrize("command", ["cat src/a.py", "ls src/a.py", "python3 src/a.py"])
def test_naming_a_flagged_path_without_writing_adds_no_note(
    repo: Path,
    gate: Path,
    command: str,  # noqa: F811
) -> None:
    _write(gate / "policy.toml", FLAG_ONLY)
    assert _cls(command, repo).flag_notes == ()


def test_deny_wins_over_flag_and_gives_no_note(repo: Path, gate: Path) -> None:  # noqa: F811
    _write(gate / "policy.toml", DENY_AND_FLAG)
    cls = _cls("echo x > src/a.py", repo)
    _assert_gate(cls, agent_gate.CATEGORY_PROTECTED_WRITE)
    assert cls.flag_notes == ()


def test_no_flag_entries_gives_no_notes(repo: Path, gate: Path) -> None:  # noqa: F811
    _write(gate / "policy.toml", NO_FLAG)
    assert _cls("echo x > src/a.py", repo).flag_notes == ()
    assert agent_gate.evaluate_with_notes("echo x > src/a.py", str(repo)) == (None, ())


@pytest.fixture
def fresh(fresh_db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shell_runner.server.db", Persistence(db_path=fresh_db))


async def test_flag_notes_reach_classify_and_execute_responses(
    repo: Path,
    gate: Path,
    fresh: None,
    monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:
    _write(gate / "policy.toml", FLAG_ONLY)
    command = "echo x > src/a.py"
    out = await server_module.classify_route(
        ClassifyRequest(command=command, cwd=str(repo), agent_id=AGENT)
    )
    assert out.flag_notes == [NOTE]

    async def fake_run(**_kw: object) -> tuple[ExecutionResult, None]:
        return ExecutionResult(0, "", "", None, None, 1, False), None

    monkeypatch.setattr(server_module, "_run_with_inline_budget", fake_run)
    cls = await server_module.offload.classify_async(command, str(repo), AGENT)
    req = ExecuteRequest(command=command, cwd=str(repo), agent_id=AGENT)
    # production handoff: _execute_classified builds the dispatch context itself
    assert cls.tier in (Tier.AUTO_LOG, Tier.AUTO_CAPPED)
    resp = await server_module._execute_classified(req, cls, None, None, time.monotonic())
    assert resp.decision == "executed"
    assert resp.execution_note == NOTE


def test_flagged_write_denied_by_catalog_gives_no_note(repo: Path, gate: Path) -> None:  # noqa: F811
    _write(gate / "policy.toml", FLAG_ONLY)
    cls = _cls("rm -rf / && echo x > src/a.py", repo)
    assert cls.tier == Tier.DENY
    assert cls.flag_notes == ()


def test_destructive_dir_over_flagged_paths_adds_note(repo: Path, gate: Path) -> None:  # noqa: F811
    _write(gate / "policy.toml", FLAG_ONLY)
    cls = _cls("rm -rf src", repo)
    assert cls.flag_notes
    assert all(n.endswith("is a flagged protected path (mode=flag)") for n in cls.flag_notes)
