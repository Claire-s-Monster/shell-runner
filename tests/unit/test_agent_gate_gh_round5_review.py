"""Agent gate: the review of PR #240 (sourcery-ai) on the round-5 gh gate fixes.

Each case is a bypass the first round-5 commit allowed, with a benign twin that must pass.
"""

from __future__ import annotations

# ruff: noqa: F811  (the imported fixtures are requested by argument name)
from pathlib import Path

import pytest

from shell_runner import agent_gate
from shell_runner.agent_gate import (
    CATEGORY_GATED_MERGE,
    CATEGORY_GH_ALIAS,
)

from .test_agent_gate import gate  # noqa: F401  (fixture)
from .test_agent_gate_approve import _not, gated, plain  # noqa: F401  (fixtures)
from .test_agent_gate_gh_alias import _hit


def test_unresolved_env_split_string_target_is_unknown_in_a_plain_cwd(plain: Path) -> None:
    """`env -S "$C"` may carry `-R owner/gated`: the plain cwd does not vouch for it."""
    _hit('echo gh; env -S "$C"', plain, CATEGORY_GH_ALIAS)


@pytest.mark.parametrize(
    "command",
    [
        "xargs timeout -s KILL sh < cmds.txt",  # `KILL` is the value of -s, not the command
        "xargs timeout --signal KILL bash < cmds.txt",
        "xargs sudo -u root sh < cmds.txt",
        "xargs nice -n 5 sh < cmds.txt",
        "xargs timeout -s KILL 5 xargs env < cmds.txt",  # a nested feeder behind the values
        "xargs sudo -u root -g wheel xargs env < cmds.txt",
    ],
)
def test_launcher_option_values_do_not_hide_the_wrapped_command(
    gated: Path, plain: Path, command: str
) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)
    _not(command, plain)


def test_gh_lead_skips_launcher_option_values() -> None:
    lead = agent_gate._gh_lead
    assert lead(["timeout", "-s", "KILL", "5", "sh"]) == 4
    assert lead(["sudo", "-u", "root", "gh"]) == 3
    assert lead(["timeout", "--signal=KILL", "5", "ls"]) == 3
    assert lead(["nice", "-n", "5", "ls"]) == 3


@pytest.mark.parametrize(
    "command",
    [
        "timeout 5 echo xargs",  # the arguments of a resolved command are not feeders
        "nice -n 5 echo xargs",
        "sudo -u root echo parallel",
        "timeout -s KILL 5 echo -exec",
        "nohup echo rush",
    ],
)
def test_arguments_of_a_resolved_launched_command_are_not_feeders(
    gated: Path, command: str
) -> None:
    _not(command, gated)


def test_unknown_launcher_option_still_hides_the_command(gated: Path) -> None:
    _hit("chrt -f 10 xargs env < cmds.txt", gated, CATEGORY_GH_ALIAS)


def test_heredoc_read_by_an_execdir_child_runs_in_an_unknown_directory(plain: Path) -> None:
    _hit("find . -execdir sh <<EOF\ng''h pr merge 5\nEOF", plain, CATEGORY_GATED_MERGE)


def test_heredoc_in_a_plain_cwd_without_execdir_still_passes(plain: Path) -> None:
    _not("sh <<EOF\ng''h pr merge 5 -R x/y\nEOF", plain)


def test_recovered_call_keeps_the_repo_variable_of_an_earlier_point(plain: Path) -> None:
    """GH_REPO names a gated repo when the heredoc runs and is unset afterwards."""
    _hit(
        "export GH_REPO=o/r; sh <<EOF\ng''h pr merge 5\nEOF\nunset GH_REPO",
        plain,
        CATEGORY_GATED_MERGE,
    )


def test_recovered_call_keeps_every_context_it_was_seen_in(tmp_path: Path) -> None:
    ctx = agent_gate._make_ctx(str(tmp_path), {}, tmp_path)
    argv = ["gh", "pr", "merge", "5", "-R", "x/y"]
    key = (agent_gate._gh_key(argv), None)
    for session in ({}, {"GH_REPO": "o/r"}, {"GH_REPO": "o/r"}, {"OTHER": "1"}):
        agent_gate._note_gh_calls(argv, 0, [0], ctx, True, [None], None, session)
    argv_, contexts, count = ctx.gh_recovered[key]
    assert argv_ == argv
    assert count == 4
    assert contexts == [(None, {}), (None, {"GH_REPO": "o/r"})]


def test_too_many_contexts_fail_closed(tmp_path: Path) -> None:
    ctx = agent_gate._make_ctx(str(tmp_path), {}, tmp_path)
    argv = ["gh", "pr", "merge", "5"]
    for n in range(agent_gate._GH_MAX_CONTEXTS + 1):
        agent_gate._note_gh_calls(argv, 0, [0], ctx, True, [None], None, {"GH_REPO": f"o/r{n}"})
    assert ctx.gh_walk_overflow
