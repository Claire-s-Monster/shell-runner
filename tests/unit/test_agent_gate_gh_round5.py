"""Agent gate: the gh gate, round 5 (codex review of #230, issue #233).

Six HIGH bypasses of the fail-closed gh gate, each with a bypass the old code allowed and a
benign equivalent that must still pass:
R1 `find -execdir` runs its child in the directory of each match (UNKNOWN target).
R4 a printed literal is exempt only when it is syntax-verified inert (no interpolation).
H3 a feeder whose child command cannot be resolved fails closed with no `gh` marker.
H4 bash truncates an ANSI-C `$'...'` word at the first NUL.
H5 an unresolved `env -S` / `--split-string` text is dynamic dispatch (no `gh` marker).
H7 a recovered gh call is judged with the shell variables known where it was recovered.
"""

from __future__ import annotations

# ruff: noqa: F811  (the imported fixtures are requested by argument name)
from pathlib import Path

import pytest

from shell_runner import agent_gate
from shell_runner.agent_gate import (
    CATEGORY_GATED_APPROVE,
    CATEGORY_GATED_MERGE,
    CATEGORY_GH_ALIAS,
)

from .test_agent_gate import gate  # noqa: F401  (fixture)
from .test_agent_gate_approve import _not, gated, plain  # noqa: F401  (fixtures)
from .test_agent_gate_gh_alias import _hit

# --- R1: find -execdir -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "category"),
    [
        ("find . -execdir gh pr merge 5 \\;", CATEGORY_GATED_MERGE),
        ("find . -okdir gh pr merge 5 \\;", CATEGORY_GATED_MERGE),
        ("find . -name x -execdir gh pr review 5 --approve {} +", CATEGORY_GATED_APPROVE),
        ("find . -execdir gh ap 5 \\;", CATEGORY_GH_ALIAS),
        ("find . -execdir sh -c 'gh pr merge 5' \\;", CATEGORY_GATED_MERGE),
        ("sh <<EOF\nfind . -execdir gh pr merge 5 \\;\nEOF", CATEGORY_GATED_MERGE),
    ],
)
def test_execdir_child_target_is_unknown(plain: Path, command: str, category: str) -> None:
    """In a plain cwd, -execdir / -okdir still target an UNKNOWN repo: refused while gated
    repos exist."""
    _hit(command, plain, category)


@pytest.mark.parametrize(
    "command",
    [
        # (`find -execdir gh pr view` is refused: gh after a feeder with an UNKNOWN target)
        "find . -execdir ls {} \\;",
        "find . -execdir echo {} \\;",
        "find . -exec gh pr merge 5 \\;",  # -exec keeps the caller's cwd
    ],
)
def test_execdir_benign_and_exec_children_pass_in_a_plain_cwd(plain: Path, command: str) -> None:
    _not(command, plain)


# --- R4: printed literals ----------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        'python3 -c "print(f\'{__import__(\\"os\\").system(\\"gh ap 5\\")}\')"',
        "ruby -e 'puts \"#{system(%q(gh ap 5))}\"'",
        "perl -e 'print \"@{[ system(q(gh ap 5)) ]}\"'",
        "ruby -e 'puts \"#{`gh ap 5`}\"'",
        "perl -e 'print \"${\\ system(q(gh ap 5))}\"'",
        'node -e \'console.log("${require(\\"child_process\\").execSync(\\"gh ap 5\\")}")\'',
    ],
)
def test_printed_literal_with_interpolation_is_shell_text(gated: Path, command: str) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)


@pytest.mark.parametrize(
    "command",
    [
        "python3 -c \"print(f'gh alias list')\"",  # an f-string with no expression
        "python3 -c \"print('{x} gh ap 5')\"",  # plain single-quoted: never interpolated
        "ruby -e 'puts \"gh ap 5\"'",
        "php -r 'echo \"gh ap 5\";'",
    ],
)
def test_inert_printed_literal_is_still_data(gated: Path, command: str) -> None:
    _not(command, gated)


def test_literal_inert_helper() -> None:
    inert = agent_gate._gh_literal_inert
    assert inert("", "'", "{x} $y @z")  # single-quoted: inert
    assert inert("", '"', "gh alias set")
    assert inert("f", '"', "no expression")
    assert not inert("f", "'", "{x}")
    assert not inert("", '"', "#{x}") and not inert("", '"', "${x}") and not inert("", '"', "$x")
    assert not inert("", '"', "@{[ x ]}") and not inert("", "'", "`x`")


def test_strip_printed_keeps_interpolating_literals() -> None:
    strip = agent_gate._gh_strip_printed
    assert strip("print('gh ap 5')") == "print('')"
    assert "gh ap 5" in strip("print(f'{os.system(\"gh ap 5\")}')")
    assert strip("print(f'{x}'); print('y')") == "print(f'{x}'); print('')"


# --- H3: feeders with an unresolved child, no gh marker ------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "xargs env < cmds.txt",  # env / nice / timeout ... run their input as the command
        "xargs nice < cmds.txt",
        "xargs timeout 5 < cmds.txt",
        "xargs nohup < cmds.txt",
        "xargs stdbuf -oL < cmds.txt",
        "xargs env FOO=1 < cmds.txt",
        "xargs xargs < cmds.txt",  # a nested feeder whose command is the outer input
        "parallel xargs ::: a b",
        "parallel nice -n 5 xargs ::: a b",
        "xargs sh -c 'exec \"$@\"' _ < cmds.txt",  # an expansion in the shell's text
        "xargs --frob ls < cmds.txt",  # an unknown option may hide the command
        "env X=1 xargs env < cmds.txt",
        "timeout -s KILL 5 xargs env < cmds.txt",  # option values the gate does not know
        "sudo -u root xargs env < cmds.txt",
        "stdbuf -o L xargs nice < cmds.txt",
        "find . -exec xargs {} \\;",
        "fd x -x xargs",
    ],
)
def test_unresolved_feeder_child_fails_closed_without_gh(
    gated: Path, plain: Path, command: str
) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)
    _not(command, plain)


@pytest.mark.parametrize(
    "command",
    [
        "xargs env FOO=1 ls < cmds.txt",
        "find . -name '*.py' | xargs nice -n 5 wc -l",
        "xargs timeout 5 wc -l < files.txt",
        "ls | xargs -0r rm",
        "find . -exec xargs ls \\;",
        "echo a | xargs -n1 -P4 echo",
    ],
)
def test_resolved_feeder_child_passes_in_a_gated_target(gated: Path, command: str) -> None:
    _not(command, gated)


# --- H4: a NUL ends an ANSI-C word ---------------------------------------------------------


@pytest.mark.parametrize(
    "escape",
    ["\\0", "\\00", "\\000", "\\400", "\\x00", "\\x0", "\\u0000", "\\u0", "\\U00000000", "\\c@"]
    + ["\\c ", "\\c`"],
)
def test_ansi_c_decoder_stops_at_the_first_nul(escape: str) -> None:
    assert agent_gate._ansi_c_decoded(f"$'gh{escape}junk\\x41'") == "gh"
    assert agent_gate._ansi_c_decoded(f"$'gh{escape}j'x") == "ghx"  # the word goes on
    assert [s.words for s in agent_gate._gh_spans(f"$'gh{escape}j' ap 5")] == [["gh", "ap", "5"]]


def test_ansi_c_decoder_keeps_other_escapes() -> None:
    decoded = agent_gate._ansi_c_decoded
    assert decoded("$'\\x67h\\'s\\cA\\c?'") == "gh's\x01\x7f"
    assert decoded("$'a\\0\\'b' c") == "a c"  # the escaped quote does not close the segment


@pytest.mark.parametrize(
    "command",
    [
        "sh <<EOF\n$'gh\\0z' ap 5\nEOF",
        "sh <<EOF\n$'gh\\x00z' ap 5\nEOF",
        "sh <<EOF\n$'gh\\u0000z' ap 5\nEOF",
        "sh <<EOF\n$'gh\\c@z' ap 5\nEOF",
        "echo \"\\$'gh\\\\0z' ap 5\" | sh",
        "$'gh\\0z' ap 5",
    ],
)
def test_nul_truncated_gh_is_seen(gated: Path, command: str) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)


def test_nul_truncated_word_does_not_name_gh_falsely(gated: Path) -> None:
    _not("sh <<EOF\necho $'\\0gh' ap 5\nEOF", gated)


# --- H5: unresolved env -S text --------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "env -S$C",
        "env -S '$C ap 5'",
        "env -S $C",
        "env --split-string=$C",
        "env --split-string $C",
        "env --split-string='$C pr view'",
        "env -iS$C",
        "env -S'a \\q'",  # an escape env rejects: not static
        "env -S 'a \"b'",  # an unterminated quote
        "env X=1 -S$C",
        "sudo env -S'x\\qy'",
        "sh <<EOF\nenv -S$C\nEOF",
    ],
)
def test_unresolved_env_split_string_fails_closed_without_gh(
    gated: Path, plain: Path, command: str
) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)
    _not(command, plain)


@pytest.mark.parametrize(
    "command", ["env -S 'echo hi'", "env -Secho", "env --split-string='ls -l'", "env A=1 ls"]
)
def test_static_env_split_string_passes_in_a_gated_target(gated: Path, command: str) -> None:
    _not(command, gated)


# --- H7: a recovered call keeps the context it was classified with --------------------------


@pytest.mark.parametrize(
    ("command", "category"),
    [
        # `g''h` hides the call from every text hint: only the recovered-call policy sees it
        ("export GH_REPO=o/r; sh <<EOF\ng''h pr merge 5\nEOF", CATEGORY_GATED_MERGE),
        ("export GH_REPO=o/r; sh <<EOF\ng''h pr review 5 --approve\nEOF", CATEGORY_GATED_APPROVE),
        ("GH_REPO=o/r; export GH_REPO; sh <<EOF\ng''h pr merge 5\nEOF", CATEGORY_GATED_MERGE),
        ("sh <<EOF\nGH_REPO=o/r g''h pr merge 5\nEOF", CATEGORY_GATED_MERGE),  # prefix
        ("cd /tmp; sh <<EOF\ng''h pr merge 5\nEOF", CATEGORY_GATED_MERGE),  # cwd UNKNOWN
        ("sh <<EOF\ng''h pr merge 5 -R o/r\nEOF", CATEGORY_GATED_MERGE),  # -R
        (
            "export GH_REPO=o/r; python3 -c \"import os; os.system('gh ap 5')\"",
            CATEGORY_GH_ALIAS,
        ),
    ],
)
def test_recovered_call_is_judged_with_its_target_context(
    plain: Path, command: str, category: str
) -> None:
    _hit(command, plain, category)


@pytest.mark.parametrize(
    "command",
    [
        "sh <<EOF\ng''h pr merge 5\nEOF",  # the plain cwd, nothing else
        "export GH_REPO=x/y; sh <<EOF\ng''h pr view 5\nEOF",
        "export GH_REPO=x/y; python3 -c \"import os; os.system('gh ap 5')\"",
    ],
)
def test_recovered_call_in_an_ungated_context_still_passes(plain: Path, command: str) -> None:
    _not(command, plain)
