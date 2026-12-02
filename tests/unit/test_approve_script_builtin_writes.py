"""approve_script must refuse commands that set sensitive variables through builtins.

PR #154 internal review, finding 3: `read HOME < h.txt; ~/tool.sh`, `read CDPATH < c.txt;
cd sub && ./a.sh`, `let PATH=5`, `getopts a PATH -a`, `((PATH=5))`, `wait -p PATH`, `coproc`,
and `mapfile` / `readarray` / `printf -v` into PATH, HOME, CDPATH, IFS, ENV, BASH_ENV or a
loader-prefixed name all change how later words resolve or run while the template (and the
pinned files) stay the same. They are never script-approvable (fail closed).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from shell_runner import script_pin


@pytest.fixture(autouse=True)
def _no_tool_dirs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "")


@pytest.fixture
def cwd(tmp_path: Path) -> Path:
    for name in ("a.sh", "ok.sh", "b.sh"):
        (tmp_path / name).write_text("echo hi\n")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "a.sh").write_text("echo hi\n")
    (tmp_path / "h.txt").write_text("/elsewhere\n")
    return tmp_path


def approvable(command: str, cwd: Path) -> bool:
    """Whether `command` could carry an approve_script rule (the server's gates, in order)."""
    if script_pin.env_altering_reason(command) is not None:
        return False
    plan = script_pin.analyze(command, str(cwd), resolve_heads=True)
    if plan.unpinnable or plan.non_durable:
        return False
    return script_pin.approval_pin_usable(script_pin.approval_pin(command, str(cwd)))


@pytest.mark.parametrize(
    "command",
    [
        "bash ./b.sh",
        "read -r LINE < h.txt; bash ./b.sh",
        "read -r -a ARR < h.txt; bash ./b.sh",
        "printf -v MSG '%s' hi; bash ./b.sh",
        "mapfile -t LINES < h.txt; bash ./b.sh",
        "wait; bash ./b.sh",
        "cd sub && ./a.sh",
    ],
)
def test_harmless_builtins_do_not_block_script_approval(command: str, cwd: Path) -> None:
    assert approvable(command, cwd), command


@pytest.mark.parametrize(
    "command",
    [
        "read HOME < h.txt; ~/tool.sh",
        "read -r HOME < h.txt; bash ./b.sh",
        "read CDPATH < c.txt; cd sub && ./a.sh",
        "read -a PATH < h.txt; bash ./b.sh",
        "read -r IFS < h.txt; bash ./b.sh",
        "read -r BASH_ENV < h.txt; bash ./b.sh",
        "read -r ENV < h.txt; bash ./b.sh",
        "read -r LD_PRELOAD < h.txt; bash ./b.sh",
        "read -r PYTHONPATH < h.txt; bash ./b.sh",
        "read -r PATH < h.txt; bash ./b.sh",
        "let PATH=5; ./ok.sh; mytool",
        "let x=1; bash ./b.sh",
        "getopts a PATH -a; bash ./b.sh",
        "getopts a x -a; bash ./b.sh",
        "((PATH=5)); bash ./b.sh",
        "((CDPATH=sub)); cd sub && ./a.sh",
        "(( HOME = 5 )); bash ./b.sh",
        "bash ./b.sh; ((PATH=5))",
        "echo $((PATH=5)); bash ./b.sh",
        'echo "$((CDPATH=5))"; bash ./b.sh',
        "wait -p PATH; bash ./b.sh",
        "wait -n -p PATH; bash ./b.sh",
        "coproc NAME { sleep 1; }; bash ./b.sh",
        "coproc sleep 1; bash ./b.sh",
        "mapfile -t PATH < h.txt; bash ./b.sh",
        "readarray -t HOME < h.txt; bash ./b.sh",
        "mapfile CDPATH < h.txt; bash ./b.sh",
        "printf -v PATH '%s' /x; bash ./b.sh",
        "printf -v HOME '%s' /x; bash ./b.sh",
        "printf -vCDPATH '%s' /x; bash ./b.sh",
        "printf -v IFS '%s' /x; bash ./b.sh",
        "printf -v BASH_ENV '%s' /x; bash ./b.sh",
        "printf -v GIT_DIR '%s' /x; bash ./b.sh",
        "echo ${PATH:=/x}; bash ./b.sh",
        "echo ${HOME=/x}; bash ./b.sh",
    ],
)
def test_builtins_that_write_sensitive_variables_are_refused(command: str, cwd: Path) -> None:
    assert not approvable(command, cwd), command


@pytest.mark.parametrize(
    "command",
    [
        "read HOME < h.txt",
        "read -r CDPATH < h.txt",
        "readarray -t IFS < h.txt",
        "printf -v BASH_ENV '%s' /x",
        "mapfile ENV < h.txt",
        "let PATH=5",
        "getopts a PATH -a",
        "wait -p PATH",
        "coproc NAME { sleep 1; }",
    ],
)
def test_the_analyzer_marks_them_non_durable(command: str, cwd: Path) -> None:
    plan = script_pin.analyze(command, str(cwd))
    assert plan.non_durable, command
