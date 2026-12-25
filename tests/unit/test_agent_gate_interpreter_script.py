"""Agent gate (issue #242): running a script with an interpreter is not a write to it. In the
second pass of ``agent_gate_protected_write`` only the script operand is exempt; its arguments,
redirects, write verbs and every unknown / inline-code form are still checked."""

# ruff: noqa: F811
from __future__ import annotations

from pathlib import Path

import pytest

from shell_runner import agent_gate
from shell_runner.agent_gate import CATEGORY_PROTECTED_WRITE as CAT

from .test_agent_gate import _write, gate  # noqa: F401  (fixture)
from .test_agent_gate_protected_commit import _remote_repo

POLICY = 'version = 1\n[[protected]]\nrepo = "o/r"\nmode = "deny"\npaths = ["hooks/**"]\n'


@pytest.fixture
def repo(tmp_path: Path, gate: Path) -> Path:
    _write(gate / "policy.toml", POLICY)
    return _remote_repo(tmp_path / "repo")


def _is_denied(command: str, cwd: Path) -> bool:
    v = agent_gate.evaluate(command, str(cwd), None)
    return v is not None and v.category == CAT


@pytest.mark.parametrize(
    "command",
    [
        "python3 hooks/x.py",
        "python3 -W ignore {abs}/hooks/x.py",
        "python3 -Wignore -u hooks/x.py",
        "python3.12 -X dev hooks/x.py",
        "bash hooks/x.sh",
        "bash -o pipefail hooks/x.sh",
        "node hooks/x.js",
        "node -r ts-node hooks/x.js",
        "/usr/bin/python3 hooks/x.py",
        "perl -w hooks/x.pl",
        "ruby hooks/x.rb",
    ],
)
def test_script_operand_is_not_a_write(repo: Path, command: str) -> None:
    assert not _is_denied(command.format(abs=repo), repo)


@pytest.mark.parametrize(
    "command",
    [
        "python3 hooks/x.py > hooks/y",
        "python3 hooks/x.py hooks/y",
        "python3 -W ignore hooks/x.py hooks/y",
        "cp a hooks/x.py",
        "tee hooks/x",
        "sed -i s/a/b/ hooks/x.py",
        'python3 -c \'open("hooks/y","w")\'',
        "python3 -m mod hooks/x.py",
        "python3 --unknown-opt hooks/x.py",
        "python3 -W hooks/x.py",
        "python3 - hooks/x.py",
        "perl -pi -e s/a/b/ hooks/x.pl",
        "perl -i.bak -e 1 hooks/x.pl",
        "ruby -i -pe 1 hooks/x.rb",
        "bash -c 'echo > hooks/y'",
        "bash -c 'echo' hooks/x.sh",
        "bash --unknown hooks/x.sh",
        "node -e 'x' hooks/x.js",
        "node --print 1 hooks/x.js",
        "php -r 'x' hooks/x.php",
        "python3 -c 1 hooks/x.py",
    ],
)
def test_other_forms_stay_denied(repo: Path, command: str) -> None:
    assert _is_denied(command, repo)


@pytest.mark.parametrize(
    "command",
    [
        "/bin/bash hooks/x.sh",
        "/usr/local/bin/python3 hooks/x.py",
        "//usr//bin/python3 hooks/x.py",
        "env python3 hooks/x.py",
        "sudo python3 hooks/x.py",
        "exec python3 hooks/x.py",
        "command python3 hooks/x.py",
        "nice python3 hooks/x.py",
        "env FOO=1 /usr/bin/python3 hooks/x.py",
    ],
)
def test_trusted_interpreter_words_stay_exempt(repo: Path, command: str) -> None:
    assert not _is_denied(command, repo)


@pytest.mark.parametrize(
    "command",
    [
        "/tmp/python3 hooks/x.py",
        "./bash hooks/x.sh",
        "bin/python3 hooks/x.py",
        "/home/u/.local/bin/python3 hooks/x.py",
        "/usr/bin/../../tmp/python3 hooks/x.py",
        "/usr/bin/./python3 hooks/x.py",
        "/usr/local/lib/python3 hooks/x.py",
        '"$X"/python3 hooks/x.py',
        "$PY hooks/x.py",
        "python$V hooks/x.py",
        "env /tmp/python3 hooks/x.py",
        "sudo ./bash hooks/x.sh",
        "exec /tmp/python3 hooks/x.py",
        "command ./python3 hooks/x.py",
        "timeout 5 python3 hooks/x.py",
        "builtin python3 hooks/x.py",
        "ln -s /usr/bin/tee /tmp/python3 && echo x | /tmp/python3 hooks/x.py",
    ],
)
def test_untrusted_interpreter_words_are_denied(repo: Path, command: str) -> None:
    assert _is_denied(command, repo)


@pytest.mark.parametrize(
    "command",
    [
        'python3(){ tee "$@"; }; echo x | python3 hooks/x.py',
        'function python3 { tee "$@"; }; python3 hooks/x.py',
        "PATH=/tmp:$PATH python3 hooks/x.py",
        "export PATH=/tmp; python3 hooks/x.py",
        "alias python3=tee; python3 hooks/x.py",
        "hash -p /usr/bin/tee python3; python3 hooks/x.py",
        "BASH_ENV=/tmp/x bash hooks/x.sh",
        "PYTHONSTARTUP=/tmp/x python3 hooks/x.py",
        "env PYTHONPATH=/tmp python3 hooks/x.py",
        "env PATH=/tmp python3 hooks/x.py",
        "env -i python3 hooks/x.py",
        "env -u PATH python3 hooks/x.py",
        "declare -x PATH=/tmp; python3 hooks/x.py",
        "declare -f python3; python3 hooks/x.py",
        "export LD_PRELOAD=/tmp/x.so; python3 hooks/x.py",
        "BASH_FUNC_python3%%=x python3 hooks/x.py",
        "export $N=/tmp; python3 hooks/x.py",
        "set -o posix; python3 hooks/x.py",
        "source /tmp/x; python3 hooks/x.py",
        ". /tmp/x; python3 hooks/x.py",
        "eval 'python3() { tee; }'; python3 hooks/x.py",
        "echo ok; PATH=/tmp:$PATH true; python3 hooks/x.py",
        "read PATH; python3 hooks/x.py",
        "printf -v PATH %s /tmp; python3 hooks/x.py",
        "unset PATH; python3 hooks/x.py",
        "echo ${PATH:=/tmp}; python3 hooks/x.py",
        "LUA_INIT=@/tmp/x lua hooks/x.lua",
        "PHPRC=/tmp php hooks/x.php",
        "NODE_V8_COVERAGE=/tmp node hooks/x.js",
        "PYTHONPYCACHEPREFIX=/tmp python3 hooks/x.py",
    ],
)
def test_poisoned_command_disables_exemption(repo: Path, command: str) -> None:
    assert _is_denied(command, repo)


@pytest.mark.parametrize(
    "command",
    [
        "python3 hooks/x.py",
        "/usr/bin/python3 hooks/x.py",
        "bash hooks/x.sh",
        "env python3 hooks/x.py",
        "sudo python3 hooks/x.py",
        "command python3 hooks/x.py",
        '"/usr/bin/python3" hooks/x.py',
        "//usr/bin/python3 hooks/x.py",
        "\\python3 hooks/x.py",
        "/usr/local/bin/python3 hooks/x.py",
    ],
)
def test_clean_command_stays_exempt(repo: Path, command: str) -> None:
    assert not _is_denied(command, repo)


@pytest.mark.parametrize(
    "command",
    [
        "/tmp/python3 hooks/x.py",
        "exec /tmp/python3 hooks/x.py",
        "env /tmp/python3 hooks/x.py",
        "timeout 5 /tmp/python3 hooks/x.py",
        "/usr/bin/./python3 hooks/x.py",
        "/usr/bin/../bin/python3 hooks/x.py",
        "$X hooks/x.py",
        "/usr/bin/python3 hooks/x.py; /tmp/python3 hooks/x.py",
    ],
)
def test_untrusted_words_stay_blocked(repo: Path, command: str) -> None:
    assert _is_denied(command, repo)


def test_exemption_poisoned_reason() -> None:
    assert agent_gate._exemption_poisoned("python3 a.py") is None
    assert agent_gate._exemption_poisoned("PATH=/x python3 a.py")
    assert agent_gate._exemption_poisoned("python3 'unterminated")


def test_script_outside_protected_repo_unchanged(repo: Path, tmp_path: Path) -> None:
    other = tmp_path / "elsewhere"
    other.mkdir()
    assert not _is_denied("python3 hooks/x.py", other)
    assert not _is_denied(f"python3 {other}/hooks/x.py", repo)
    assert _is_denied(f"python3 {other}/a.py hooks/y", repo)


def test_script_operand_index() -> None:
    f = agent_gate._script_operand_index
    assert f("python3", ["-W", "ignore", "a.py", "b"], "python3") == 2
    assert f("python3.11", ["a.py"], "/usr/bin/python3.11") == 0
    assert f("python3", ["a.py"], "/tmp/python3") is None
    assert f("python3", ["a.py"]) is None
    assert f("python3", ["-c", "x"], "python3") is None
    assert f("python3", [], "python3") is None
    assert f("cat", ["a"], "cat") is None
