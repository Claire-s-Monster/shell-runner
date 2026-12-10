"""Issue #123: string-evaluated imports in inline Python must not escape script pinning.

`exec`/`eval`/`compile`/`__import__`/`importlib.import_module` can load a local module the
AST import scan never sees. Fail closed: such code is non-durable (one-time approval only,
never reusable), not unpinnable. A literal-string `__import__("m")` / `import_module("m")`
resolves like a normal import.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from shell_runner import script_pin
from shell_runner.classifier import classify

AGENT = "focused-code-modifier"


@pytest.fixture(autouse=True)
def _no_tool_dirs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "")


@pytest.fixture
def cwd(tmp_path: Path) -> Path:
    (tmp_path / "foo.py").write_text("v = 1\n")
    return tmp_path


NON_DURABLE = [
    "python -c 'exec(\"import foo\")'",
    'python -c \'eval("__import__(\\"foo\\")")\'',
    'python -c \'compile("import foo", "s", "exec")\'',
    "python -c 'x = \"foo\"; __import__(x)'",
    'python -c \'import importlib; importlib.import_module("fo" + "o")\'',
    "python -c 'import importlib; n = \"foo\"; importlib.import_module(n)'",
    "python -c 'from importlib import import_module; import_module(input())'",
    "python -c 'from importlib import import_module as im; im(\"foo\")'",
    "python -c 'f = exec; f(\"import foo\")'",
    "python -c 'import builtins; builtins.exec(\"import foo\")'",
    'python -c \'import builtins; builtins.compile("import foo", "s", "exec")\'',
    'python -c \'__import__("foo", fromlist=["x"])\'',
    'python -c \'import importlib; importlib.import_module(".foo", "pkg")\'',
]


@pytest.mark.parametrize("command", NON_DURABLE)
def test_string_evaluated_import_is_non_durable_not_unpinnable(command: str, cwd: Path) -> None:
    plan = script_pin.analyze(command, str(cwd))
    assert plan.unpinnable is False, command  # approve_once stays possible
    assert plan.non_durable, command
    assert "inline python" in plan.non_durable[0]
    cls = classify(command, str(cwd), AGENT)
    assert cls.non_promotable is True, command
    assert cls.non_durable_reason is not None, command


@pytest.mark.parametrize(
    ("command", "control"),
    [
        ("python -c '__import__(\"foo\")'", "python -c 'import foo'"),
        (
            "python -c 'import importlib; importlib.import_module(\"foo\")'",
            "python -c 'import foo'",
        ),
        ("python -c 'from importlib import import_module; import_module(\"foo\")'", None),
    ],
)
def test_literal_string_import_resolves_like_an_import(
    command: str, control: str | None, cwd: Path
) -> None:
    plan = script_pin.analyze(command, str(cwd))
    assert plan.unpinnable is False, command
    assert plan.non_durable == [], command
    assert any(r.operand == "foo.py" and r.script for r in plan.refs), plan.refs
    if control is not None:
        base = script_pin.analyze(control, str(cwd))
        assert {r.operand for r in base.refs} <= {r.operand for r in plan.refs}


@pytest.mark.parametrize(
    "command",
    [
        "python -c 'import re; re.compile(\"a+\")'",
        "python -c 'print(1)'",
        "python -c 'import foo'",
    ],
)
def test_ordinary_inline_python_stays_durable(command: str, cwd: Path) -> None:
    plan = script_pin.analyze(command, str(cwd))
    assert plan.unpinnable is False, command
    assert plan.non_durable == [], command


def test_unparseable_code_that_names_exec_is_non_durable(cwd: Path) -> None:
    plan = script_pin.analyze("python -c 'exec(\"import foo\"'", str(cwd))
    assert plan.non_durable
