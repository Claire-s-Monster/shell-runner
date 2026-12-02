"""approve_script: `cd` with `..` can name a different file than the pin hashed.

PR #154 internal review, finding 4: with cwd /p and /p/l -> /q/r, `cd l/../sub && ./a.sh` runs
/p/sub/a.sh under bash's logical `cd -L`, but the pin hashes realpath /q/sub/a.sh. A cd target
with a `..` component (or any cd option) makes the base unknown: the script path is unpinnable.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from shell_runner import script_pin


@pytest.fixture(autouse=True)
def _no_tool_dirs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "")


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """cwd/p/l -> cwd/q/r, with a different a.sh under p/sub and q/sub."""
    root = tmp_path / "p"
    (root / "sub").mkdir(parents=True)
    (tmp_path / "q" / "r").mkdir(parents=True)
    (tmp_path / "q" / "sub").mkdir()
    (root / "l").symlink_to(tmp_path / "q" / "r")
    (root / "sub" / "a.sh").write_text("echo logical\n")
    (tmp_path / "q" / "sub" / "a.sh").write_text("echo physical\n")
    (tmp_path / "q" / "r" / "a.sh").write_text("echo via link\n")
    (root / "a.sh").write_text("echo plain\n")
    (root / "real").mkdir()
    (root / "real" / "a.sh").write_text("echo real\n")
    return root


def approvable(command: str, cwd: Path) -> bool:
    if script_pin.env_altering_reason(command) is not None:
        return False
    plan = script_pin.analyze(command, str(cwd), resolve_heads=True)
    if plan.unpinnable or plan.non_durable:
        return False
    return script_pin.approval_pin_usable(script_pin.approval_pin(command, str(cwd)))


def test_dotdot_through_a_symlink_is_not_pinnable(tree: Path) -> None:
    command = "cd l/../sub && ./a.sh"
    plan = script_pin.analyze(command, str(tree), resolve_heads=True)
    assert plan.unpinnable
    pin = script_pin.approval_pin(command, str(tree))
    assert pin is not None
    assert not script_pin.approval_pin_usable(pin)
    assert not approvable(command, tree)


@pytest.mark.parametrize(
    "command",
    [
        "cd l/../sub && bash ./a.sh",
        "cd l && cd ../sub && ./a.sh",
        "cd sub/.. && ./a.sh",
        "cd .. && ./a.sh",
        "cd ./real/.. && ./a.sh",
        "cd -P l/../sub && ./a.sh",
        "cd -L l/../sub && ./a.sh",
        "cd -P real && ./a.sh",
        "cd -L real && ./a.sh",
        "pushd l/../sub && ./a.sh",
    ],
)
def test_dotdot_and_cd_options_make_relative_scripts_unpinnable(command: str, tree: Path) -> None:
    assert not approvable(command, tree), command


@pytest.mark.parametrize(
    "command",
    [
        "cd sub && ./a.sh",
        "cd real && bash ./a.sh",
        "cd l && ./a.sh",
        "cd ./sub && ./a.sh",
        "./a.sh",
    ],
)
def test_plain_cd_stays_approvable(command: str, tree: Path) -> None:
    assert approvable(command, tree), command


def test_an_absolute_script_after_cd_dotdot_is_still_pinnable(tree: Path) -> None:
    script = tree / "sub" / "a.sh"
    assert approvable(f"cd l/../sub && {script}", tree)
