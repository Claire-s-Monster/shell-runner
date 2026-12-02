"""approve_script must refuse interpreter invocations that load user start-up files.

PR #154 internal review, finding 1: after `zsh ./b.sh`, `bash -l ./b.sh`, `fish ./x.fish` or
`python3 ./x.py` is approved, the agent could edit ~/.zshenv, ~/.bashrc, fish config or the
user site (usercustomize.py / .pth) and that code would run under the approval. Such commands
are never script-approvable (fail closed).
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
    for name in ("b.sh", "x.fish", "x.py"):
        (tmp_path / name).write_text("echo hi\n")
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
        "sh ./b.sh",
        "bash -e ./b.sh",
        "bash -eu -o pipefail ./b.sh",
        "bash --norc --noprofile ./b.sh",
        "python3 -I ./x.py",
        "python3 -Es ./x.py",
        "python3 -E -s ./x.py",
        "python3 -I -W ignore ./x.py",
    ],
)
def test_isolated_invocations_stay_approvable(command: str, cwd: Path) -> None:
    assert approvable(command, cwd), command


@pytest.mark.parametrize(
    "command",
    [
        "zsh ./b.sh",
        "zsh -f ./b.sh",
        "fish ./x.fish",
        "fish --no-config ./x.fish",
        "csh ./b.sh",
        "tcsh ./b.sh",
        "bash -l ./b.sh",
        "bash -i ./b.sh",
        "bash -il ./b.sh",
        "bash -el ./b.sh",
        "bash --login ./b.sh",
        "bash --interactive ./b.sh",
        "bash --rcfile ./b.sh ./b.sh",
        "bash --init-file ./b.sh ./b.sh",
        "bash --rcfile=./b.sh ./b.sh",
        "bash --lo ./b.sh",
        "sh -l ./b.sh",
        "sh -i ./b.sh",
        "dash -l ./b.sh",
        "nohup zsh ./b.sh",
        "timeout 5 bash -l ./b.sh",
        "python3 ./x.py",
        "python ./x.py",
        "python3 -E ./x.py",
        "python3 -s ./x.py",
        "python3 -B ./x.py",
        "python3 -W ignore ./x.py",
    ],
)
def test_startup_file_loading_invocations_are_refused(command: str, cwd: Path) -> None:
    assert not approvable(command, cwd), command


def test_the_reason_names_the_start_up_files(cwd: Path) -> None:
    reason = script_pin.env_altering_reason("zsh ./b.sh")
    assert reason is not None
    assert "start-up" in reason
    reason = script_pin.env_altering_reason("python3 ./x.py")
    assert reason is not None
    assert "-I" in reason
