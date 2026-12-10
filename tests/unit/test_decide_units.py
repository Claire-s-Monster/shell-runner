"""Static checks: the systemd units carry the human-only decision socket (#183)."""

from __future__ import annotations

from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
SOCKET_ENV = "Environment=SHELL_RUNNER_DECIDE_SOCKET=%t/shell-runner/decide.sock"


def _lines(name: str) -> list[str]:
    return [line.strip() for line in (SCRIPTS / name).read_text().splitlines()]


@pytest.mark.parametrize("name", ["shell-runner.service", "shell-runner.service.example"])
def test_server_units_own_a_private_runtime_dir(name: str) -> None:
    lines = _lines(name)
    assert "RuntimeDirectory=shell-runner" in lines
    assert "RuntimeDirectoryMode=0700" in lines
    assert SOCKET_ENV in lines


def test_banner_unit_uses_the_same_socket_and_starts_after_the_server() -> None:
    lines = _lines("shell-runner-banner.service.example")
    assert SOCKET_ENV in lines
    after = next(line for line in lines if line.startswith("After="))
    assert "shell-runner.service" in after.split("=", 1)[1].split()


def test_banner_unit_runs_python_as_the_main_process() -> None:
    """The server accepts only the unit's MainPID: no wrapper may sit in front of python."""
    lines = _lines("shell-runner-banner.service.example")
    assert "ExecStart=/usr/bin/python3 -m shell_runner.banner_ui" in lines


def test_banner_unit_no_longer_claims_a_self_asserted_approver() -> None:
    text = (SCRIPTS / "shell-runner-banner.service.example").read_text()
    assert "Self-asserted" not in text
    assert "issue #29" not in text
