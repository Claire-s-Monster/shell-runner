"""Static checks of the banner's systemd user unit example."""

from __future__ import annotations

import configparser
import importlib
from pathlib import Path

import pytest

UNIT_FILE = Path(__file__).resolve().parents[2] / "scripts" / "shell-runner-banner.service.example"


def _unit() -> configparser.ConfigParser:
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str  # type: ignore[assignment,method-assign]  # keep CamelCase keys
    parser.read_string(UNIT_FILE.read_text())
    return parser


def test_execstart_runs_the_banner_with_system_python() -> None:
    assert _unit()["Service"]["ExecStart"] == "/usr/bin/python3 -m shell_runner.banner_ui"


@pytest.mark.parametrize("word", ["notify-send", "pixi"])
def test_no_notify_send_or_pixi_wording_anywhere(word: str) -> None:
    assert word not in UNIT_FILE.read_text().lower()


def test_description() -> None:
    assert (
        _unit()["Unit"]["Description"]
        == "shell-runner desktop approval banner for pending approval prompts"
    )


def test_start_limits_are_in_the_unit_section() -> None:
    unit = _unit()
    assert unit["Unit"]["StartLimitIntervalSec"] == "300"
    assert unit["Unit"]["StartLimitBurst"] == "10"
    assert "StartLimitIntervalSec" not in unit["Service"]
    assert "StartLimitBurst" not in unit["Service"]


def test_restart_policy_is_in_the_service_section() -> None:
    service = _unit()["Service"]
    assert service["Restart"] == "on-failure"
    assert service["RestartSec"] == "10"
    assert service["RestartPreventExitStatus"] == "2"


def test_bound_to_the_graphical_session() -> None:
    unit = _unit()
    assert unit["Unit"]["PartOf"] == "graphical-session.target"
    assert unit["Unit"]["After"] == "graphical-session.target shell-runner.service"
    assert unit["Install"]["WantedBy"] == "graphical-session.target"


def test_paths_are_absolute_with_percent_h() -> None:
    service = _unit()["Service"]
    assert service["WorkingDirectory"] == "%h/ClaudeCode/Servers/shell-runner/development"
    environment = [
        line.removeprefix("Environment=")
        for line in UNIT_FILE.read_text().splitlines()
        if line.startswith("Environment=")
    ]
    assert environment == [
        "PYTHONPATH=%h/ClaudeCode/Servers/shell-runner/development/src",
        "SHELL_RUNNER_DECIDE_SOCKET=%t/shell-runner/decide.sock",
    ]


def test_execstart_module_and_documented_flags_match_banner_ui(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # tests/conftest.py turns the decision socket off; the unit sets it (#183)
    monkeypatch.setenv("SHELL_RUNNER_DECIDE_SOCKET", "/run/user/1/shell-runner/decide.sock")
    tokens = _unit()["Service"]["ExecStart"].split()
    module_name = tokens[tokens.index("-m") + 1]
    assert module_name == "shell_runner.banner_ui"
    module = importlib.import_module(module_name)  # plain import must not need gi
    assert callable(module.main)
    for flag, value in (
        ("--url", "http://127.0.0.1:4111/pending"),
        ("--ui-url", "http://127.0.0.1:4111/"),
        ("--interval", "5"),
    ):
        assert flag in UNIT_FILE.read_text()
        module.parse_args([flag, value])  # raises SystemExit on an unknown flag or bad value


def test_install_note_and_troubleshooting_are_documented() -> None:
    text = UNIT_FILE.read_text()
    assert "sudo apt install python3-gi gir1.2-gtk-3.0" in text
    assert "X11" in text
    assert "xdg-open" in text
    assert "can approve" in text
    assert "systemctl --user is-active graphical-session.target" in text
    assert "WantedBy=default.target" in text
    assert "import-environment DISPLAY" in text
    assert "StartLimitIntervalSec=0" in text
    assert "journalctl --user -u shell-runner-banner -f" in text
