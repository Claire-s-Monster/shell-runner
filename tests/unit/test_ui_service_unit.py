"""Static checks of the web UI's systemd user unit example."""

from __future__ import annotations

import configparser
from pathlib import Path

UNIT_FILE = Path(__file__).resolve().parents[2] / "scripts" / "shell-runner-ui.service.example"


def _unit() -> configparser.ConfigParser:
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str  # type: ignore[assignment,method-assign]  # keep CamelCase keys
    parser.read_string(UNIT_FILE.read_text())
    return parser


def _execstart() -> list[str]:
    return _unit()["Service"]["ExecStart"].split()


def test_execstart_is_a_direct_ui_env_python_running_streamlit() -> None:
    tokens = _execstart()
    assert tokens[0].endswith("/.pixi/envs/ui/bin/python")
    assert tokens[1:5] == ["-m", "streamlit", "run", "ui/app.py"]
    assert tokens[tokens.index("--server.address") + 1] == "127.0.0.1"
    assert tokens[tokens.index("--server.port") + 1] == "8511"


def test_execstart_has_no_pixi_wrapper() -> None:
    value = _unit()["Service"]["ExecStart"]
    tokens = value.split()
    assert not any(t == "pixi" or t.endswith("/pixi") for t in tokens)
    assert "pixi run" not in value


def test_decide_socket_environment() -> None:
    lines = UNIT_FILE.read_text().splitlines()
    assert "Environment=SHELL_RUNNER_DECIDE_SOCKET=%t/shell-runner/decide.sock" in lines


def test_ordered_after_and_wants_the_server() -> None:
    unit = _unit()["Unit"]
    assert unit["After"] == "shell-runner.service"
    assert unit["Wants"] == "shell-runner.service"


def test_no_runtime_directory_anywhere() -> None:
    assert not [
        line for line in UNIT_FILE.read_text().splitlines() if line.startswith("RuntimeDirectory")
    ]
    assert "RuntimeDirectory" not in _unit()["Service"]


def test_unit_name_is_in_the_peer_auth_allowlist() -> None:
    from shell_runner import peer_auth

    assert peer_auth.DEFAULT_UNITS["shell-runner-ui.service"] == "ui"


def test_start_limits_are_in_the_unit_section() -> None:
    unit = _unit()
    assert unit["Unit"]["StartLimitIntervalSec"] == "300"
    assert unit["Unit"]["StartLimitBurst"] == "10"
    assert "StartLimitIntervalSec" not in unit["Service"]
    assert "StartLimitBurst" not in unit["Service"]


def test_header_documents_install_steps() -> None:
    text = UNIT_FILE.read_text()
    assert "systemctl --user enable --now shell-runner-ui" in text
    assert "journalctl --user -u shell-runner-ui -f" in text
    assert "pixi install -e ui" in text
