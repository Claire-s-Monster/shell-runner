"""Decision socket path resolution (#183)."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from shell_runner import decide_path


def test_explicit_env_wins() -> None:
    env = {"SHELL_RUNNER_DECIDE_SOCKET": "/x/d.sock", "XDG_RUNTIME_DIR": "/run/user/7"}
    assert decide_path.socket_path(env) == Path("/x/d.sock")


def test_off_disables() -> None:
    assert decide_path.socket_path({"SHELL_RUNNER_DECIDE_SOCKET": "off"}) is None


def test_xdg_runtime_dir_default() -> None:
    assert decide_path.socket_path({"XDG_RUNTIME_DIR": "/run/user/7"}) == Path(
        "/run/user/7/shell-runner/decide.sock"
    )


def test_uid_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(decide_path.os, "getuid", lambda: 42)
    assert decide_path.socket_path({}) == Path("/run/user/42/shell-runner/decide.sock")


def test_blank_env_falls_back_to_default() -> None:
    env = {"SHELL_RUNNER_DECIDE_SOCKET": "  ", "XDG_RUNTIME_DIR": "/run/user/7"}
    assert decide_path.socket_path(env) == Path("/run/user/7/shell-runner/decide.sock")


@pytest.mark.parametrize("raw", ["rel.sock", "./d.sock", "~/d.sock"])
def test_relative_env_is_rejected(raw: str) -> None:
    with pytest.raises(ValueError, match="absolute"):
        decide_path.socket_path({"SHELL_RUNNER_DECIDE_SOCKET": raw})


def test_relative_xdg_runtime_dir_is_rejected() -> None:
    with pytest.raises(ValueError, match="absolute"):
        decide_path.socket_path({"XDG_RUNTIME_DIR": "run"})


def test_module_is_stdlib_only() -> None:
    """The banner runs on the system python: decide_path may import the stdlib only."""
    tree = ast.parse(Path(decide_path.__file__).read_text())
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            roots.add((node.module or "").split(".")[0])
    assert roots <= {"__future__", "os", "pathlib", "collections"}, roots
