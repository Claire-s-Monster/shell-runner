"""Pytest configuration and shared fixtures for shell-runner tests."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest

# shell_runner.server opens SHELL_RUNNER_DB (default: the live telemetry database) at
# import time, which also runs its schema migrations. Point it at a throwaway file so a
# test run never migrates or writes the developer's real database. Unconditional: a value
# exported by the developer's shell (possibly the live DB) must never be inherited. This
# runs before any shell_runner import; subprocesses get it through os.environ.
os.environ["SHELL_RUNNER_DB"] = str(
    Path(tempfile.mkdtemp(prefix="shell-runner-tests-")) / "import.sqlite3"
)

_LIVE_DB_DIR = (Path.home() / ".local/share/shell-runner").resolve()


def _under_live_dir(path: str | Path) -> bool:
    return Path(path).expanduser().resolve().is_relative_to(_LIVE_DB_DIR)


@pytest.fixture(autouse=True, scope="session")
def _never_the_live_db() -> None:
    """Fail the run if the effective DB path is the live one (~/.local/share/shell-runner)."""
    assert not _under_live_dir(os.environ["SHELL_RUNNER_DB"]), os.environ["SHELL_RUNNER_DB"]
    server = sys.modules.get("shell_runner.server")  # imported during collection, if at all
    if server is not None:
        assert not _under_live_dir(server._db_path), server._db_path


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "systemd: needs a real systemd user manager (skipped by default; "
        "pixi run -e dev pytest tests/integration/test_unit_systemd_smoke.py -m systemd)",
    )


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Skip systemd-marked tests unless explicitly selected with -m."""
    if "systemd" in (config.option.markexpr or ""):
        return
    skip = pytest.mark.skip(reason="systemd tests need -m systemd")
    for item in items:
        if "systemd" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(autouse=True)
def _isolated_rules_config(tmp_path_factory: pytest.TempPathFactory, monkeypatch):
    """Point the rules config dir at an empty tmp dir so a developer's real
    ~/.config/shell-runner rules never leak into tests."""
    monkeypatch.setenv("SHELL_RUNNER_CONFIG_DIR", str(tmp_path_factory.mktemp("rules-config")))


@pytest.fixture(autouse=True)
def _trusted_spawn_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """Give every test a PATH of trusted dirs only (the interpreter's env bin + the system
    bin dirs), so approve_script is not refused because of whatever the developer's shell
    or CI puts on PATH (issue #157). Tests that need another PATH set it themselves."""
    from shell_runner import executor

    dirs = [*executor.server_env_bin_dirs(), "/usr/local/bin", "/usr/bin", "/bin"]
    monkeypatch.setenv("PATH", ":".join(dict.fromkeys(dirs)))


@pytest.fixture(autouse=True)
def _close_write_conns():
    """Close shared Persistence write connections so tmp dbs don't leak handles."""
    yield
    from shell_runner.persistence import _close_all_write_conns

    _close_all_write_conns()


@pytest.fixture
def fresh_db(tmp_path: Path) -> Path:
    """Return a path to a fresh (empty) SQLite database file."""
    return tmp_path / "test.sqlite3"
