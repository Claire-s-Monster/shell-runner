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

# The server's lifespan binds the human-only decision socket (#183). A test run must never
# bind (or fight the live server over) the real one: tests that need it set their own path.
os.environ["SHELL_RUNNER_DECIDE_SOCKET"] = "off"

# The approver id the _human_peer fixture reports for every decision (#183).
TEST_APPROVER = "banner"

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
    config.addinivalue_line(
        "markers",
        "job_scope: the test controls SHELL_RUNNER_JOB_SCOPE itself (#270)",
    )
    config.addinivalue_line(
        "markers",
        "real_peer_auth: use the real peer_auth.human_approver instead of the test seam (#183)",
    )
    config.addinivalue_line(
        "markers",
        "real_wait_secret: keep the production wait_secret check for every prompt row (#183)",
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
def _isolated_agent_gate(tmp_path_factory: pytest.TempPathFactory, monkeypatch):
    """Point the agent gate dir at an empty tmp dir so a developer's real
    ~/.config/agent-gate policy never leaks into tests. Likewise the gate reads the user's
    git config (push.default, aliases, ...): give it an empty global config file."""
    monkeypatch.setenv("MCP_GIT_AGENT_GATE_DIR", str(tmp_path_factory.mktemp("agent-gate")))
    gitconfig = tmp_path_factory.mktemp("gitconfig") / "config"
    gitconfig.write_text("")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(gitconfig))


@pytest.fixture(autouse=True)
def _job_scope_off(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch):
    """Keep the suite independent of the host: no job spawns a systemd scope (#270).
    Tests marked ``job_scope`` manage SHELL_RUNNER_JOB_SCOPE and the cache themselves."""
    from shell_runner import job_scope

    if not request.node.get_closest_marker("job_scope"):
        monkeypatch.setenv("SHELL_RUNNER_JOB_SCOPE", "0")
    job_scope.reset_for_tests()
    yield
    job_scope.reset_for_tests()


@pytest.fixture(autouse=True)
def _trusted_spawn_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """Give every test a PATH of trusted dirs only (the interpreter's env bin + the system
    bin dirs), so approve_script is not refused because of whatever the developer's shell
    or CI puts on PATH (issue #157). Tests that need another PATH set it themselves."""
    from shell_runner import executor

    dirs = [*executor.server_env_bin_dirs(), "/usr/local/bin", "/usr/bin", "/bin"]
    monkeypatch.setenv("PATH", ":".join(dict.fromkeys(dirs)))


@pytest.fixture(autouse=True)
def _human_peer(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """The ONE test seam for human decisions (#183).

    Decisions and revokes are accepted only from an authenticated human peer on the decision
    socket. TestClient/ASGITransport requests carry no peer, so every test that approves as
    setup gets peer_auth.human_approver patched to return TEST_APPROVER ("banner"). Tests
    marked ``real_peer_auth`` keep the real check. Indirect-parametrize this fixture
    (``@pytest.mark.parametrize("_human_peer", ["ui"], indirect=True)``) for another id.
    Production has no equivalent switch (tests/unit/test_human_only_guard.py).
    """
    if request.node.get_closest_marker("real_peer_auth"):
        return
    from shell_runner import peer_auth

    approver = getattr(request, "param", TEST_APPROVER)
    monkeypatch.setattr(peer_auth, "human_approver", lambda _scope: approver)


@pytest.fixture(autouse=True)
def _wait_secret_seam(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """The test seam for the per-prompt capability (#183).

    The token flows of existing tests predate it: a test that supplies NO wait_secret passes
    the check. A test that supplies one is checked for real. Tests marked
    ``real_wait_secret`` keep the production check unconditionally
    (tests/integration/test_wait_secret.py). Production has no such switch.
    """
    if request.node.get_closest_marker("real_wait_secret"):
        return
    from shell_runner.persistence import Persistence

    real = Persistence._secret_ok

    def check(stored_sha: str | None, secret: str | None) -> bool:
        return True if secret is None else real(stored_sha, secret)

    monkeypatch.setattr(Persistence, "_secret_ok", staticmethod(check))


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
