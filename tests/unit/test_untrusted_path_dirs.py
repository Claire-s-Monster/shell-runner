"""Issue #157: approve_script is refused while the spawn PATH holds an untrusted dir.

Trusted: system bin dirs, configured extra dirs, the server's own env bin and the DB list
(compared by realpath). The DB list is read through an injected provider on every check and
fails closed.
"""

from __future__ import annotations

import os
import sqlite3
import sys
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest

from shell_runner import executor, script_pin
from shell_runner.persistence import Persistence

PREFIX = script_pin.UNTRUSTED_PATH_REASON_PREFIX
COMMAND = "bash ./x.sh"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "")
    previous = executor._extra_dir_provider
    executor.set_extra_dir_provider(None)
    yield
    executor.set_extra_dir_provider(previous)


@pytest.fixture
def helpers(tmp_path: Path) -> Path:
    """A dir outside every trusted set, holding an executable `helper`."""
    directory = tmp_path / "helpers"
    directory.mkdir()
    tool = directory / "helper"
    tool.write_text("#!/bin/sh\necho helper\n")
    tool.chmod(0o755)
    return directory


def _path(monkeypatch: pytest.MonkeyPatch, *dirs: str | Path) -> None:
    monkeypatch.setenv("PATH", ":".join(["/usr/bin", "/bin", *map(str, dirs)]))


def test_untrusted_dir_refuses_with_the_reason(
    monkeypatch: pytest.MonkeyPatch, helpers: Path
) -> None:
    _path(monkeypatch, helpers)
    reason = script_pin.env_altering_reason(COMMAND)
    assert reason == f"{PREFIX}: {helpers}"
    assert executor.untrusted_path_dirs() == [str(helpers)]


def test_untrusted_dirs_are_listed_in_order_without_duplicates(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    _path(monkeypatch, b, a, b)
    assert executor.untrusted_path_dirs() == [str(b), str(a)]
    assert script_pin.env_altering_reason(COMMAND) == f"{PREFIX}: {b}, {a}"


def test_relative_entries_keep_their_own_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    _path(monkeypatch, "relative/bin")
    assert script_pin.env_altering_reason(COMMAND) == "the spawn PATH has a relative or empty entry"
    assert executor.untrusted_path_dirs() == []


def test_system_configured_and_env_bin_dirs_are_trusted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    configured = tmp_path / "configured"
    configured.mkdir()
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", str(configured))
    _path(monkeypatch, configured, *executor.server_env_bin_dirs(), "/usr/local/bin", "/sbin")
    assert script_pin.env_altering_reason(COMMAND) is None


def test_a_symlink_to_a_trusted_dir_is_trusted_only_if_the_server_cannot_repoint_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    link = tmp_path / "usr-bin-link"
    link.symlink_to("/usr/bin")
    _path(monkeypatch, link)
    # the link lives in a dir the server uid can write: it could be repointed
    assert executor.untrusted_path_dirs() == [str(link)]
    monkeypatch.setattr(executor, "_writable_by_server", lambda _p: False)
    assert script_pin.env_altering_reason(COMMAND) is None


def _root_owned(monkeypatch: pytest.MonkeyPatch, owned: set[str], **bad: SimpleNamespace) -> None:
    def fake(path: str) -> SimpleNamespace:
        if path in bad:
            return bad[path]
        if path in owned:
            return SimpleNamespace(st_uid=0, st_mode=0o40755)
        raise FileNotFoundError(path)

    monkeypatch.setattr(executor, "_stat_path", fake)


def test_a_root_owned_chain_is_trusted_like_usr_games(monkeypatch: pytest.MonkeyPatch) -> None:
    _path(monkeypatch, "/opt/games")
    _root_owned(monkeypatch, {"/opt/games", "/opt", "/"})
    assert script_pin.env_altering_reason(COMMAND) is None


@pytest.mark.parametrize(
    "bad",
    [
        {"/opt": SimpleNamespace(st_uid=0, st_mode=0o40775)},  # group-writable parent
        {"/opt/games": SimpleNamespace(st_uid=0, st_mode=0o40757)},  # world-writable
        {"/opt/games": SimpleNamespace(st_uid=1000, st_mode=0o40755)},  # not root's
        {"/": SimpleNamespace(st_uid=1000, st_mode=0o40755)},
    ],
)
def test_a_chain_that_is_not_entirely_root_owned_and_closed_is_untrusted(
    monkeypatch: pytest.MonkeyPatch, bad: dict[str, SimpleNamespace]
) -> None:
    _path(monkeypatch, "/opt/games")
    _root_owned(monkeypatch, {"/opt/games", "/opt", "/"}, **bad)
    assert executor.untrusted_path_dirs() == ["/opt/games"]


def test_a_configured_dir_is_trusted_even_when_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    missing, other = tmp_path / "missing-tools", tmp_path / "missing-other"
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", str(missing))
    _path(monkeypatch, missing)
    assert script_pin.env_altering_reason(COMMAND) is None
    _path(monkeypatch, missing, other)
    assert executor.untrusted_path_dirs() == [str(other)]  # other missing dirs stay untrusted


def test_the_default_extra_dirs_are_trusted_even_when_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("SHELL_RUNNER_EXTRA_PATH")
    monkeypatch.setenv("HOME", str(tmp_path))  # none of ~/.pixi/bin etc. exists here
    _path(monkeypatch, tmp_path / ".pixi/bin", tmp_path / ".local/bin", tmp_path / ".cargo/bin")
    assert script_pin.env_altering_reason(COMMAND) is None


def test_server_env_bin_dirs_come_from_the_running_interpreter() -> None:
    dirs = executor.server_env_bin_dirs()
    assert os.path.dirname(os.path.realpath(sys.executable)) in dirs
    assert os.path.realpath(os.path.join(sys.prefix, "bin")) in dirs
    assert len(dirs) == len(set(dirs))


def test_a_db_trusted_dir_is_accepted_and_its_helper_pinned(
    monkeypatch: pytest.MonkeyPatch, helpers: Path
) -> None:
    _path(monkeypatch, helpers)
    tool = str(helpers / "helper")
    assert script_pin.resolve_head("helper") is None  # not trusted: never pinned
    executor.set_extra_dir_provider(lambda: [str(helpers)])
    assert script_pin.env_altering_reason(COMMAND) is None
    assert script_pin.resolve_head("helper") == tool
    pin = script_pin.approval_pin("helper", str(helpers.parent))
    assert pin is not None
    assert list(pin.paths) == [os.path.realpath(tool)]


def test_a_provider_failure_fails_closed(monkeypatch: pytest.MonkeyPatch, helpers: Path) -> None:
    _path(monkeypatch, helpers)

    def broken() -> list[str]:
        raise RuntimeError("db unavailable")

    executor.set_extra_dir_provider(broken)
    reason = script_pin.env_altering_reason(COMMAND)
    assert reason is not None
    assert reason.startswith(PREFIX)
    assert script_pin.resolve_head("helper") is None


def test_revoking_a_db_dir_brings_the_refusal_back(
    monkeypatch: pytest.MonkeyPatch, helpers: Path, tmp_path: Path
) -> None:
    db = Persistence(db_path=tmp_path / "t.sqlite3")
    executor.set_extra_dir_provider(db.active_extra_path_dirs)
    _path(monkeypatch, helpers)
    assert script_pin.env_altering_reason(COMMAND) is not None
    row, _ = db.add_extra_path_dir(os.path.realpath(helpers), added_by="primary")
    assert script_pin.env_altering_reason(COMMAND) is None
    db.revoke_extra_path_dir(row["id"], revoked_by="primary")
    assert str(helpers) in (script_pin.env_altering_reason(COMMAND) or "")


# --- persistence ---------------------------------------------------------------------------


@pytest.fixture
def db(tmp_path: Path) -> Persistence:
    return Persistence(db_path=tmp_path / "p.sqlite3")


def test_add_list_and_revoke(db: Persistence) -> None:
    row, created = db.add_extra_path_dir(
        "/opt/tools", added_by="primary", reason="why", source_prompt_id="p1"
    )
    assert created
    assert (row["path"], row["added_by"], row["reason"], row["source_prompt_id"]) == (
        "/opt/tools",
        "primary",
        "why",
        "p1",
    )
    assert db.active_extra_path_dirs() == ["/opt/tools"]
    revoked = db.revoke_extra_path_dir(row["id"], revoked_by="primary-2", reason="gone")
    assert revoked is not None
    assert (revoked["revoked_by"], revoked["revoke_reason"]) == ("primary-2", "gone")
    assert db.active_extra_path_dirs() == []
    assert db.list_extra_path_dirs() == []
    assert [r["id"] for r in db.list_extra_path_dirs(active_only=False)] == [row["id"]]
    assert db.revoke_extra_path_dir(row["id"], revoked_by="primary") is None
    assert db.revoke_extra_path_dir(999, revoked_by="primary") is None


def test_add_is_idempotent_for_an_active_path(db: Persistence) -> None:
    first, created_first = db.add_extra_path_dir("/opt/tools", added_by="primary")
    second, created_second = db.add_extra_path_dir("/opt/tools", added_by="other")
    assert (created_first, created_second) == (True, False)
    assert second["id"] == first["id"]
    assert len(db.list_extra_path_dirs()) == 1
    db.revoke_extra_path_dir(first["id"], revoked_by="primary")
    again, created_again = db.add_extra_path_dir("/opt/tools", added_by="primary")
    assert created_again
    assert again["id"] != first["id"]


def test_revoke_bumps_the_rule_epoch_and_a_failed_revoke_does_not(db: Persistence) -> None:
    row, _ = db.add_extra_path_dir("/opt/tools", added_by="primary")
    before = db.rule_epoch()
    assert db.revoke_extra_path_dir(row["id"], revoked_by="primary") is not None
    assert db.rule_epoch() == before + 1
    assert db.revoke_extra_path_dir(row["id"], revoked_by="primary") is None
    assert db.rule_epoch() == before + 1


def test_the_table_and_column_are_created_on_an_old_database(tmp_path: Path) -> None:
    path = tmp_path / "old.sqlite3"
    first = Persistence(db_path=path)
    first.close()
    with sqlite3.connect(path) as conn:
        conn.execute("DROP TABLE extra_path_dirs")
        conn.execute("ALTER TABLE pending_prompts DROP COLUMN untrusted_path_dirs")
    conn.close()
    upgraded = Persistence(db_path=path)
    assert upgraded.list_extra_path_dirs() == []
    prompt_id = upgraded.create_pending_prompt(
        agent_id="a",
        cwd="/",
        raw_cmd="x",
        normalized_template="x",
        command_tier=3,
        matched_rule_category=None,
        decision_path=[],
        untrusted_path_dirs=["/opt/bin"],
    )
    stored = upgraded.get_pending_prompt(prompt_id)
    assert stored is not None
    assert stored["untrusted_path_dirs"] == '["/opt/bin"]'


def test_set_prompt_path_state_only_touches_an_undecided_prompt(db: Persistence) -> None:
    prompt_id = db.create_pending_prompt(
        agent_id="a",
        cwd="/",
        raw_cmd="x",
        normalized_template="x",
        command_tier=3,
        matched_rule_category=None,
        decision_path=[],
        untrusted_path_dirs=["/opt/bin"],
    )
    assert db.set_prompt_path_state(prompt_id, untrusted_path_dirs=None, script_approval_sha256="s")
    row = db.get_pending_prompt(prompt_id)
    assert row is not None
    assert (row["untrusted_path_dirs"], row["script_approval_sha256"]) == (None, "s")
    db.approve_prompt(prompt_id=prompt_id, decision="deny", approver_agent_id="primary")
    assert not db.set_prompt_path_state(
        prompt_id, untrusted_path_dirs=["/x"], script_approval_sha256=None
    )
