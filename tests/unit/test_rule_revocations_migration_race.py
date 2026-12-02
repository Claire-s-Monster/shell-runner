"""Atomicity and race-safety of the rule_revocations rebuild (issue #154, Copilot review)."""

from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest

from shell_runner.persistence import Persistence

_OLD_TABLE = """
CREATE TABLE rule_revocations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    revoked_at TEXT NOT NULL,
    prompt_id TEXT NOT NULL,
    approver_agent_id TEXT,
    rule_kind TEXT NOT NULL CHECK(rule_kind IN ('template','template_global','verb')),
    rule_id INTEGER NOT NULL,
    rule_text TEXT NOT NULL,
    rule_agent_id TEXT,
    cwd_prefix TEXT,
    reason TEXT,
    {extra}
)
"""
_FULL_EXTRA = (
    "cause TEXT NOT NULL CHECK(cause IN ('deny','approve_once','approve_template',"
    "'approve_template_global','approve_verb','replaced')), rule_prompt_id TEXT"
)
_INSERT_OLD = (
    "INSERT INTO rule_revocations (revoked_at, prompt_id, rule_kind, rule_id, rule_text, cause) "
    "VALUES ('then', ?, 'verb', 7, 'make', 'deny')"
)


def _connect(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path, isolation_level=None, timeout=20, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _make_old_db(path: Path, rows: int = 3, extra: str = _FULL_EXTRA) -> None:
    with sqlite3.connect(path) as conn:
        conn.execute(_OLD_TABLE.format(extra=extra))
        if extra == _FULL_EXTRA:
            for n in range(rows):
                conn.execute(_INSERT_OLD, (f"p-{n}",))
        else:
            for n in range(rows):
                conn.execute(
                    "INSERT INTO rule_revocations (revoked_at, prompt_id, rule_kind, rule_id, "
                    "rule_text) VALUES ('then', ?, 'verb', 7, 'make')",
                    (f"p-{n}",),
                )


class _Hooked:
    """Connection proxy running a callback just before/after matching statements."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self.before: list[tuple[str, Callable[[], None]]] = []
        self.after: list[tuple[str, Callable[[], None]]] = []

    def execute(self, sql: str, *args: Any) -> sqlite3.Cursor:
        for prefix, fn in list(self.before):
            if sql.lstrip().startswith(prefix):
                self.before.remove((prefix, fn))
                fn()
        cursor = self._conn.execute(sql, *args)
        for prefix, fn in list(self.after):
            if sql.lstrip().startswith(prefix):
                self.after.remove((prefix, fn))
                fn()
        return cursor

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)


def _migrate(conn: Any) -> None:
    Persistence._migrate_rule_revocations(cast(sqlite3.Connection, conn))


def _tables(path: Path) -> set[str]:
    with sqlite3.connect(path) as conn:
        return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def test_second_migrator_after_first_is_a_noop_and_keeps_metadata(tmp_path: Path) -> None:
    """B checks the schema (old), A migrates and a row gets cause/rule_prompt_id, then B
    takes the lock. Before the fix B re-copied the new table with the stale 'no cause
    column' variant, overwriting cause with 'unknown' and rule_prompt_id with NULL."""
    path = tmp_path / "race.sqlite3"
    _make_old_db(path, extra="cause_old TEXT")  # pre-release: no cause / rule_prompt_id
    conn_a, conn_b = _connect(path), _connect(path)
    hooked_b = _Hooked(conn_b)

    def a_migrates_then_writes() -> None:
        _migrate(conn_a)
        conn_a.execute(
            "INSERT INTO rule_revocations (revoked_at, prompt_id, rule_kind, rule_id, rule_text, "
            "cause, rule_prompt_id) VALUES ('now', 'p-new', 'script', 9, 'x', "
            "'approve_script', 'rp-1')"
        )

    hooked_b.before.append(("BEGIN IMMEDIATE", a_migrates_then_writes))
    _migrate(hooked_b)
    rows = conn_a.execute(
        "SELECT prompt_id, cause, rule_prompt_id FROM rule_revocations ORDER BY id"
    ).fetchall()
    assert [tuple(r) for r in rows][-1] == ("p-new", "approve_script", "rp-1")
    assert len(rows) == 4
    conn_a.close()
    conn_b.close()


def test_concurrent_migrators_migrate_once_and_keep_all_rows(tmp_path: Path) -> None:
    path = tmp_path / "threads.sqlite3"
    _make_old_db(path, rows=50)
    errors: list[BaseException] = []
    barrier = threading.Barrier(4)

    def run() -> None:
        conn = _connect(path)
        try:
            barrier.wait()
            _migrate(conn)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            conn.close()

    threads = [threading.Thread(target=run) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT COUNT(*), MAX(id) FROM rule_revocations").fetchone() == (50, 50)
        assert conn.execute("SELECT DISTINCT cause FROM rule_revocations").fetchall() == [("deny",)]
        assert (
            "'approve_script'"
            in conn.execute(
                "SELECT sql FROM sqlite_master WHERE name = 'rule_revocations'"
            ).fetchone()[0]
        )
    assert "rule_revocations_new" not in _tables(path)


def test_a_concurrent_writer_row_survives_with_its_cause(tmp_path: Path) -> None:
    path = tmp_path / "writer.sqlite3"
    _make_old_db(path, rows=3)
    conn_m, conn_w = _connect(path), _connect(path)
    hooked = _Hooked(conn_m)
    result: dict[str, Any] = {}

    def writer() -> None:
        try:
            conn_w.execute(
                "INSERT INTO rule_revocations (revoked_at, prompt_id, rule_kind, rule_id, "
                "rule_text, cause, rule_prompt_id) VALUES ('now', 'p-writer', 'verb', 1, 'm', "
                "'deny', 'rp-w')"
            )
        except BaseException as exc:  # noqa: BLE001
            result["error"] = exc

    thread = threading.Thread(target=writer)

    def start_writer_midway() -> None:
        thread.start()
        time.sleep(0.5)  # writer is blocked on the migrator's write lock

    hooked.before.append(("DROP TABLE rule_revocations", start_writer_midway))
    _migrate(hooked)
    thread.join()
    assert "error" not in result
    rows = conn_m.execute("SELECT id, prompt_id, cause, rule_prompt_id FROM rule_revocations")
    assert [tuple(r) for r in rows][-1] == (4, "p-writer", "deny", "rp-w")
    conn_m.close()
    conn_w.close()


def test_a_leftover_new_table_is_dropped_not_reused(tmp_path: Path) -> None:
    path = tmp_path / "leftover.sqlite3"
    _make_old_db(path, rows=2)
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE rule_revocations_new (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "revoked_at TEXT, prompt_id TEXT, stale INTEGER)"
        )
        conn.execute("INSERT INTO rule_revocations_new (id, prompt_id) VALUES (99, 'stale')")
    conn = _connect(path)
    _migrate(conn)
    rows = conn.execute("SELECT id, prompt_id FROM rule_revocations ORDER BY id").fetchall()
    assert [tuple(r) for r in rows] == [(1, "p-0"), (2, "p-1")]
    conn.close()
    assert "rule_revocations_new" not in _tables(path)


def test_a_copy_count_mismatch_rolls_back_and_raises(tmp_path: Path) -> None:
    path = tmp_path / "mismatch.sqlite3"
    _make_old_db(path, rows=3)
    conn = _connect(path)
    hooked = _Hooked(conn)
    hooked.after.append(
        (
            "INSERT INTO rule_revocations_new",
            lambda: conn.execute("DELETE FROM rule_revocations_new WHERE id = 3"),
        )
    )
    with pytest.raises(RuntimeError, match="mismatch"):
        _migrate(hooked)
    assert not conn.in_transaction
    conn.close()
    assert "rule_revocations_new" not in _tables(path)
    with sqlite3.connect(path) as check:
        assert check.execute("SELECT COUNT(*), MAX(id) FROM rule_revocations").fetchone() == (3, 3)
        assert (
            "'approve_script'"
            not in check.execute(
                "SELECT sql FROM sqlite_master WHERE name = 'rule_revocations'"
            ).fetchone()[0]
        )


def test_migration_refuses_a_non_autocommit_connection(tmp_path: Path) -> None:
    path = tmp_path / "legacy.sqlite3"
    _make_old_db(path, rows=1)
    conn = sqlite3.connect(path)  # default isolation_level: implicit COMMIT before DDL
    conn.row_factory = sqlite3.Row
    with pytest.raises(RuntimeError, match="isolation_level"):
        _migrate(conn)
    conn.close()
    assert (
        "'approve_script'"
        not in sqlite3.connect(path)
        .execute("SELECT sql FROM sqlite_master WHERE name = 'rule_revocations'")
        .fetchone()[0]
    )
