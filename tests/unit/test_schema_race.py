"""Two initialisers racing to add a column (#183 wait_secret_sha)."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from shell_runner.persistence import Persistence


class _StaleSchema:
    """A connection whose PRAGMA table_info still shows the column as missing, as seen by an
    initialiser that read the schema before another one ran the ALTER."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def execute(self, sql: str, *args: Any) -> Any:
        if sql.startswith("PRAGMA table_info(pending_prompts)"):
            rows = [r for r in self._conn.execute(sql) if r["name"] != "wait_secret_sha"]
            return rows
        return self._conn.execute(sql, *args)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)


def test_a_concurrent_initialiser_adding_the_column_is_tolerated(tmp_path: Path) -> None:
    path = tmp_path / "race.sqlite3"
    Persistence(db_path=path)  # the "other" initialiser already added wait_secret_sha
    conn = sqlite3.connect(path, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        Persistence._migrate_schema(_StaleSchema(conn))  # type: ignore[arg-type]
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(pending_prompts)")]
    finally:
        conn.close()
    assert cols.count("wait_secret_sha") == 1
