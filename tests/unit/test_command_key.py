"""command_key is quoting-aware (issue #181)."""

from __future__ import annotations

from pathlib import Path

import pytest

from shell_runner.persistence import Persistence, command_key


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ('echo "a  b"', 'echo "a b"'),  # whitespace inside a quoted argument is significant
        ("a\nb", "a b"),  # newline structure is significant
        ("a; b", "a b"),
        ("a && b", "a || b"),
        ("a | b", "a b"),
        ("a\\ b", "a b"),  # an escaped space is one token, not two
        ("echo 'a\nb'", "echo 'a b'"),  # multi-line quoted text (shlex fallback path)
        ("echo 'unterminated", "echo unterminated"),
        ("echo '$HOME'", 'echo "$HOME"'),  # quote style is significant (expansion differs)
        ("echo 'x'", 'echo "x"'),
        ("echo x", "echo 'x'"),
    ],
)
def test_distinct_commands_get_distinct_keys(a: str, b: str) -> None:
    assert command_key(a) != command_key(b)


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("echo  a", "echo a"),
        ("  echo\ta  ", "echo a"),
        ("a\n\nb", "a\nb"),
        ("a;b", "a ; b"),
        ("a&&b", "a  &&  b"),
        ("a|b", "a | b"),
        ("a>out", "a > out"),
    ],
)
def test_equivalent_commands_share_a_key(a: str, b: str) -> None:
    assert command_key(a) == command_key(b)


def test_schema_init_rekeys_stale_deny_bans_idempotently(tmp_path: Path) -> None:
    path = tmp_path / "bans.db"
    first = Persistence(db_path=path)
    cmd = "echo a;b"
    with first._write_conn() as conn:
        conn.execute(
            "INSERT INTO deny_bans (command_key, command, cwd, prompt_id, denied_at, denied_by)"
            " VALUES ('stale-key', ?, '/x', 'p1', '2026-01-01T00:00:00', 'primary')",
            (cmd,),
        )
    for _ in range(2):  # re-init twice: the migration must be safe to repeat
        db = Persistence(db_path=path)
        bans = db.list_deny_bans()
        assert [b["command_key"] for b in bans] == [command_key(cmd)]
        assert bans[0]["prompt_id"] == "p1"
    assert db.get_deny_ban("echo a ; b") is not None


def test_unterminated_quote_falls_back_to_the_exact_stripped_text() -> None:
    assert command_key("  echo 'oops ") == command_key("echo 'oops")
    assert command_key("echo 'oops") != command_key("echo  'oops")
