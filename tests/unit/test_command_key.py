"""command_key is quoting-aware (issue #181)."""

from __future__ import annotations

import pytest

from shell_runner.persistence import command_key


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
    ],
)
def test_distinct_commands_get_distinct_keys(a: str, b: str) -> None:
    assert command_key(a) != command_key(b)


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("echo  a", "echo a"),
        ("  echo\ta  ", "echo a"),
        ("echo 'x'", 'echo "x"'),
        ("echo x", "echo 'x'"),
        ("a\n\nb", "a\nb"),
    ],
)
def test_equivalent_commands_share_a_key(a: str, b: str) -> None:
    assert command_key(a) == command_key(b)


def test_unterminated_quote_falls_back_to_the_exact_stripped_text() -> None:
    assert command_key("  echo 'oops ") == command_key("echo 'oops")
    assert command_key("echo 'oops") != command_key("echo  'oops")
