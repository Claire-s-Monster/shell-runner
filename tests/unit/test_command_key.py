"""command_key is the hash of the exact command text (issue #181)."""

from __future__ import annotations

import hashlib

import pytest

from shell_runner.persistence import command_key


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("echo a", "echo  a"),  # inner whitespace is significant
        ('echo "a  b"', 'echo "a b"'),
        ("a\nb", "a b"),
        ("a;b", "a ; b"),
        ("echo 'x'", 'echo "x"'),
        ("echo '$HOME'", 'echo "$HOME"'),
        ("echo\ta", "echo a"),
    ],
)
def test_distinct_text_gets_distinct_keys(a: str, b: str) -> None:
    assert command_key(a) != command_key(b)


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("  echo a  ", "echo a"),
        ("echo a\n", "echo a"),
        ("\techo a\t", "echo a"),
    ],
)
def test_outer_whitespace_is_ignored(a: str, b: str) -> None:
    assert command_key(a) == command_key(b)


def test_key_is_sha256_of_the_stripped_text() -> None:
    assert command_key("  echo a ") == hashlib.sha256(b"echo a").hexdigest()
