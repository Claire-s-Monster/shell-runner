"""#117 step 2: embedded sentinels are restored; no template can wildcard a substitution."""

from __future__ import annotations

from pathlib import Path

import pytest

from shell_runner.normalizer import normalize
from shell_runner.persistence import Persistence

CWD = "/home/test/work"
ENV = {"HOME": "/home/test"}
SENTINEL = "__TKSENTINEL_"


def _template(command: str) -> str:
    return normalize(command, CWD, env=ENV).template


@pytest.mark.parametrize(
    ("benign", "hostile"),
    [
        ("echo pre$(date)suffix", "echo pre$(rm -rf ~/x)suffix"),
        ("export PATH=$(date)/bin:$PATH", "export PATH=$(rm -rf ~/x)/bin:$PATH"),
        ("echo `date`suffix", "echo `rm -rf ~/x`suffix"),
        ("kill -9 pre$(date)suffix", "kill -9 pre$(rm -rf ~/x)suffix"),
    ],
)
def test_different_embedded_substitutions_get_different_templates(
    benign: str, hostile: str
) -> None:
    t_benign, t_hostile = _template(benign), _template(hostile)
    assert SENTINEL not in t_benign
    assert SENTINEL not in t_hostile
    assert t_benign != t_hostile


def test_embedded_substitution_body_is_classified() -> None:
    assert "<subshell:date>" in _template("echo pre$(date)suffix")
    assert "<subshell:date>" in _template("echo `date`suffix")


def test_110_variable_path_variant_has_no_sentinel_and_stays_distinct() -> None:
    a = _template("python3 -I $S/preload_impact.py snapshot --out $S/old.jsonl")
    b = _template("python3 -I $T/preload_impact.py snapshot --out $S/old.jsonl")
    assert SENTINEL not in a
    assert SENTINEL not in b
    assert a != b


def test_literal_sentinel_in_input_is_unnormalizable() -> None:
    result = normalize("echo __TKSENTINEL_0 $(date)", CWD, env=ENV)
    assert result.parse_ok is False
    assert "literal_sentinel" in result.parse_warnings


def test_template_approval_cannot_match_a_different_substitution(tmp_path: Path) -> None:
    db = Persistence(db_path=tmp_path / "test.sqlite3")
    db.create_template_approval(
        template=_template("echo pre$(date)suffix"), agent_id="agent", approved_tier=2
    )
    assert db.match_template_approval(_template("echo pre$(date)suffix"), "agent").tier == 2
    assert (
        db.match_template_approval(_template("echo pre$(rm -rf ~/x)suffix"), "agent").tier is None
    )
