"""Reproduction: raw ``__TKSENTINEL_<n>`` placeholders leaking into stored templates.

``classify()`` stores ``normalize(command, cwd, env=env).template`` as
``ClassificationResult.template``, which the server persists as the prompt's
``normalized_template`` and promotes to ``template_approvals.template``. A leaked
sentinel there makes the approval rule unmatchable or overly broad.

These tests are red on purpose until the normalizer is fixed.
"""

from __future__ import annotations

import pytest

from shell_runner.normalizer import normalize

CWD = "/home/test/work"
ENV = {"HOME": "/home/test"}
SENTINEL = "__TKSENTINEL_"


def _template(command: str) -> str:
    return normalize(command, CWD, env=ENV).template


LEAK_CASES = [
    pytest.param("export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus", id="a_dbus"),
    pytest.param("ls $ENV/bin/", id="a_var_prefix_path"),
    pytest.param("export PATH=$CONDA_PREFIX/bin:$PATH", id="a_path_colon"),
    pytest.param("http_code=$(cat status.txt)", id="a_assign_cmdsubst"),
    pytest.param(
        'declare -A urls=(["source"]="https://example.com/a.tar.gz")', id="a_assoc_array_url"
    ),
    pytest.param("echo pre$(date)suffix", id="a_prefix_suffix"),
    pytest.param("x=<(cat f)", id="a_procsubst_assign"),
    pytest.param("curl https://example.com/$V", id="a_url_with_var"),
    pytest.param("tool --opt=$VAR", id="a_flag_eq_var"),
    pytest.param('for d in a b; do TARGETS="$TARGETS $d"; done', id="b_quoted_loop_concat"),
    pytest.param('PATH="$HOME/.local/bin:$PATH" node --test x.test.ts', id="b_quoted_path_colon"),
    pytest.param("S=/tmp/s && python3 -I $S/pre.py snapshot --out $S/old.jsonl", id="110_s_path"),
    pytest.param("echo $(a)/x/$(b)", id="two_substs_in_one_token"),
    pytest.param("echo `date`suffix", id="backtick_embedded"),
    pytest.param("echo $(date)5 $(a)$(b)", id="digit_after_sentinel"),
    pytest.param("tee out.md << 'EOF'\nsee ```code``` and `x`\nEOF", id="c_heredoc_quoted_delim"),
    pytest.param("tee out.md << EOF\nsee ```code``` and `x`\nEOF", id="c_heredoc_unquoted_delim"),
    pytest.param("echo $HOME", id="ctrl_whole_token_var"),
]


@pytest.mark.parametrize("command", LEAK_CASES)
def test_template_has_no_raw_sentinel(command: str) -> None:
    template = _template(command)
    assert SENTINEL not in template, f"leaked sentinel: {template!r}"


@pytest.mark.parametrize(
    "command",
    [
        pytest.param("tee out.md << 'EOF'\nsee ```code``` and `x`\nEOF", id="quoted_delim"),
        pytest.param("tee out.md << EOF\nsee ```code``` and `x`\nEOF", id="unquoted_delim"),
    ],
)
def test_heredoc_body_not_in_template(command: str) -> None:
    template = _template(command)
    assert "see" not in template, f"heredoc body leaked: {template!r}"
