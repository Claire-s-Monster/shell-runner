"""#258 round 2: Codex findings on #260. Each case asserts the final tier from `classify`."""

import pytest

from shell_runner.catalog import Tier
from shell_runner.classifier import classify
from shell_runner.normalizer import normalize

HOME = "/home/fakeuser"
CWD = f"{HOME}/work"
AGENT = "focused-code-modifier"
AUTO = (Tier.AUTO_LOG, Tier.AUTO_CAPPED)


def _tier(cmd: str, env: dict[str, str]) -> Tier:
    return classify(cmd, CWD, AGENT, env=env).command_tier


def test_indirect_brace_home_to_etc_not_looser_than_direct() -> None:
    env = {"HOME": "/etc", "P": "${HOME}/hosts"}
    n = normalize("cat $P", CWD, env=env)
    assert "<etc_path>" in n.template  # policy: /etc content reads keep <etc_path> (#267)
    assert "embedded_substitution" in n.parse_warnings
    assert _tier("cat $P", env) == _tier("cat $HOME/hosts", env)
    assert _tier("cat $P", env) == _tier("cat ${HOME}/hosts", env)


@pytest.mark.parametrize(
    "env",
    [
        {"HOME": HOME, "P": "$P"},
        {"HOME": HOME, "P": "$A", "A": "$B", "B": "$A"},
    ],
)
def test_env_reference_cycle_terminates_and_never_auto(env: dict[str, str]) -> None:
    n = normalize("cat $P", CWD, env=env)
    assert "embedded_substitution" in n.parse_warnings
    assert _tier("cat $P", env) not in AUTO


@pytest.mark.parametrize("verb", ["rm", "ls"])
def test_env_glob_with_escaped_bracket_keeps_sensitive_root(verb: str) -> None:
    env = {"HOME": HOME, "P": "/tmp/literal\\[/../../etc/*"}
    n = normalize(f"{verb} $P", CWD, env=env)
    assert n.template == f"{verb} <etc_path>"
    assert "path_traversal_resolved" in n.parse_warnings
    assert _tier(f"{verb} $P", env) not in AUTO
    if verb == "rm":
        assert "glob_in_destructive_position" in n.parse_warnings


def test_home_in_tmp_brace_and_plain_match() -> None:
    env = {"HOME": "/tmp/test-home"}
    for verb in ("rm", "cat"):
        plain = f"{verb} $HOME/out"
        brace = f"{verb} ${{HOME}}/out"
        assert normalize(plain, CWD, env=env).template == normalize(brace, CWD, env=env).template
        assert _tier(plain, env) == _tier(brace, env)
        assert _tier(plain, env) not in AUTO


@pytest.mark.parametrize("tail", ["x", ".ssh/id_rsa"])
def test_function_definition_brace_and_plain_home_same_tier(tail: str) -> None:
    env = {"HOME": HOME}
    plain = f"f() {{ ls $HOME/{tail} $(); }}"
    brace = f"f() {{ ls ${{HOME}}/{tail} $(); }}"
    assert _tier(brace, env) == _tier(plain, env)
    assert _tier(brace, env) not in AUTO
