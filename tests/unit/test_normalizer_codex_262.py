"""Codex review of PR #262 (follow-ups to #258): every case asserts the FINAL approval tier
from `classify`, not just the normalized template."""

import time

import pytest

from shell_runner.catalog import Tier
from shell_runner.classifier import classify
from shell_runner.normalizer import normalize

HOME = "/home/fakeuser"
CWD = f"{HOME}/work"
AGENT = "focused-code-modifier"
AUTO = (Tier.AUTO_LOG, Tier.AUTO_CAPPED)


def _env(**extra: str) -> dict[str, str]:
    return {"HOME": HOME, **extra}


def _tier(cmd: str, env: dict[str, str] | None = None, cwd: str = CWD) -> Tier:
    return classify(cmd, cwd, AGENT, env=env or _env()).command_tier


# --- 1. multi-wildcard prefixes never upgrade through `*/..` ---------------------------


@pytest.mark.parametrize("verb", ["cat", "ls", "wc", "stat"])
@pytest.mark.parametrize(
    "pattern", ["/usr/*/../../etc/*", "/tmp/?/../../etc/*", "/usr/*/*/../../../etc/*"]
)
def test_traversal_through_wildcard_is_opaque_and_not_auto(verb: str, pattern: str) -> None:
    n = normalize(f"{verb} {pattern}", CWD, env=_env())
    assert n.template == f"{verb} <glob>"  # never <etc_path> (-> <file_arg> for read-only verbs)
    assert "embedded_substitution" in n.parse_warnings
    assert _tier(f"{verb} {pattern}") not in AUTO


def test_wildcard_without_parent_hop_still_upgrades_later_prefix() -> None:
    # unchanged behaviour: the first prefix is sensitive, so the token keeps its placeholder
    assert normalize("ls /etc/*/x/*", CWD, env=_env()).template == "ls <etc_path>"
    assert _tier("ls /etc/*/x/*") not in AUTO


# --- 5. the prefix scan is bounded --------------------------------------------------------


def test_many_wildcards_are_bounded_and_floored() -> None:
    cmd = "ls " + "/*" * 4000 + "/../../etc"
    start = time.perf_counter()
    tier = _tier(cmd)
    assert time.perf_counter() - start < 5.0
    assert tier not in AUTO
    assert normalize(cmd, CWD, env=_env()).template == "ls <glob>"


# --- 2. quote-shaped env values get the same expansion floor ------------------------------


@pytest.mark.parametrize(
    "value",
    [
        '"${HOME}/../../etc/passwd"',
        "'${HOME}/../../etc/passwd'",
        "'$HOME/../../etc/passwd'",
        '"${HOME}/.ssh/id_rsa"',
    ],
)
def test_quoted_env_value_with_expansion_is_floored(value: str) -> None:
    env = _env(FOO=value)
    n = normalize("cat $FOO", CWD, env=env)
    assert "embedded_substitution" in n.parse_warnings
    assert _tier("cat $FOO", env) not in AUTO
    assert _tier("cat $FOO", env) == _tier("cat $FOO", _env(FOO=value.strip("\"'")))


@pytest.mark.parametrize("value", ["/etc/passwd", '"/etc/passwd"', "'/etc/passwd'"])
def test_plain_etc_env_value_matches_the_direct_form(value: str) -> None:
    # a plain `/etc/passwd` operand is a T1 read-only file read; an env value must not differ
    assert _tier("cat $FOO", _env(FOO=value)) == _tier("cat /etc/passwd")


# --- 3. relative credential globs and bare system-dir globs --------------------------------


@pytest.mark.parametrize("cmd", ["ls .ssh/*", "ls ./.aws/*", "ls ./.ssh/id_*", "ls .gnupg/*"])
def test_relative_credential_glob_keeps_cred_placeholder(cmd: str) -> None:
    assert normalize(cmd, CWD, env=_env()).template == "ls <cred_path>"
    assert _tier(cmd) not in AUTO


@pytest.mark.parametrize("root", ["/proc", "/sys", "/dev", "/boot", "/root"])
def test_bare_system_dir_glob_keeps_system_placeholder(root: str) -> None:
    assert normalize(f"ls {root}/*", CWD, env=_env()).template == "ls <system_path>"
    assert _tier(f"ls {root}/*") not in AUTO


def test_harmless_relative_glob_stays_auto_glob() -> None:
    assert normalize("ls src/*", CWD, env=_env()).template == "ls <glob>"
    assert _tier("ls src/*") in AUTO
    assert _tier("ls *.py") in AUTO


# --- 4. a credential store inside cwd is not <cwd_path> ----------------------------------


@pytest.mark.parametrize("path", ["./.ssh/id_rsa", f"{CWD}/.aws/credentials", "./sub/.netrc"])
@pytest.mark.parametrize("verb", ["cat", "head", "wc", "ls"])
def test_credential_under_cwd_is_cred_path_and_not_auto(verb: str, path: str) -> None:
    cmd = f"{verb} {path}"
    assert normalize(cmd, CWD, env=_env()).template == f"{verb} <cred_path>"
    assert _tier(cmd) not in AUTO


def test_ordinary_file_under_cwd_stays_auto() -> None:
    assert normalize("cat ./notes.txt", CWD, env=_env()).template == "cat <file_arg>"
    assert _tier("cat ./notes.txt") in AUTO


def test_cwd_that_sits_inside_a_credential_dir_is_not_itself_a_credential() -> None:
    inside = f"{HOME}/.config/gh"  # a credential dir that is a component of the cwd only
    assert normalize("cat ./notes.txt", inside, env=_env()).template == "cat <file_arg>"
    assert _tier("cat ./notes.txt", cwd=inside) in AUTO


# --- 6. `KEY=value` chains are bounded ----------------------------------------------------


def test_long_assignment_chain_does_not_recurse_forever() -> None:
    cmd = "cmd " + "a=" * 3000 + "/x"
    n = normalize(cmd, CWD, env=_env())
    assert "embedded_substitution" in n.parse_warnings
    assert _tier(cmd) not in AUTO


def test_long_assignment_chain_inside_env_value() -> None:
    env = _env(FOO="a=" * 3000 + "/etc/passwd")
    n = normalize("cat $FOO", CWD, env=env)
    assert "embedded_substitution" in n.parse_warnings
    assert _tier("cat $FOO", env) not in AUTO


def test_short_assignment_chain_unchanged() -> None:
    assert normalize("cmd a=b=/etc/x", CWD, env=_env()).template == "cmd a=b=<etc_path>"
    assert _tier("cmd a=b=/etc/x") == _tier("cmd /etc/x")


# --- round 2 (Codex re-review of 2e6766a) -------------------------------------------------


@pytest.mark.parametrize(
    "cmd", ["cat .ssh/*", "cat /etc/*", "cat /proc/*", "head ./.aws/*", "wc ../../../etc/*"]
)
def test_sensitive_glob_survives_read_only_rewrite(cmd: str) -> None:
    assert "<file_arg>" not in normalize(cmd, CWD, env=_env()).template
    assert _tier(cmd) == Tier.APPROVE_ONCE


def test_cat_ssh_glob_is_t3() -> None:
    assert _tier("cat .ssh/*") == Tier.APPROVE_ONCE


def test_sibling_dir_named_like_a_system_dir_is_not_system() -> None:
    assert normalize("ls ../dev/*.py", CWD, env=_env()).template == "ls <glob>"
    assert _tier("ls ../dev/*.py") == Tier.AUTO_LOG


def test_real_system_root_reached_by_relative_glob_still_counts() -> None:
    assert normalize("ls ../../../etc/*", CWD, env=_env()).template == "ls <etc_path>"
    assert _tier("ls ../../../etc/*") not in AUTO


def test_consecutive_question_marks_are_one_probe() -> None:
    cmd = "ls file" + "?" * 33
    assert normalize(cmd, CWD, env=_env()).template == "ls <glob>"
    assert "embedded_substitution" not in normalize(cmd, CWD, env=_env()).parse_warnings
    assert _tier(cmd) == Tier.AUTO_LOG


def test_literal_key_segments_in_echo_are_not_an_expansion() -> None:
    cmd = "echo " + "key=" * 9 + "v"
    assert "embedded_substitution" not in normalize(cmd, CWD, env=_env()).parse_warnings
    assert _tier(cmd) == Tier.AUTO_LOG


def test_key_chain_in_env_value_is_still_bounded() -> None:
    env = _env(FOO="key=" * 9 + "v")
    assert "embedded_substitution" in normalize("echo $FOO", CWD, env=env).parse_warnings
    assert _tier("echo $FOO", env) not in AUTO


# --- 7. destructive-glob warning follows alias chains -------------------------------------


def test_destructive_glob_warning_follows_two_hop_alias() -> None:
    env = _env(A="$B", B="$HOME/.ssh/*")
    n = normalize("rm $A", CWD, env=env)
    assert n.template == "rm <cred_path>"
    assert "glob_in_destructive_position" in n.parse_warnings
    assert _tier("rm $A", env) not in AUTO
