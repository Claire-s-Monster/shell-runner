"""Codex reviews of PR #262 (follow-ups to #258) and the fixes tracked in #267: every case
asserts the FINAL approval tier from `classify`, not just the normalized template."""

import time
from pathlib import Path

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


# --- 1. multi-wildcard prefixes never lower a token's sensitivity ----------------------------


@pytest.mark.parametrize("verb", ["cat", "ls", "wc", "stat"])
@pytest.mark.parametrize(
    "pattern", ["/usr/*/../../etc/*", "/tmp/?/../../etc/*", "/usr/*/*/../../../etc/*"]
)
def test_traversal_through_wildcard_is_floored_and_not_auto(verb: str, pattern: str) -> None:
    n = normalize(f"{verb} {pattern}", CWD, env=_env())
    assert "embedded_substitution" in n.parse_warnings
    assert "<file_arg>" not in n.template  # a read-only rewrite must not hide the root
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
    assert _tier("cat $FOO", _env(FOO=value)) == _tier("cat /etc/passwd")


# policy: /etc content reads require approval (#267)
@pytest.mark.parametrize(
    "cmd",
    [
        "cat /etc/passwd",
        "head /etc/hosts",
        "tail -n 5 /etc/hosts",
        "less /etc/passwd",
        "wc -l /etc/passwd",
        "grep root /etc/passwd",
        "sort /etc/passwd",
        "cat ./foo/../../../etc/passwd",
        "echo hi | cat /etc/passwd",
    ],
)
def test_etc_content_read_requires_approval(cmd: str) -> None:
    assert _tier(cmd) == Tier.APPROVE_ONCE


@pytest.mark.parametrize("value", ["/etc/passwd", '"/etc/passwd"', "'/etc/passwd'"])
@pytest.mark.parametrize("cmd", ["cat $FOO", "head $FOO", "less ${FOO}"])
def test_etc_content_read_through_env_requires_approval(cmd: str, value: str) -> None:
    assert _tier(cmd, _env(FOO=value)) == Tier.APPROVE_ONCE


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        ("ls /etc", Tier.APPROVE_ONCE),
        ("stat /etc/hosts", Tier.APPROVE_ONCE),
        ("find /etc", Tier.AUTO_LOG),
        ("file /etc/hosts", Tier.AUTO_LOG),
        # globs too: find/file keep development's tier (the policy covers content readers)
        ("find /etc/*", Tier.AUTO_LOG),
        ("file /etc/*", Tier.AUTO_LOG),
        # development did not resolve a relative root: it stayed <glob> (T3 for file)
        ("file ../../../etc/*", Tier.APPROVE_ONCE),
        ("file /proc/*", Tier.APPROVE_ONCE),
        ("find '/etc/x a b'", Tier.APPROVE_ONCE),
        ("cat '/proc/x a b'", Tier.APPROVE_ONCE),
    ],
)
def test_etc_metadata_commands_keep_their_tier(cmd: str, expected: Tier) -> None:
    assert _tier(cmd) == expected


# --- #268: the /etc policy holds for any cwd and for quoted paths with spaces --------------


@pytest.mark.parametrize("cmd", ["cat passwd", "cat ./passwd", "cat /etc/passwd", "head hosts"])
@pytest.mark.parametrize("cwd", ["/etc", "/etc/ssl"])
def test_etc_content_read_from_an_etc_cwd_requires_approval(cmd: str, cwd: str) -> None:
    assert _tier(cmd, cwd=cwd) == Tier.APPROVE_ONCE


def test_bare_ls_in_an_etc_cwd_is_unchanged() -> None:
    assert normalize("ls", "/etc", env=_env()).template == "ls"


@pytest.mark.parametrize(
    "cmd",
    [
        "echo ok | cat '/etc/example config'",
        "cat '/etc/example config'",
        'cat "/etc/example config"',
    ],
)
def test_quoted_etc_path_with_spaces_requires_approval(cmd: str) -> None:
    assert "<etc_path>" in normalize(cmd, CWD, env=_env()).template
    assert _tier(cmd) == Tier.APPROVE_ONCE


def test_quoted_etc_path_with_trailing_word_is_an_etc_path() -> None:
    assert "<etc_path>" in normalize("grep x '/etc/passwd x'", CWD, env=_env()).template


def test_quoted_home_path_with_spaces_stays_an_argument() -> None:
    assert normalize("echo '$HOME/a b'", CWD, env=_env()).template == "echo <arg>"


def test_ordinary_file_read_is_still_t1() -> None:
    assert _tier("cat ./notes.txt") == Tier.AUTO_LOG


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
    ("cmd", "placeholder"),
    [
        ("cat .ssh/*", "<cred_path>"),
        ("cat /etc/*", "<etc_path>"),
        ("cat /proc/*", "<system_path>"),
        ("head ./.aws/*", "<cred_path>"),
        ("wc ../../../etc/*", "<etc_path>"),
    ],
)
def test_sensitive_glob_survives_read_only_rewrite(cmd: str, placeholder: str) -> None:
    verb = cmd.split()[0]
    template = normalize(cmd, CWD, env=_env()).template
    # the exact sensitive placeholder, not <file_arg> and not a generic <glob>
    assert template == f"{verb} {placeholder}"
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


# --- round 3 (#267) -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "echo hi | cat /etc/*",
        "echo hi | cat .ssh/*",
        "ls | head ~/.ssh/*",
        "echo hi | wc /proc/*",
        "echo hi | cat ~/.ssh/id_rsa",
    ],
)
def test_pipeline_filter_keeps_sensitive_placeholder(cmd: str) -> None:
    n = normalize(cmd, CWD, env=_env())
    assert "<safe_pipe>" not in n.template
    assert any(p in n.template for p in ("<cred_path>", "<etc_path>", "<system_path>"))
    assert _tier(cmd) not in AUTO


def test_pipeline_filter_on_ordinary_file_still_collapses() -> None:
    assert normalize("echo hi | cat ./notes.txt", CWD, env=_env()).template.endswith("<safe_pipe>")
    assert _tier("echo hi | cat ./notes.txt") in AUTO


@pytest.mark.parametrize("verb", ["cat", "head", "wc", "ls", "stat"])
@pytest.mark.parametrize("name", ["credentials.json", "secrets.yaml", "token.json"])
def test_bare_credential_filename_matches_dot_slash_form(verb: str, name: str) -> None:
    bare = normalize(f"{verb} {name}", CWD, env=_env())
    dotted = normalize(f"{verb} ./{name}", CWD, env=_env())
    assert bare.template == dotted.template
    assert _tier(f"{verb} {name}") == _tier(f"{verb} ./{name}")


def test_bare_credentials_json_is_not_auto() -> None:
    assert normalize("cat credentials.json", CWD, env=_env()).template == "cat <cred_path>"
    assert _tier("cat credentials.json") == Tier.APPROVE_ONCE


def test_bare_ordinary_filename_stays_auto() -> None:
    assert normalize("cat notes.txt", CWD, env=_env()).template == "cat <file_arg>"
    assert _tier("cat notes.txt") in AUTO


def test_relative_glob_through_symlink_matches_absolute_form(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".ssh" / "sub").mkdir(parents=True)
    work = tmp_path / "work"
    work.mkdir()
    (work / "sl").symlink_to(home / ".ssh" / "sub")
    env = {"HOME": str(home)}
    relative = _tier("ls sl/../*", env, str(work))
    absolute = _tier(f"ls {work}/sl/../*", env, str(work))
    assert absolute not in AUTO
    assert relative == absolute
    assert normalize("ls sl/../*", str(work), env=env).template == "ls <cred_path>"


@pytest.mark.parametrize("cmd", ["ls /usr/*/..", "ls ./*/..", "stat *x/../..", "du /tmp/?/.."])
def test_parent_hop_after_the_last_wildcard_is_floored(cmd: str) -> None:
    n = normalize(cmd, CWD, env=_env())
    assert "embedded_substitution" in n.parse_warnings
    assert _tier(cmd) not in AUTO


@pytest.mark.parametrize("target", ["/proc", "/sys", "/root", "/boot", "/etc"])
def test_chmod_plus_x_on_bare_system_dir_stays_t4(target: str) -> None:
    assert _tier(f"chmod +x {target}") == Tier.ALWAYS_APPROVE


@pytest.mark.parametrize("cmd", ["chmod +x /usr/*/../../etc/*", "chmod +x /etc/*"])
def test_chmod_plus_x_on_etc_glob_stays_t4(cmd: str) -> None:
    assert normalize(cmd, CWD, env=_env()).template == "chmod +x <etc_path>"
    assert _tier(cmd) == Tier.ALWAYS_APPROVE


def test_long_relative_prefix_is_bounded_and_floored() -> None:
    cmd = "ls " + "a/" * 24000 + "*"  # one wildcard behind a 48 KB relative prefix
    start = time.perf_counter()
    tier = _tier(cmd)
    assert time.perf_counter() - start < 1.0
    assert tier not in AUTO
    assert "embedded_substitution" in normalize(cmd, CWD, env=_env()).parse_warnings


def test_many_probes_with_long_prefixes_are_cheap() -> None:
    cmd = "ls " + ("abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuv/*") * 960
    start = time.perf_counter()
    assert _tier(cmd) not in AUTO
    assert time.perf_counter() - start < 1.0


def test_quote_shaped_home_env_value_matches_unquoted_form() -> None:
    quoted = _tier("echo $FOO", _env(FOO='"$HOME/notes.txt"'))
    assert quoted == _tier("echo $FOO", _env(FOO="$HOME/notes.txt")) == Tier.AUTO_LOG
    assert _tier("echo $FOO", _env(FOO="'$HOME/notes.txt'")) == Tier.AUTO_LOG


def test_quote_shaped_home_credential_env_value_is_still_floored() -> None:
    assert _tier("cat $FOO", _env(FOO='"$HOME/.ssh/id_rsa"')) not in AUTO


def test_escaped_bracket_does_not_consume_probe_slots() -> None:
    env = _env(FOO="x" + "\\[" * 40 + "*")
    n = normalize("ls $FOO", CWD, env=env)
    assert n.template == "ls <glob>"
    assert "embedded_substitution" not in n.parse_warnings
    assert _tier("ls $FOO", env) == Tier.AUTO_LOG


def test_escaped_bracket_before_sensitive_root_is_still_found() -> None:
    env = _env(FOO="/etc/\\[a/*")
    assert normalize("ls $FOO", CWD, env=env).template == "ls <etc_path>"
    assert _tier("ls $FOO", env) not in AUTO


# --- #268: no input may end up with a LOWER tier than on development -----------------------


@pytest.mark.parametrize("cmd", ["grep $FOO ./notes.txt", "stat -c $FOO ./notes.txt"])
def test_quote_shaped_home_env_value_is_not_an_arg(cmd: str) -> None:
    env = _env(FOO='"$HOME/notes.txt"')
    assert "<var_path>" in normalize(cmd, CWD, env=env).template
    assert _tier(cmd, env) == Tier.APPROVE_ONCE


@pytest.mark.parametrize("value", ["/etc/\\[/../../usr/*", "~/.ssh/\\[/../../src/*"])
def test_escaped_bracket_keeps_a_sensitive_prefix(value: str) -> None:
    env = _env(FOO=value)
    assert normalize("ls $FOO", CWD, env=env).template in ("ls <etc_path>", "ls <cred_path>")
    assert _tier("ls $FOO", env) == Tier.APPROVE_ONCE


def test_escaped_bracket_glob_keeps_chmod_at_t4() -> None:
    assert _tier("chmod +x $FOO", _env(FOO="/etc/\\[/../../usr/*")) == Tier.ALWAYS_APPROVE


def test_credential_root_wins_over_an_earlier_system_root() -> None:
    cmd = "chmod +x /proc/*/../.ssh/*"
    assert normalize(cmd, CWD, env=_env()).template == "chmod +x <cred_path>"
    assert _tier(cmd) == Tier.ALWAYS_APPROVE


def test_traversal_beyond_the_probe_cap_keeps_chmod_at_t4() -> None:
    cmd = "chmod +x /usr/" + "*/" * 33 + "../" * 34 + "etc/*"
    assert normalize(cmd, CWD, env=_env()).template == "chmod +x <etc_path>"
    assert _tier(cmd) == Tier.ALWAYS_APPROVE


def test_traversal_beyond_the_probe_cap_is_still_found_for_readers() -> None:
    cmd = "cat /usr/" + "*/" * 40 + "../" * 41 + "etc/*"
    assert normalize(cmd, CWD, env=_env()).template == "cat <etc_path>"
    assert _tier(cmd) == Tier.APPROVE_ONCE


def test_overlong_sensitive_prefix_keeps_chmod_at_t4() -> None:
    cmd = "chmod +x /etc/" + "a/" * 2500 + "*"  # root longer than PATH_MAX, still under /etc
    assert normalize(cmd, CWD, env=_env()).template == "chmod +x <etc_path>"
    assert _tier(cmd) == Tier.ALWAYS_APPROVE


def test_assignment_chain_truncation_keeps_the_deny_marker() -> None:
    env = _env(FOO="k=" * 8 + "<subshell_exec_unsafe>")
    assert "<subshell_exec_unsafe>" in normalize("echo $FOO", CWD, env=env).template
    assert _tier("echo $FOO", env) == Tier.DENY


def test_assignment_chain_truncation_keeps_a_sensitive_tail() -> None:
    env = _env(FOO="k=" * 12 + "/etc/passwd")
    assert "<etc_path>" in normalize("cat $FOO", CWD, env=env).template
    assert _tier("cat $FOO", env) == Tier.APPROVE_ONCE


@pytest.mark.parametrize("cmd", ["ls " + "a?" * 40, "ls " + "a?" * 40 + "b"])
def test_many_separated_question_marks_in_a_filename_pattern_stay_t1(cmd: str) -> None:
    n = normalize(cmd, CWD, env=_env())
    assert n.template == "ls <glob>"
    assert "embedded_substitution" not in n.parse_warnings
    assert _tier(cmd) == Tier.AUTO_LOG


def test_prefix_cap_counts_the_cwd_length() -> None:
    long_cwd = "/home/fakeuser/" + "d/" * 24000
    start = time.perf_counter()
    n = normalize("ls *", long_cwd, env=_env())
    assert time.perf_counter() - start < 1.0
    assert "embedded_substitution" in n.parse_warnings  # opaque: floored, never cheaper
