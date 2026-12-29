"""#258: follow-ups from the Codex review of #257 (`${HOME}` canonicalization).

Every MEDIUM case asserts the FINAL approval tier from `classify`, not just the template.
"""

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


def _tier(cmd: str, env: dict[str, str]) -> Tier:
    return classify(cmd, CWD, AGENT, env=env).command_tier


# --- 1. env VALUES starting with ${HOME}/ are data, never loosened -------------------


def test_env_value_brace_home_not_downgraded_to_auto() -> None:
    env = _env(FOO="${HOME}/notes")
    n = normalize("cat $FOO", CWD, env=env)
    assert n.template == "cat ${HOME}/notes"  # literal, as before #257
    assert _tier("cat $FOO", env) not in AUTO


@pytest.mark.parametrize("verb", ["cat", "ls", "wc"])
def test_env_value_brace_home_credential_keeps_sensitive_tier(verb: str) -> None:
    env = _env(FOO="${HOME}/.ssh/id_rsa", BAR="$HOME/.ssh/id_rsa")
    assert normalize(f"{verb} $FOO", CWD, env=env).template == f"{verb} <cred_path>"
    assert _tier(f"{verb} $FOO", env) not in AUTO
    assert _tier(f"{verb} $FOO", env) == _tier(f"{verb} $BAR", env)


def test_env_assignment_argument_brace_home_credential_tier() -> None:
    # (a leading `FOO=... cmd` assignment value is replaced by <arg> before path
    # classification, so it cannot exercise ${HOME} canonicalization; only the
    # argument form depends on the assigned path.)
    arg = "cmd FOO=${HOME}/.ssh/id_rsa"
    assert _tier(arg, _env()) == _tier("cmd FOO=$HOME/.ssh/id_rsa", _env())
    assert normalize(arg, CWD, env=_env()).template == "cmd FOO=<cred_path>"
    assert _tier(arg, _env()) not in AUTO


# --- 2. lookalike glob roots are not home, and not less sensitive than before --------


@pytest.mark.parametrize("var", ["$HOMEFOO", "$HOME_x"])
def test_lookalike_glob_root_stays_credential(var: str) -> None:
    cmd = f"ls {var}/.ssh/*"
    assert normalize(cmd, CWD, env=_env()).template == "ls <cred_path>"
    assert _tier(cmd, _env()) not in AUTO


@pytest.mark.parametrize("var", ["$HOMEFOO", "$HOME_x"])
def test_lookalike_glob_root_harmless_tail_is_glob(var: str) -> None:
    assert normalize(f"ls {var}/docs/*", CWD, env=_env()).template == "ls <glob>"


@pytest.mark.parametrize("sub", [".ssh/*", ".aws/*", ".ssh/id_*"])
def test_home_and_brace_home_glob_same_tier(sub: str) -> None:
    plain = f"ls $HOME/{sub}"
    brace = f"ls ${{HOME}}/{sub}"
    assert normalize(brace, CWD, env=_env()).template == "ls <cred_path>"
    assert _tier(brace, _env()) == _tier(plain, _env())
    assert _tier(brace, _env()) not in AUTO


# --- 3. ${HOME}/... never gets a wider template than $HOME/... -----------------------


@pytest.mark.parametrize(
    "tail", ["x", "work/x", ".ssh/id_rsa", ".config/app.toml", "../other", ".ssh/$k"]
)
@pytest.mark.parametrize("verb", ["cat", "ls", "wc", "stat", "rm", "cp -r", "mkdir"])
def test_brace_home_same_template_and_tier_as_plain_home(verb: str, tail: str) -> None:
    plain = f"{verb} $HOME/{tail}"
    brace = f"{verb} ${{HOME}}/{tail}"
    n_plain = normalize(plain, CWD, env=_env())
    n_brace = normalize(brace, CWD, env=_env())
    assert n_brace.template == n_plain.template
    assert _tier(brace, _env()) == _tier(plain, _env())


@pytest.mark.parametrize("raw", ["cat $HOMEFOO/x", "cat ${HOME}x/y", "cat ${X}/x", "cat ${USER}/x"])
def test_lookalikes_stay_literal_and_not_auto(raw: str) -> None:
    template = normalize(raw, CWD, env=_env()).template
    assert template == raw  # the operand is preserved verbatim, not rewritten
    assert _tier(raw, _env()) not in AUTO


# --- 4. records keep the original spelling ------------------------------------------


def test_records_keep_original_brace_spelling() -> None:
    n = normalize("cat ${HOME}/.ssh/id_rsa", CWD, env=_env())
    assert n.placeholders["<cred_path>"] == ["${HOME}/.ssh/id_rsa"]
    g = normalize("ls ${HOME}/.ssh/*", CWD, env=_env())
    assert g.placeholders["<cred_path>"] == ["${HOME}/.ssh/*"]


# --- 5. glob/traversal diagnostics survive the sensitive upgrade ----------------------


@pytest.mark.parametrize("root", ["$HOME", "${HOME}"])
def test_destructive_glob_warning_kept_on_credential_upgrade(root: str) -> None:
    n = normalize(f"rm {root}/.ssh/*", CWD, env=_env())
    assert n.template == "rm <cred_path>"
    assert "glob_in_destructive_position" in n.parse_warnings
    assert _tier(f"rm {root}/.ssh/*", _env()) not in AUTO


def test_destructive_glob_warning_on_etc_glob() -> None:
    n = normalize("rm /etc/*", CWD, env=_env())
    assert "glob_in_destructive_position" in n.parse_warnings


@pytest.mark.parametrize("value", ["$HOME/.ssh/*", "${HOME}/.ssh/*"])
def test_destructive_glob_warning_kept_when_glob_comes_from_env(value: str) -> None:
    env = _env(FOO=value)
    n = normalize("rm $FOO", CWD, env=env)
    assert n.template == "rm <cred_path>"
    assert "glob_in_destructive_position" in n.parse_warnings
    assert _tier("rm $FOO", env) not in AUTO


def test_env_value_probe_leaves_no_metadata_when_discarded() -> None:
    n = normalize("cat $FOO", CWD, env=_env(FOO="${HOME}/../notes"))
    assert n.template == "cat ${HOME}/../notes"
    assert n.placeholders == {}
    assert "path_traversal_resolved" not in n.parse_warnings
    assert _tier("cat $FOO", _env(FOO="${HOME}/../notes")) not in AUTO


def test_env_value_sensitive_record_keeps_supplied_spelling() -> None:
    n = normalize("cat $FOO", CWD, env=_env(FOO="${HOME}/.ssh/id_rsa"))
    assert n.placeholders["<cred_path>"] == ["${HOME}/.ssh/id_rsa"]


def test_non_destructive_verb_has_no_glob_warning() -> None:
    n = normalize("ls ${HOME}/.ssh/*", CWD, env=_env())
    assert "glob_in_destructive_position" not in n.parse_warnings


@pytest.mark.parametrize(
    ("cmd", "placeholder"),
    [
        ("ls $HOME/../.ssh/*", "<cred_path>"),
        ("ls ${HOME}/../.ssh/*", "<cred_path>"),
        ("ls /etc/../etc/*", "<etc_path>"),
    ],
)
def test_traversal_warning_on_sensitive_glob_root(cmd: str, placeholder: str) -> None:
    n = normalize(cmd, CWD, env=_env())
    assert n.template == f"ls {placeholder}"
    assert "path_traversal_resolved" in n.parse_warnings
    # final approval tier: a sensitive glob root is never auto-run
    assert _tier(cmd, _env()) not in AUTO
    if "HOME" in cmd and "{" in cmd:
        assert _tier(cmd, _env()) == _tier(cmd.replace("${HOME}", "$HOME"), _env())
