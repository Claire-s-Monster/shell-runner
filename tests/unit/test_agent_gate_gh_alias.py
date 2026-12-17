"""Agent gate: gh aliases cannot hide a gated merge or approval (#228).

A: `gh alias set|import|delete` is T0 everywhere (``agent_gate_gh_alias``).
B: in a gated repo `gh <alias>` is expanded from the gh config and checked like the command it
stands for; shell aliases, unknown words and an unknowable config fail closed.
"""

from __future__ import annotations

# ruff: noqa: F811  (the imported fixtures are requested by argument name)
import os
from collections.abc import Callable
from pathlib import Path

import pytest

from shell_runner import agent_gate
from shell_runner.agent_gate import (
    CATEGORY_GATED_APPROVE,
    CATEGORY_GATED_MERGE,
    CATEGORY_GH_ALIAS,
)

from .test_agent_gate import _write, gate  # noqa: F401  (fixture)
from .test_agent_gate_approve import (  # noqa: F401  (fixtures)
    EMPTY_POLICY,
    _not,
    _verdict,
    gated,
    nowhere,
    plain,
)

APPROVE_ALIAS = "aliases:\n    ap: pr review --approve\n"


@pytest.fixture
def ghcfg() -> Callable[[str], None]:
    """Write the (isolated, see conftest) gh config.yml."""

    def write(text: str) -> None:
        (Path(os.environ["GH_CONFIG_DIR"]) / "config.yml").write_text(text)

    return write


def _hit(command: str, cwd: Path, category: str, env: dict[str, str] | None = None) -> str:
    v = _verdict(command, cwd, env)
    assert v is not None, command
    assert v.category == category, (command, v)
    return v.reason


# --- A: alias set / import / delete ------------------------------------------------

ALIAS_WRITES = [
    "gh alias set ap 'pr review --approve'",
    "gh alias set --shell x 'echo $1'",
    "gh alias set -s x 'echo $1'",
    "gh alias set --clobber ap 'pr review --approve'",
    "gh alias import -",
    "gh alias import aliases.yml",
    "gh alias import - < aliases.yml",
    "gh alias delete ap",
    "gh alias delete --all",
    "gh -R o/r alias set ap 'pr review --approve'",
    "/usr/bin/gh alias set ap 'pr review --approve'",
    'sh -c "gh alias set x y"',
    "bash -c 'gh alias delete x'",
    "echo hi && gh alias set x y",
    "python3 -c \"import os; os.system('gh alias set x y')\"",
    "sh <<EOF\ngh alias set x y\nEOF",
    "cat <<EOF | sh\ngh alias import -\nEOF",
]


@pytest.mark.parametrize("command", ALIAS_WRITES)
def test_alias_writes_are_t0_in_every_repo(gated: Path, plain: Path, command: str) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)
    _hit(command, plain, CATEGORY_GH_ALIAS)


@pytest.mark.parametrize("command", ALIAS_WRITES)
def test_alias_writes_are_t0_without_a_gated_repo(gate: Path, nowhere: Path, command: str) -> None:
    _hit(command, nowhere, CATEGORY_GH_ALIAS)  # no policy.toml at all
    _write(gate / "policy.toml", EMPTY_POLICY)
    _hit(command, nowhere, CATEGORY_GH_ALIAS)  # a policy with nothing gated


def test_alias_reason_names_the_alias_command(gated: Path) -> None:
    assert "gh alias set" in _hit("gh alias set ap 'pr merge'", gated, CATEGORY_GH_ALIAS)


@pytest.mark.parametrize("command", ["gh alias list", "gh alias", "gh alias --help"])
def test_alias_list_is_allowed(gated: Path, nowhere: Path, command: str) -> None:
    _not(command, gated)
    _not(command, nowhere)


# --- B: alias expansion in a gated repo --------------------------------------------


def test_alias_to_approve_is_gated_approve(gated: Path, nowhere: Path, ghcfg) -> None:
    ghcfg(APPROVE_ALIAS)
    for cwd in (gated, nowhere):
        assert "gh pr review --approve" in _hit("gh ap 5", cwd, CATEGORY_GATED_APPROVE)


def test_alias_to_merge_is_gated_merge(gated: Path, ghcfg) -> None:
    ghcfg("aliases:\n    mg: pr merge\n")
    _hit("gh mg 5 --squash", gated, CATEGORY_GATED_MERGE)
    _hit("gh mg 5 --squash --admin", gated, CATEGORY_GATED_MERGE)


def test_alias_with_placeholders(gated: Path, ghcfg) -> None:
    ghcfg(
        "aliases:\n"
        "    mg: 'pr merge $1 --squash'\n"
        "    rv: 'pr review $1 --approve -R $2'\n"
        "    ap2: 'pr review --approve $1 --body $2'\n"
    )
    _hit("gh mg 5", gated, CATEGORY_GATED_MERGE)
    _hit("gh rv 5 o/r", gated, CATEGORY_GATED_APPROVE)
    _hit("gh ap2 5 LGTM", gated, CATEGORY_GATED_APPROVE)
    _not("gh rv 5 x/y", gated)  # the placeholder names another, ungated repo


def test_alias_placeholder_value_names_the_repo(gated: Path, ghcfg) -> None:
    ghcfg("aliases:\n    rv: 'pr review --approve -R $1'\n")
    _not("gh rv x/y", gated)
    _hit("gh rv o/r", gated, CATEGORY_GATED_APPROVE)


def test_dash_r_before_the_alias(plain: Path, gated: Path, ghcfg) -> None:
    ghcfg(APPROVE_ALIAS)
    _hit("gh -R o/r ap 5", plain, CATEGORY_GATED_APPROVE)
    _hit("gh --repo o/r ap 5", plain, CATEGORY_GATED_APPROVE)
    _hit("gh --repo=o/r ap 5", plain, CATEGORY_GATED_APPROVE)
    _not("gh -R x/y ap 5", gated)


def test_alias_quoted_and_two_space_indent(gated: Path, ghcfg) -> None:
    ghcfg("# gh\nversion: 1\naliases:\n  # mine\n  ap: \"pr review --approve\"\n\n  v: 'pr view'\n")
    _hit("gh ap 5", gated, CATEGORY_GATED_APPROVE)
    _not("gh v 5", gated)


def test_alias_in_a_chain_and_wrappers(gated: Path, ghcfg) -> None:
    ghcfg(APPROVE_ALIAS)
    _hit("echo hi && gh ap 5", gated, CATEGORY_GATED_APPROVE)
    _hit("/usr/bin/gh ap 5", gated, CATEGORY_GATED_APPROVE)
    _hit("sh -c 'gh ap 5'", gated, CATEGORY_GATED_APPROVE)
    _hit("GH_PAGER=cat gh ap 5", gated, CATEGORY_GATED_APPROVE)


def test_alias_expanding_to_an_api_merge(gated: Path, ghcfg) -> None:
    ghcfg("aliases:\n    m: 'api -X PUT repos/o/r/pulls/5/merge'\n")
    _hit("gh m", gated, CATEGORY_GATED_MERGE)


def test_shell_alias_is_t0(gated: Path, plain: Path, ghcfg) -> None:
    ghcfg("aliases:\n    sm: '!gh pr merge $1'\n    ok: '!echo hi'\n")
    assert "shell alias" in _hit("gh sm 5", gated, CATEGORY_GH_ALIAS)
    _hit("gh ok", gated, CATEGORY_GH_ALIAS)
    _hit("gh sm 5", plain, CATEGORY_GH_ALIAS)


def test_unknown_word_is_t0(gated: Path, nowhere: Path, ghcfg) -> None:
    ghcfg(APPROVE_ALIAS)
    assert "unknown" in _hit("gh frobnicate 5", gated, CATEGORY_GH_ALIAS)
    _hit("gh frobnicate", nowhere, CATEGORY_GH_ALIAS)
    _hit("gh -R o/r frobnicate", gated, CATEGORY_GH_ALIAS)


def test_missing_config_means_no_aliases(gated: Path) -> None:
    _hit("gh frobnicate 5", gated, CATEGORY_GH_ALIAS)  # unknown, not "unreadable"
    _not("gh pr view 5", gated)


@pytest.mark.parametrize(
    "text",
    [
        "aliases:\n    ap: |\n      pr review --approve\n",
        "aliases:\n    ap: >\n      pr review --approve\n",
        "aliases: {ap: pr review --approve}\n",
        "aliases:\n    ap: &a pr review\n",
        "aliases:\n    ap: !!str pr review\n",
        "aliases:\n    ap: pr review\n      --approve\n",
        "aliases:\n    ap: 'pr review\n      --approve'\n",
        "aliases:\n  - ap\n",
        "aliases:\n    ap:\n",
    ],
)
def test_unparseable_config_fails_closed_for_alias_words_only(
    gated: Path, ghcfg, text: str
) -> None:
    ghcfg(text)
    assert "cannot be read" in _hit("gh ap 5", gated, CATEGORY_GH_ALIAS)
    _not("gh pr view 5", gated)
    _not("gh issue list", gated)


def test_oversize_config_fails_closed(gated: Path, ghcfg) -> None:
    ghcfg("aliases:\n    v: pr view\n" + "# pad\n" * (agent_gate._MAX_BODY_BYTES // 6 + 10))
    _hit("gh v 5", gated, CATEGORY_GH_ALIAS)
    _not("gh pr view 5", gated)


def test_unreadable_config_fails_closed(gated: Path) -> None:
    (Path(os.environ["GH_CONFIG_DIR"]) / "config.yml").mkdir()  # a directory: OSError
    _hit("gh ap 5", gated, CATEGORY_GH_ALIAS)
    _not("gh pr view 5", gated)


@pytest.mark.parametrize(
    "command",
    [
        "GH_CONFIG_DIR=/x gh ap 5",
        "env GH_CONFIG_DIR=/x gh ap 5",
        "export XDG_CONFIG_HOME=/x; gh ap 5",
        "XDG_CONFIG_HOME=/x; gh ap 5",
        "export GH_CONFIG_DIR=/x && gh ap 5",
        "sh -c 'GH_CONFIG_DIR=/x gh ap 5'",
        "GH_CONFIG_DIR=/x gh frobnicate",
    ],
)
def test_config_location_assigned_in_the_command_is_t0(gated: Path, ghcfg, command: str) -> None:
    ghcfg(APPROVE_ALIAS)
    assert "cannot be known" in _hit(command, gated, CATEGORY_GH_ALIAS)


def test_config_location_assigned_leaves_builtins_alone(gated: Path) -> None:
    _not("GH_CONFIG_DIR=/x gh pr view 5", gated)
    _not("export XDG_CONFIG_HOME=/x; gh issue list", gated)


def test_config_dir_from_the_request_env(gated: Path, tmp_path: Path) -> None:
    other = tmp_path / "other-gh"
    other.mkdir()
    (other / "config.yml").write_text(APPROVE_ALIAS)
    _hit("gh ap 5", gated, CATEGORY_GATED_APPROVE, {"GH_CONFIG_DIR": str(other)})


def test_xdg_config_home_is_used_when_no_gh_config_dir(
    gated: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    xdg = tmp_path / "xdg"
    (xdg / "gh").mkdir(parents=True)
    (xdg / "gh" / "config.yml").write_text(APPROVE_ALIAS)
    monkeypatch.delenv("GH_CONFIG_DIR")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    _hit("gh ap 5", gated, CATEGORY_GATED_APPROVE)


def test_home_config_is_the_last_resort(
    gated: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    (home / ".config" / "gh").mkdir(parents=True)
    (home / ".config" / "gh" / "config.yml").write_text(APPROVE_ALIAS)
    monkeypatch.delenv("GH_CONFIG_DIR")
    _hit("gh ap 5", gated, CATEGORY_GATED_APPROVE, {"HOME": str(home)})


def test_config_is_read_once_per_evaluate(
    gated: Path, ghcfg, monkeypatch: pytest.MonkeyPatch
) -> None:
    ghcfg("aliases:\n    v: pr view\n")
    calls: list[Path] = []
    real = agent_gate._load_gh_aliases

    def counting(path: Path):
        calls.append(path)
        return real(path)

    monkeypatch.setattr(agent_gate, "_load_gh_aliases", counting)
    _not("gh v 1; gh v 2; sh -c 'gh v 3'", gated)
    assert len(calls) == 1


@pytest.mark.parametrize(
    "command",
    [
        "gh pr view 5",
        "gh issue list",
        "gh pr checkout 5",
        "gh api repos/o/r/pulls/5",
        "gh -R o/r pr view 5",
        "gh --version",
        "gh",
        "gh auth status",
        "which gh",
        "pixi add gh extra",
        "echo gh frobnicate",
    ],
)
def test_builtins_and_non_invocations_are_unaffected(gated: Path, ghcfg, command: str) -> None:
    ghcfg(APPROVE_ALIAS)
    _not(command, gated)


def test_builtins_win_over_config_entries(gated: Path, ghcfg) -> None:
    ghcfg("aliases:\n    pr: pr review --approve\n")
    _not("gh pr view 5", gated)


def test_benign_alias_is_allowed(gated: Path, nowhere: Path, ghcfg) -> None:
    ghcfg("aliases:\n    v: pr view\n    il: issue list --limit 5\n")
    for cwd in (gated, nowhere):
        _not("gh v 5", cwd)
        _not("gh il", cwd)


# --- B: not gated => today's behaviour ----------------------------------------------


def test_no_expansion_and_no_unknown_words_when_nothing_is_gated(
    gate: Path, nowhere: Path, ghcfg
) -> None:
    _write(gate / "policy.toml", EMPTY_POLICY)
    ghcfg(APPROVE_ALIAS + "    sm: '!gh pr merge'\n")
    for command in ("gh ap 5", "gh sm 5", "gh frobnicate", "GH_CONFIG_DIR=/x gh ap 5"):
        _not(command, nowhere)


def test_no_expansion_without_a_policy(gate: Path, nowhere: Path, ghcfg) -> None:
    ghcfg(APPROVE_ALIAS)
    _not("gh ap 5", nowhere)
    _not("gh frobnicate", nowhere)


def test_alias_target_outside_the_gated_set_is_allowed(plain: Path, ghcfg) -> None:
    ghcfg(APPROVE_ALIAS)  # plain's origin is x/y: not gated, like `gh pr review --approve`
    _not("gh ap 5", plain)


# --- parser ---------------------------------------------------------------------------

parse = agent_gate._parse_gh_aliases


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", {}),
        ("version: 1\n", {}),
        ("aliases:\n", {}),
        ("aliases: {}\n", {}),
        ("aliases: {}  # none\n", {}),
        ("aliases:\nother: 1\n", {}),
        ("aliases:\n    co: pr checkout\n", {"co": "pr checkout"}),
        ("aliases:\n  co: pr checkout\n  v: pr view\n", {"co": "pr checkout", "v": "pr view"}),
        ("aliases:\n    a: 'it''s'\n", {"a": "it's"}),
        ("aliases:\n    a: 'x # y'\n", {"a": "x # y"}),
        ('aliases:\n    a: "say \\"hi\\" \\\\ ok"\n', {"a": 'say "hi" \\ ok'}),
        ('aliases:\n    a: "x # y"  # note\n', {"a": "x # y"}),
        ("aliases:\n    a: plain value # note\n", {"a": "plain value"}),
        ("aliases:\n    a: pr view\nhosts:\n    h: x\n", {"a": "pr view"}),
        ("# c\n\naliases:  # c\n\n    # c\n    a: b\n\n    c: d\n", {"a": "b", "c": "d"}),
        ("aliases:\n    a: '!gh pr merge $1'\n", {"a": "!gh pr merge $1"}),
        ("aliases:\r\n    a: pr view\r\n", {"a": "pr view"}),
        ("aliases:\n    a: 'x: y'\n", {"a": "x: y"}),
        ("aliases:\n    a: x#y\n", {"a": "x#y"}),
        ("  aliases:\n    a: b\n", {}),  # nested under another key: not the top-level one
    ],
)
def test_parser_accepts(text: str, expected: dict[str, str]) -> None:
    assert parse(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "aliases:\n    a: |\n      x\n",
        "aliases:\n    a: |-\n      x\n",
        "aliases:\n    a: >\n      x\n",
        "aliases: {a: b}\n",
        "aliases: [a]\n",
        "aliases: text\n",
        "aliases:\n    a: &x b\n",
        "aliases:\n    a: *x\n",
        "aliases:\n    a: !!str b\n",
        "aliases:\n    a: !tag b\n",
        "aliases:\n    a: {b: c}\n",
        "aliases:\n    a: [b]\n",
        "aliases:\n    a: b\n      c\n",
        "aliases:\n    a: 'b\n      c'\n",
        'aliases:\n    a: "b\n      c"\n',
        "aliases:\n    a: 'b' c\n",
        'aliases:\n    a: "b\\n"\n',
        "aliases:\n    a: 'unterminated\n",
        "aliases:\n    a:\n",
        "aliases:\n    a:\n        b: c\n",
        "aliases:\n    - a\n",
        "aliases:\n    a: b\n  c: d\n",
        "aliases:\n    a: b\n    a: c\n",
        "aliases:\n\ta: b\n",
        "aliases:\n    'a': b\n",
        "aliases:\n    a b: c\n",
        "aliases:\n    just text\n",
        "{aliases: {a: b}}\n",
        '"aliases":\n    a: b\n',
        "aliases:\n    a: <<: b\n",
    ],
)
def test_parser_fails_closed(text: str) -> None:
    assert parse(text) is None


def test_load_missing_file_is_no_aliases(tmp_path: Path) -> None:
    assert agent_gate._load_gh_aliases(tmp_path / "nope.yml") == {}


def test_load_directory_is_unreadable(tmp_path: Path) -> None:
    assert agent_gate._load_gh_aliases(tmp_path) is None


def test_load_reads_a_file(tmp_path: Path) -> None:
    path = tmp_path / "config.yml"
    path.write_text("aliases:\n    a: b\n")
    assert agent_gate._load_gh_aliases(path) == {"a": "b"}


@pytest.mark.parametrize(
    ("value", "args", "expected"),
    [
        ("pr merge", ["5", "--squash"], ["pr", "merge", "5", "--squash"]),
        # once the placeholders are used up gh appends the rest, like a `$`-free value
        ("pr merge $1", ["5", "--squash"], ["pr", "merge", "5", "--squash"]),
        ("pr merge $1 --squash", ["5"], ["pr", "merge", "5", "--squash"]),
        ("pr review $1 -R $2", ["5", "o/r"], ["pr", "review", "5", "-R", "o/r"]),
        ("pr 'view me'", [], ["pr", "view me"]),
        ("pr merge $1", [], None),  # gh refuses to run it: unresolvable
        ("pr view $2", ["1"], None),
    ],
)
def test_expansion_mirrors_gh(value: str, args: list[str], expected: list[str] | None) -> None:
    assert agent_gate._expand_gh_alias(value, args) == expected


def test_expansion_of_an_unsplittable_value_is_none() -> None:
    assert agent_gate._expand_gh_alias("pr 'merge", []) is None


def test_builtin_list_is_complete() -> None:
    needed = {"alias", "api", "attestation", "auth", "browse", "cache", "codespace"}
    needed |= {"completion", "config", "extension", "gist", "gpg-key", "issue", "label", "org"}
    needed |= {"pr", "project", "release", "repo", "ruleset", "run", "search", "secret"}
    needed |= {"ssh-key", "status", "variable", "workflow", "help", "version", "copilot"}
    needed |= {"preview", "agent-task", "skills", "licenses"}
    assert needed <= agent_gate._GH_BUILTINS
    assert "co" not in agent_gate._GH_BUILTINS  # a default alias, redefinable


# --- review fixes (#230 codex) --------------------------------------------------------


def test_co_is_the_default_alias_for_pr_checkout(gated: Path, ghcfg) -> None:
    _not("gh co 5", gated)  # no config: the default `co: pr checkout`
    ghcfg("aliases:\n    v: pr view\n")
    _not("gh co 5", gated)


def test_co_redefined_in_the_config_is_expanded(gated: Path, ghcfg) -> None:
    ghcfg("aliases:\n    co: pr review --approve\n")
    _hit("gh co 5", gated, CATEGORY_GATED_APPROVE)
    ghcfg("aliases:\n    co: pr merge\n")
    _hit("gh co 5", gated, CATEGORY_GATED_MERGE)
    ghcfg("aliases:\n    co: '!gh pr merge $1'\n")
    _hit("gh co 5", gated, CATEGORY_GH_ALIAS)


def test_co_with_an_unreadable_config_fails_closed(gated: Path) -> None:
    (Path(os.environ["GH_CONFIG_DIR"]) / "config.yml").mkdir()
    _hit("gh co 5", gated, CATEGORY_GH_ALIAS)


def test_alias_chain_is_t0(gated: Path, ghcfg) -> None:
    ghcfg("aliases:\n    ap: pr review --approve\n    chain: ap\n    c2: 'ap $1'\n")
    assert "alias chains" in _hit("gh chain 5", gated, CATEGORY_GH_ALIAS)
    _hit("gh c2 5", gated, CATEGORY_GH_ALIAS)


def test_alias_expanding_to_an_alias_write_is_t0(gated: Path, ghcfg) -> None:
    ghcfg("aliases:\n    bad: alias set x 'pr merge'\n    bad2: 'alias import -'\n")
    _hit("gh bad", gated, CATEGORY_GH_ALIAS)
    _hit("gh bad2", gated, CATEGORY_GH_ALIAS)


LAUNCHERS = [
    "pixi run gh ap 5",
    "pixi exec gh ap 5",
    "uv run gh ap 5",
    "uvx gh ap 5",
    "npx gh ap 5",
    "npm exec gh ap 5",
    "conda run gh ap 5",
    "mamba run -n x gh ap 5",
    "cargo run gh ap 5",
    "poetry run gh ap 5",
    "pipx run gh ap 5",
    "env gh ap 5",
    "nohup gh ap 5",
    "timeout 5 gh ap 5",
    "xargs gh ap 5",
    "sudo gh ap 5",
    "time gh ap 5",
    "nice gh ap 5",
    "command gh ap 5",
    "exec gh ap 5",
    "somewrapper gh pr gh ap 5",
]


@pytest.mark.parametrize("command", LAUNCHERS)
def test_launchers_that_run_gh_are_resolved(gated: Path, ghcfg, command: str) -> None:
    ghcfg(APPROVE_ALIAS)
    _hit(command, gated, CATEGORY_GATED_APPROVE)


@pytest.mark.parametrize("command", [c.replace(" ap 5", " frobnicate") for c in LAUNCHERS[:-1]])
def test_launchers_with_an_unknown_word_are_t0(gated: Path, command: str) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)


@pytest.mark.parametrize(
    "command",
    [
        "echo gh frobnicate",
        "printf 'gh %s' frobnicate",
        "which gh frobnicate",
        "type gh frobnicate",
        "man gh frobnicate",
        "command -v gh frobnicate",
        "whatis gh frobnicate",
        "apropos gh frobnicate",
        "apt install gh frobnicate",
        "brew install gh frobnicate",
        "pixi add gh frobnicate",
        "conda install gh frobnicate",
        "pip install gh frobnicate",
    ],
)
def test_verbs_that_never_execute_their_arguments_are_exempt(gated: Path, command: str) -> None:
    _not(command, gated)


# --- config source ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "HOME=/x gh ap 5",
        "env HOME=/x gh ap 5",
        "export HOME=/x; gh ap 5",
        "env -i gh ap 5",
        "env --ignore-environment gh ap 5",
        "env -u HOME gh ap 5",
        "env -u GH_CONFIG_DIR gh ap 5",
        "env --unset=XDG_CONFIG_HOME gh ap 5",
        "unset GH_CONFIG_DIR; gh ap 5",
        "sh -c 'HOME=/x gh ap 5'",
        "sh <<EOF\nexport HOME=/x\ngh ap 5\nEOF",
    ],
)
def test_config_override_anywhere_is_t0(gated: Path, ghcfg, command: str) -> None:
    ghcfg(APPROVE_ALIAS)
    _hit(command, gated, CATEGORY_GH_ALIAS)


def test_home_in_the_command_leaves_builtins_alone(gated: Path) -> None:
    _not("HOME=/x gh pr view 5", gated)
    _not("cat $HOME/x; gh pr view 5", gated)


def test_relative_config_dir_with_cd_is_t0(gated: Path) -> None:
    (gated / "relcfg").mkdir()
    (gated / "relcfg" / "config.yml").write_text(APPROVE_ALIAS)
    env = {"GH_CONFIG_DIR": "relcfg"}
    _hit("gh ap 5", gated, CATEGORY_GATED_APPROVE, env)
    _hit("cd /tmp && gh ap 5", gated, CATEGORY_GH_ALIAS, env)
    _hit("pushd .. && gh ap 5", gated, CATEGORY_GH_ALIAS, env)


def test_config_cache_is_keyed_on_the_path(gated: Path, ghcfg) -> None:
    ghcfg(APPROVE_ALIAS)
    ctx = agent_gate._make_ctx(str(gated), {}, Path(os.environ["GH_CONFIG_DIR"]))
    first = agent_gate._gh_aliases(ctx)
    ctx.env["GH_CONFIG_DIR"] = str(gated)  # another path: not the cached result
    assert first == {"ap": "pr review --approve"}
    assert agent_gate._gh_aliases(ctx) == {}


# --- YAML shapes -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "aliases:\n    a: b\naliases:\n    c: d\n",
        "---\naliases:\n    a: b\n",
        "aliases:\n    a: b\n---\n",
        "aliases:\n    a: b\n...\n",
        "﻿﻿aliases:\n    a: b\n",
        "﻿---\naliases:\n    a: b\n",
        "aliases:\n    a: b\n\t# tab\n",
        "aliases:\n \tb: c\n",
        "aliases :\n    a: b\n",
        "'aliases':\n    a: b\n",
        "%YAML 1.2\naliases:\n    a: b\n",
        "aliases:\n    a: b     c: d\n",
        "aliases:\n    a: b\x0b    c: d\n",
        "aliases:\n    a: b\x00\n",
    ],
)
def test_parser_fails_closed_on_odd_shapes(text: str) -> None:
    assert parse(text) is None


def test_parser_reads_a_plain_bom() -> None:
    assert parse("﻿aliases:\n    a: pr view\n") == {"a": "pr view"}


def test_duplicate_aliases_key_is_t0_end_to_end(gated: Path, ghcfg) -> None:
    ghcfg("aliases:\n    v: pr view\naliases:\n    ap: pr review --approve\n")
    _hit("gh v 5", gated, CATEGORY_GH_ALIAS)
    _not("gh pr view 5", gated)


# --- -R=o/r and friends ------------------------------------------------------------------


@pytest.mark.parametrize("flag", ["-R=o/r", "-Ro/r", "--repo=o/r", "-R o/r", "--repo o/r"])
def test_repo_flag_forms_name_the_repo(gated: Path, plain: Path, ghcfg, flag: str) -> None:
    ghcfg(APPROVE_ALIAS + "    mg: pr merge\n")
    for cwd in (gated, plain):
        _hit(f"gh pr merge 5 {flag}", cwd, CATEGORY_GATED_MERGE)
        _hit(f"gh pr review 5 --approve {flag}", cwd, CATEGORY_GATED_APPROVE)
        _hit(f"gh ap 5 {flag}", cwd, CATEGORY_GATED_APPROVE)
        _hit(f"gh mg 5 {flag}", cwd, CATEGORY_GATED_MERGE)


@pytest.mark.parametrize("flag", ["-R=x/y", "-Rx/y", "--repo=x/y"])
def test_repo_flag_forms_name_another_repo(gated: Path, ghcfg, flag: str) -> None:
    ghcfg(APPROVE_ALIAS)
    _not(f"gh pr merge 5 {flag}", gated)
    _not(f"gh pr review 5 --approve {flag}", gated)
    _not(f"gh ap 5 {flag}", gated)


def test_opt_value_strips_the_equals_of_a_short_option() -> None:
    assert agent_gate._opt_value(["-R=o/r"], 0, "-R", "--repo") == "o/r"
    assert agent_gate._opt_value(["-Ro/r"], 0, "-R", "--repo") == "o/r"
    assert agent_gate._opt_value(["--repo=o/r"], 0, "-R", "--repo") == "o/r"


# --- stdin scripts, heredocs, alias-write variants ------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "bash -s <<EOF\ngh ap 5\nEOF",
        "sh <<EOF\ngh -R o/r ap 5\nEOF",
        "sh <<< 'gh ap 5'",
        'bash <<< "gh frobnicate"',
        "echo 'gh ap 5' | sh",
        "printf 'gh ap 5\\n' | bash -s",
        "echo 'gh ap 5' | sh -s -- x",
        "cat <<EOF | sh\ngh ap 5\nEOF",
        "python3 - <<EOF\nimport os\nos.system('gh ap 5')\nEOF",
        "echo 'gh ap 5' | . /dev/stdin",
        "echo 'gh ap 5' | source /dev/stdin",
        "cat <<EOF\ngh ap 5\nEOF",  # any heredoc text is judged as the other hidden scans do
    ],
)
def test_hidden_or_stdin_gh_word_is_t0_while_gated(gated: Path, ghcfg, command: str) -> None:
    ghcfg("aliases:\n    v: pr view\n")  # even a benign alias is not resolved in hidden text
    _hit(command, gated, CATEGORY_GH_ALIAS)


@pytest.mark.parametrize(
    "command",
    [
        "sh <<EOF\ngh pr view 5\nEOF",
        "echo 'gh pr view 5' | sh",
        "bash script.sh && gh v 5",
    ],
)
def test_builtins_and_plain_text_are_not_t0(gated: Path, ghcfg, command: str) -> None:
    ghcfg("aliases:\n    v: pr view\n")
    _not(command, gated)


def test_hidden_gh_word_is_allowed_when_nothing_is_gated(gate: Path, nowhere: Path) -> None:
    _write(gate / "policy.toml", EMPTY_POLICY)
    _not("sh <<EOF\ngh ap 5\nEOF", nowhere)
    _not("echo 'gh ap 5' | sh", nowhere)


ALIAS_WRITE_VARIANTS = [
    "gh alias set --clobber x 'pr merge'",
    "gh  alias   set x y",
    "gh alias \\\n  set x y",
    "gh \\\n alias set x y",
    "gh alias import --clobber -",
    "gh alias delete --all",
    "sh <<EOF\ngh alias set --clobber x y\nEOF",
    "sh <<EOF\ngh  alias   set x y\nEOF",
    "sh <<EOF\ngh alias \\\n  set x y\nEOF",
    "bash <<< 'gh alias \\\n set x y'",
    "cat <<EOF | sh\ngh alias delete x\nEOF",
]


@pytest.mark.parametrize("command", ALIAS_WRITE_VARIANTS)
def test_alias_write_variants_are_t0_everywhere(gated: Path, plain: Path, command: str) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)
    _hit(command, plain, CATEGORY_GH_ALIAS)


def test_printed_alias_write_is_a_known_fail_closed_false_positive(
    gated: Path, plain: Path
) -> None:
    command = "python -c 'print(\"gh alias set\")'"
    _hit(command, gated, CATEGORY_GH_ALIAS)
    _hit(command, plain, CATEGORY_GH_ALIAS)


# --- argv reconstruction -----------------------------------------------------------------


def test_double_dash_before_the_alias_is_t0(gated: Path, ghcfg) -> None:
    ghcfg(APPROVE_ALIAS)
    _hit("gh -- ap 5", gated, CATEGORY_GH_ALIAS)
    _hit("gh -R o/r -- ap 5", gated, CATEGORY_GH_ALIAS)


def test_unresolved_placeholder_is_t0(gated: Path, ghcfg) -> None:
    ghcfg("aliases:\n    mg: 'pr merge $1'\n    two: 'pr merge $1 $2'\n")
    assert "cannot be parsed" in _hit("gh mg", gated, CATEGORY_GH_ALIAS)
    _hit("gh two 5", gated, CATEGORY_GH_ALIAS)
    _hit("gh mg 5", gated, CATEGORY_GATED_MERGE)


def test_double_dash_after_the_alias_is_an_argument(gated: Path, ghcfg) -> None:
    ghcfg("aliases:\n    mg: pr merge\n")
    _hit("gh mg -- 5", gated, CATEGORY_GATED_MERGE)
