"""Agent gate: gh aliases and extensions cannot hide a gated merge or approval (#228).

FAIL CLOSED, nothing is resolved (the gh config is never read):
A: `gh alias set|import|delete` and writes to a gh config.yml are T0 everywhere
   (``agent_gate_gh_alias``), whether or not anything is gated.
B: while the gated set is non-empty, `gh <word>` whose word is not a gh root command (an
   alias, an extension, a typo) is refused as a gated operation, and so is dynamic dispatch
   that may run gh. Every span of text is judged on its own; the text walk is linear.
"""

from __future__ import annotations

# ruff: noqa: F811  (the imported fixtures are requested by argument name)
import time
from pathlib import Path

import pytest

from shell_runner import agent_gate
from shell_runner.agent_gate import (
    CATEGORY_GATED_APPROVE,
    CATEGORY_GATED_MERGE,
    CATEGORY_GATED_REF,
    CATEGORY_GH_ALIAS,
    CATEGORY_PUSH,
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


def _hit(command: str, cwd: Path, category: str, env: dict[str, str] | None = None) -> str:
    v = _verdict(command, cwd, env)
    assert v is not None, command
    assert v.category == category, (command, v)
    return v.reason


# --- A: alias writes, every repo ----------------------------------------------------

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
    "gh -Ro/r alias set ap 'pr review --approve'",
    "/usr/bin/gh alias set ap 'pr review --approve'",
    'sh -c "gh alias set x y"',
    "bash -c 'gh alias delete x'",
    "echo hi && gh alias set x y",
    "python3 -c \"import os; os.system('gh alias set x y')\"",
    "sh <<EOF\ngh alias set x y\nEOF",
    "cat <<EOF | sh\ngh alias import -\nEOF",
    "sudo gh alias set x y",
    "env GH_PAGER=cat gh alias set x y",
    "xargs gh alias delete <<< x",
    "ssh host 'gh alias set x y'",
    "gh alias $VERB x y",
    "gh $SUB set x y",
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


ALIAS_WRITE_VARIANTS = [
    "gh alias set --clobber x 'pr merge'",
    "gh  alias   set x y",
    "gh alias \\\n  set x y",
    "gh \\\n alias set x y",
    "gh alias import --clobber -",
    "sh <<EOF\ngh alias set --clobber x y\nEOF",
    "sh <<EOF\ngh  alias   set x y\nEOF",
    "sh <<EOF\ngh alias \\\n  set x y\nEOF",
    "bash <<< 'gh alias \\\n set x y'",
    "cat <<EOF | sh\ngh alias delete x\nEOF",
    # a visible printed copy must not vouch for the hidden one (round 2: aggregate counts)
    "echo 'gh alias set x y'; sh <<EOF\ngh alias set x y\nEOF",
]


@pytest.mark.parametrize("command", ALIAS_WRITE_VARIANTS)
def test_alias_write_variants_are_t0_everywhere(gated: Path, plain: Path, command: str) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)
    _hit(command, plain, CATEGORY_GH_ALIAS)


@pytest.mark.parametrize(
    "command",
    [
        "echo gh alias set x y",
        "echo 'gh alias set x y'",
        "printf '%s\\n' 'gh alias delete x'",
        "which gh alias set",
        "grep 'gh alias set' notes.md",
        "git commit -m 'block gh alias set'",
        "gh pr comment 5 --body 'please run gh alias set'",
    ],
)
def test_printed_or_named_alias_write_is_not_flagged(
    gated: Path, plain: Path, command: str
) -> None:
    """`gh` is not the executable token here and the text is not fed to an interpreter."""
    _not(command, plain)
    _not(command, gated)


@pytest.mark.parametrize(
    "command", ["echo 'gh alias set x y' | sh", "printf 'gh alias set x y' | bash -s"]
)
def test_printed_alias_write_fed_to_a_shell_is_t0(plain: Path, command: str) -> None:
    _hit(command, plain, CATEGORY_GH_ALIAS)


def test_printed_alias_write_in_inline_code_is_a_known_fail_closed_false_positive(
    gated: Path, plain: Path
) -> None:
    command = "python -c 'print(\"gh alias set\")'"
    _hit(command, gated, CATEGORY_GH_ALIAS)
    _hit(command, plain, CATEGORY_GH_ALIAS)


@pytest.mark.parametrize(
    "command",
    [
        "echo 'aliases:' >> ~/.config/gh/config.yml",
        "printf 'aliases:\\n  v: pr merge\\n' > $GH_CONFIG_DIR/config.yml",
        "cp evil.yml ~/.config/gh/config.yml",
        "tee -a /home/u/.config/gh/config.yml < evil.yml",
        "sed -i 's/x/y/' ~/.config/gh/config.yml",
    ],
)
def test_gh_config_writes_are_t0_everywhere(
    gate: Path, nowhere: Path, plain: Path, command: str
) -> None:
    _hit(command, plain, CATEGORY_GH_ALIAS)
    _write(gate / "policy.toml", EMPTY_POLICY)
    _hit(command, nowhere, CATEGORY_GH_ALIAS)


def test_reading_the_gh_config_is_allowed(gated: Path) -> None:
    _not("cat ~/.config/gh/config.yml", gated)
    _not("grep aliases ~/.config/gh/config.yml", gated)


# --- B: unknown command words are gated ---------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "gh ap 5",
        "gh co 5",  # gh's default alias: still an alias, not resolved
        "gh frobnicate",
        "gh -R o/r ap 5",
        "gh --repo=o/r ap 5",
        "gh -Ro/r ap 5",
        "gh --hostname github.com ap 5",
        "gh dash",  # an extension
        "gh $SUB 5",
        "/usr/bin/gh ap 5",
        "GH_PAGER=cat gh ap 5",
        "echo hi && gh ap 5",
        "sh -c 'gh ap 5'",
    ],
)
def test_unknown_command_word_is_gated(
    gated: Path, plain: Path, nowhere: Path, command: str
) -> None:
    for cwd in (gated, plain, nowhere):
        reason = _hit(command, cwd, CATEGORY_GH_ALIAS)
        assert "treated as a gated operation" in reason, reason


def test_unknown_word_reason_names_the_word(gated: Path) -> None:
    assert "'frobnicate' is not a gh command" in _hit("gh frobnicate", gated, CATEGORY_GH_ALIAS)


@pytest.mark.parametrize(
    "command",
    [
        "gh -- ap 5",
        "gh -R o/r -- ap 5",
        "gh -R",  # a value option with no value: incomplete
        "gh --repo",
        "gh -R o/r --hostname",
        # Cobra takes the word after an unknown option as its value (sourcery, #230)
        "gh --template pr ap 5",
        "gh --foo x pr merge 5",
        "gh -x pr view 5",
    ],
)
def test_ambiguous_or_incomplete_gh_is_gated(gated: Path, command: str) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)


def test_unknown_option_before_an_alias_write_is_t0_everywhere(plain: Path) -> None:
    _hit("gh --foo x alias set y z", plain, CATEGORY_GH_ALIAS)


@pytest.mark.parametrize(
    "command",
    [
        "gh pr view 5",
        "gh issue list",
        "gh pr checkout 5",
        "gh api repos/o/r/pulls/5",
        "gh -R o/r pr view 5",
        "gh -R=o/r pr view 5",
        "gh --hostname github.com pr view 5",
        "gh --version",
        "gh",
        "gh -R o/r",
        "gh auth status",
        "gh pr view 5 -- x",
        "which gh",
        "pixi add gh extra",
        "echo gh frobnicate",
        "for n in 1 2; do gh pr view $n; done",
        "if gh pr view 5; then echo ok; fi",
        "X=$(gh pr view 5 --json url -q .url); echo $X",
        "gh pr create --title t --body 'try gh dash or gh frob'",
        "git commit -m 'gh frobnicate'",
        "sh <<EOF\ngh pr view 5\nEOF",
        "echo 'gh pr view 5' | sh",
        "bash script.sh && gh pr view 5",
    ],
)
def test_builtins_and_non_invocations_are_unaffected(gated: Path, command: str) -> None:
    _not(command, gated)


def test_the_gh_config_is_never_read(gated: Path, tmp_path: Path) -> None:
    """A config defining the word (even root-indented YAML, round 2) changes nothing."""
    cfg = tmp_path / "ghcfg"
    cfg.mkdir()
    (cfg / "config.yml").write_text("  aliases:\n    v: pr view\naliases:\n    co: pr checkout\n")
    env = {"GH_CONFIG_DIR": str(cfg)}
    _hit("gh v 5", gated, CATEGORY_GH_ALIAS, env)
    _hit("gh co 5", gated, CATEGORY_GH_ALIAS, env)
    assert not hasattr(agent_gate, "_parse_gh_aliases")
    assert not hasattr(agent_gate, "_GH_TEXT_RE")


@pytest.mark.parametrize(
    "command",
    [
        "pixi run gh ap 5",
        "pixi exec gh ap 5",
        "uv run gh ap 5",
        "uvx gh ap 5",
        "npx gh ap 5",
        "npm exec gh ap 5",
        "conda run gh ap 5",
        "mamba run -n x gh ap 5",
        "poetry run gh ap 5",
        "env gh ap 5",
        "env -i gh ap 5",
        "nohup gh ap 5",
        "timeout 5 gh ap 5",
        "xargs gh ap 5",
        "xargs -I{} gh ap {}",
        "sudo gh ap 5",
        "time gh ap 5",
        "nice -n 5 gh ap 5",
        "command gh ap 5",
        "exec gh ap 5",
        "somewrapper gh pr gh ap 5",
        "find . -exec gh ap {} \\;",
        "ssh host 'gh ap 5'",
        "find . -exec sh -c 'gh ap 5' \\;",
    ],
)
def test_launchers_that_run_gh_are_gated(gated: Path, command: str) -> None:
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
        "grep gh frobnicate",
        "cat gh frobnicate",
    ],
)
def test_verbs_that_never_execute_their_arguments_are_exempt(gated: Path, command: str) -> None:
    _not(command, gated)


# --- B: round 2 bypass shapes now come out gated --------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        # the config rewritten earlier in the same command line (TOCTOU)
        "printf 'aliases:\\n  v: pr merge\\n' > $GH_CONFIG_DIR/config.yml; gh v 5",
        "cp evil.yml ~/.config/gh/config.yml && gh v 5",
        # env / cd / HOME / GH_CONFIG_DIR changed at run time
        "HOME=/x gh v 5",
        "env HOME=/x gh v 5",
        "export GH_CONFIG_DIR=/x; gh v 5",
        "env -u GH_CONFIG_DIR gh v 5",
        "cd /tmp && gh v 5",
        "sh -c 'cd /tmp; GH_CONFIG_DIR=. gh v 5'",
        # hidden text next to a visible copy (aggregate counts no longer vouch)
        "git commit -m 'gh v' && sh <<EOF\ngh v 5\nEOF",
        "echo 'gh v 5'; bash <<< 'gh v 5'",
        "gh pr comment 1 --body 'gh v 5' && echo 'gh v 5' | sh",
        # quoted alias names in hidden text
        "sh <<EOF\ngh 'v' 5\nEOF",
        'sh <<EOF\n"gh" "v" 5\nEOF',
        "python3 - <<EOF\nimport os\nos.system('gh v 5')\nEOF",
        "python3 -c \"import os; os.system('gh v 5')\"",
    ],
)
def test_round_two_bypasses_are_gated(gated: Path, command: str) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)


@pytest.mark.parametrize(
    "command",
    [
        "G=$(command -v gh); $G ap 5",
        "$(which gh) pr view 5",
        "`which gh` pr view 5",
        '"${GH:-gh}" pr view 5',
        "read G <<< gh; $G pr view 5",
        'eval "$CMD"; gh pr view 5',
        "eval $(echo gh ap 5)",
        'sh -c "$CMD" && gh pr view 5',
        'bash -c "$(echo gh ap 5)"',
        "sudo $G pr view 5; echo gh",
        "sh <<EOF\n$G ap 5\nEOF\necho gh",
        "echo '$G ap 5' | sh; echo gh",
    ],
)
def test_dynamic_dispatch_is_gated_when_gh_is_named(gated: Path, command: str) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)


@pytest.mark.parametrize(
    "command",
    [
        "$EDITOR notes.md",
        '"$PY" -m pytest',
        'eval "$(ssh-agent -s)"',
        'sh -c "$CMD"',
        "G=gh; $G pr view 5",  # a known value is substituted
    ],
)
def test_dynamic_dispatch_without_gh_is_unchanged(gated: Path, command: str) -> None:
    _not(command, gated)


def test_known_variable_naming_an_alias_is_gated(gated: Path) -> None:
    _hit("G=gh; $G ap 5", gated, CATEGORY_GH_ALIAS)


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
        "echo 'gh ap 5' | . /dev/stdin",
        "echo 'gh ap 5' | source /dev/stdin",
        "cat <<EOF\ngh ap 5\nEOF",  # any heredoc text is judged (fail closed)
        'sh <<EOF\necho "$(gh ap 5)"\nEOF',
    ],
)
def test_hidden_or_stdin_gh_word_is_gated(gated: Path, command: str) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)


def test_unterminated_quote_naming_gh_is_gated(gated: Path) -> None:
    _hit("sh <<EOF\ngh pr view 'x\nEOF", gated, CATEGORY_GH_ALIAS)


@pytest.mark.parametrize(
    "command",
    [
        "cat <<EOF > out.txt\nX=$(gh pr view 5)\nEOF",
        "sh <<EOF\nX=$(gh pr view 5); echo $X\nEOF",
        # a word only guessed to be code (it names a review route) is no dispatch
        "gh api graphql -f query='mutation($e: PullRequestReviewEvent!) "
        "{ addPullRequestReview(input:{event: $e}) { clientMutationId } }' -f e=COMMENT",
    ],
)
def test_substitutions_in_walked_text_are_not_dispatch(gated: Path, command: str) -> None:
    _not(command, gated)


# --- round 3 (codex): each bypass fails closed ---------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "gh extension exec dash",  # H1: runs an installed extension
        "gh extension exec $X 5",
        "gh -R o/r extension exec dash",
        "gh ext exec dash",  # `ext` is not a root command word
        "sh <<EOF\ngh extension exec dash\nEOF",
    ],
)
def test_extension_exec_is_gated(gated: Path, command: str) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)


@pytest.mark.parametrize("command", ["gh extension list", "gh extension --help"])
def test_extension_listing_is_allowed(gated: Path, command: str) -> None:
    _not(command, gated)


@pytest.mark.parametrize(
    "command",
    [
        "env -S 'gh ap 5'",  # H2: env -S splits its text into the command
        "env -S'gh ap 5'",
        "env --split-string='gh ap 5'",
        "env --split-string 'gh ap 5'",
        "env -iS 'gh ap 5'",
        "env -i -S 'GH_PAGER=cat gh ap 5'",
        "env -S 'gh $SUB 5'",  # not static: env expands ${..} itself
        "env -S 'g\\h ap 5'",
        "sh <<EOF\nenv -S 'gh ap 5'\nEOF",
    ],
)
def test_env_split_string_is_judged(gated: Path, command: str) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)


def test_env_split_string_runs_the_full_policy(gated: Path, plain: Path) -> None:
    _hit("env -S 'gh pr merge 5'", gated, CATEGORY_GATED_MERGE)
    _hit("env -S 'gh alias set x y'", plain, CATEGORY_GH_ALIAS)
    _not("env -S 'gh pr view 5'", gated)


def test_env_split_helper() -> None:
    split = agent_gate._gh_env_split
    assert split(["env", "-S", "gh pr view"]) == (["env", "gh", "pr", "view"], None)
    assert split(["env", "-iSgh pr"]) == (["env", "-i", "gh", "pr"], None)
    assert split(["env", "-u", "X", "gh"]) == (["env", "-u", "X", "gh"], None)
    assert split(["env", "-S", "gh '$x'"])[1] == "gh '$x'"


@pytest.mark.parametrize(
    "command",
    [
        "xargs gh pr view",  # H3: the argv comes from input
        "echo 5 | xargs gh pr view",
        "echo 5 | xargs -n1 gh pr",
        "parallel gh pr view ::: 1 2",
        "find . -name x -exec gh pr view {} \\;",
        "find . -execdir gh pr view {} +",
        "fd x -x gh pr view",
        "sh <<EOF\nxargs gh pr view\nEOF",
    ],
)
def test_arguments_from_input_are_gated(gated: Path, command: str) -> None:
    reason = _hit(command, gated, CATEGORY_GH_ALIAS)
    assert "arguments come from input" in reason, reason


def test_alias_from_input_is_t0_everywhere(plain: Path) -> None:
    _hit("echo set x y | xargs gh alias", plain, CATEGORY_GH_ALIAS)


def test_arguments_from_input_without_a_gated_repo(gate: Path, nowhere: Path) -> None:
    _not("echo 5 | xargs gh pr view", nowhere)


@pytest.mark.parametrize(
    "command",
    [
        # H4: quotes, backslashes and line continuations reveal the name to the shell
        "sh <<EOF\ng''h ap 5\nEOF",
        'sh <<EOF\n"g"h ap 5\nEOF',
        "sh <<EOF\ng\\h ap 5\nEOF",
        "sh <<EOF\ng\\\nh ap 5\nEOF",
        "echo 'g\"\"h ap 5' | sh",
        "g''h ap 5",
        '"g"h ap 5',
        "g\\h ap 5",
        "$G ap 5; echo g''h",  # the obfuscated name still counts as naming gh
    ],
)
def test_obfuscated_gh_name_is_seen(gated: Path, command: str) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)


def test_gh_named_in_is_shell_aware() -> None:
    named = agent_gate._gh_named_in
    assert named("g''h x") and named('"g"h x') and named("g\\h x") and named("g\\\nh x")
    assert not named("echo high") and not named("a.gh x")


@pytest.mark.parametrize(
    "command",
    [
        # H5: an expansion anywhere in eval / sh -c text or the command name
        'eval "g$X ap 5"; echo gh',
        'eval "gh pr $SUB 5"',
        'sh -c "gh pr $SUB 5"',
        'bash -c "x; $(echo gh) ap 5"',
        '"g${X}" ap 5; echo gh',
        'sh <<EOF\neval "gh \\$SUB 5"\nEOF',
    ],
)
def test_expansion_anywhere_in_dispatch_is_gated(gated: Path, command: str) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)


@pytest.mark.parametrize(
    "command",
    [
        "echo 'gh ap 5' | sh /dev/stdin",  # H6: stdin-backed script operands
        "echo 'gh ap 5' | bash /dev/fd/0",
        "echo 'gh ap 5' | bash /proc/self/fd/0",
        "echo 'gh ap 5' | bash -",
        "echo 'gh ap 5' | bash -es",
        "echo 'gh ap 5' | bash -o pipefail",
        "echo 'gh ap 5' | bash -- /dev/stdin",
    ],
)
def test_stdin_script_operands_are_read(gated: Path, command: str) -> None:
    _hit(command, gated, CATEGORY_GH_ALIAS)


def test_a_script_file_operand_is_not_stdin(gated: Path) -> None:
    _not("echo 'gh ap 5' > notes.txt; bash script.sh", gated)


def test_recovered_commands_get_the_full_policy(gated: Path, plain: Path) -> None:
    """H7: a gh call recovered from text is judged like a parsed one (its directory is not
    known, so a cwd-derived target is UNKNOWN)."""
    _hit("sh <<EOF\ngh repo sync\nEOF", plain, CATEGORY_PUSH)
    _hit("echo 'gh api -X PATCH repos/o/r/git/refs/heads/x' | sh", plain, CATEGORY_GATED_REF)
    _hit("echo 'GH_REPO=o/r gh pr merge 5' | sh", plain, CATEGORY_GATED_MERGE)
    _hit("python3 -c \"import os; os.system('gh repo sync')\"", plain, CATEGORY_PUSH)


def test_parsed_commands_are_not_judged_twice(gated: Path, plain: Path) -> None:
    """A parsed call keeps the verdict of its real directory (no UNKNOWN re-judging)."""
    _not("gh pr merge 5", plain)
    _not("gh pr merge 5 2>/dev/null", plain)
    _not("sh -c 'gh pr merge 5 -R x/y'", gated)
    _not("sh <<EOF\ngh pr view 5\nEOF", gated)


@pytest.mark.parametrize(
    ("command", "env"),
    [
        # M1: GH_CONFIG_DIR set in the command or the request env
        ("export GH_CONFIG_DIR=/tmp/c; echo 'aliases:' >> /tmp/c/config.yml", None),
        ("GH_CONFIG_DIR=/tmp/c gh pr view 5; cp x /tmp/c/hosts.yml", None),
        ("echo 'aliases:' >> /tmp/c/config.yml; export GH_CONFIG_DIR=/tmp/c/", None),
        ("tee /tmp/c/config.yml < evil.yml", {"GH_CONFIG_DIR": "/tmp/c"}),
        ("export GH_CONFIG_DIR=~/cfg; cp x ~/cfg/config.yml", None),
    ],
)
def test_custom_gh_config_dir_writes_are_t0_everywhere(
    plain: Path, command: str, env: dict[str, str] | None
) -> None:
    _hit(command, plain, CATEGORY_GH_ALIAS, env)


def test_config_yml_elsewhere_is_not_a_gh_config(plain: Path) -> None:
    _not("echo x >> /tmp/c/config.yml", plain)
    v = _verdict("echo x >> /tmp/other/config.yml", plain, {"GH_CONFIG_DIR": "/tmp/c"})
    assert v is None, v


def test_nested_texts_dedup_against_code() -> None:
    """M2: a guessed text already scanned as code is not scanned again (set membership)."""
    ctx = agent_gate._make_ctx("/", {}, Path("/nonexistent-gate"))
    cp = agent_gate.analyze("foo", cwd="/")[0]
    words = ["foo", "$(git push y)", "git push y", "git push z", "git push z"]
    code, guessed = agent_gate._nested_texts(cp, words, ctx)
    assert code == ["git push y"]
    assert guessed == ["git push z"]


@pytest.mark.parametrize(
    "command", ["gh --version >f", "gh --version 2>/dev/null", "gh pr view 5 >out 2>&1"]
)
def test_redirections_are_not_arguments(gated: Path, command: str) -> None:
    _not(command, gated)  # M3: a redirection operand is not the command word


def test_redirection_operand_cannot_mask_the_command_word(gated: Path) -> None:
    _hit("sh <<EOF\ngh >pr ap 5\nEOF", gated, CATEGORY_GH_ALIAS)
    _hit("gh 2 >f", gated, CATEGORY_GH_ALIAS)  # `2` is an argument here, not an fd


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("gh --version 2>/dev/null; echo hi >f", [{2}, set()]),
        ("echo 2 >f", [set()]),  # `2` is an argument
        # one `2>` in the text for two candidates: which is the fd is unknown, keep both
        ("gh --version 2>/dev/null; echo 2 >f", [set(), set()]),
    ],
)
def test_fd_words(command: str, expected: list[set[int]]) -> None:
    tokens = agent_gate._tokenize(command)
    assert tokens is not None
    assert agent_gate._fd_words(tokens, command) == expected


# --- not gated: today's behaviour --------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "gh ap 5",
        "gh frobnicate",
        "gh -- ap 5",
        "HOME=/x gh ap 5",
        "$(which gh) ap 5",
        "sh <<EOF\ngh ap 5\nEOF",
        "echo 'gh ap 5' | sh",
    ],
)
def test_nothing_is_gated_without_a_gated_repo(gate: Path, nowhere: Path, command: str) -> None:
    _not(command, nowhere)  # no policy
    _write(gate / "policy.toml", EMPTY_POLICY)
    _not(command, nowhere)


# --- -R=o/r and friends ------------------------------------------------------------------


@pytest.mark.parametrize("flag", ["-R=o/r", "-Ro/r", "--repo=o/r", "-R o/r", "--repo o/r"])
def test_repo_flag_forms_name_the_repo(gated: Path, plain: Path, flag: str) -> None:
    for cwd in (gated, plain):
        _hit(f"gh pr merge 5 {flag}", cwd, CATEGORY_GATED_MERGE)
        _hit(f"gh pr review 5 --approve {flag}", cwd, CATEGORY_GATED_APPROVE)


@pytest.mark.parametrize("flag", ["-R=x/y", "-Rx/y", "--repo=x/y"])
def test_repo_flag_forms_name_another_repo(gated: Path, flag: str) -> None:
    _not(f"gh pr merge 5 {flag}", gated)
    _not(f"gh pr review 5 --approve {flag}", gated)


def test_opt_value_strips_the_equals_of_a_short_option() -> None:
    assert agent_gate._opt_value(["-R=o/r"], 0, "-R", "--repo") == "o/r"
    assert agent_gate._opt_value(["-Ro/r"], 0, "-R", "--repo") == "o/r"
    assert agent_gate._opt_value(["--repo=o/r"], 0, "-R", "--repo") == "o/r"


# --- tokenizer and helpers -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("gh pr view 5", [["gh", "pr", "view", "5"]]),
        ("a; b && c | d", [["a"], ["b"], ["c"], ["d"]]),
        ('gh \'p r\' "v\\"w"', [["gh", "p r", 'v"w']]),
        ("gh \\\n alias set", [["gh", "alias", "set"]]),
        ("echo x # gh ap\ngh pr", [["echo", "x"], ["gh", "pr"]]),
        ("$(which gh) ap", [["$(…)"], ["which", "gh"], ["ap"]]),
        ("X=$(gh pr view)", [["X=$(…)"], ["gh", "pr", "view"]]),
        ("`which gh` ap", [["$(…)"], ["which", "gh"], ["ap"]]),
        # redirections stay out of the words (round 3, M3)
        ("gh pr view 5 2>/dev/null", [["gh", "pr", "view", "5"]]),
        ("gh >pr ap 5", [["gh", "ap", "5"]]),
        ("gh --version 2>&1 >f", [["gh", "--version"]]),
    ],
)
def test_gh_spans(text: str, expected: list[list[str]]) -> None:
    assert [s.words for s in agent_gate._gh_spans(text)] == expected


def test_gh_spans_keep_redirection_operands_apart() -> None:
    spans = agent_gate._gh_spans("bash <<< 'gh ap 5' 2>err")
    assert spans[0].words == ["bash"]
    assert spans[0].redirects == ["gh ap 5", "err"]


def test_gh_spans_unterminated_quote_is_incomplete() -> None:
    spans = agent_gate._gh_spans("gh pr view 'x y")
    assert spans[-1].words == ["gh", "pr", "view", "x y"]
    assert spans[-1].complete is False


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (["pr", "view"], (0, None)),
        (["-R", "o/r", "pr"], (2, None)),
        (["-Ro/r", "pr"], (1, None)),
        (["--repo=o/r", "pr"], (1, None)),
        (["--hostname", "h", "-R", "o/r", "ap"], (4, None)),
        (["--version"], (None, None)),
        (["-h", "pr"], (1, None)),
        (["-R=o/r", "pr"], (1, None)),
        (["--hostname=h", "pr"], (1, None)),
        ([], (None, None)),
    ],
)
def test_gh_command_word(args: list[str], expected: tuple[int | None, str | None]) -> None:
    assert agent_gate._gh_command_word(args) == expected


@pytest.mark.parametrize(
    "args",
    [["--", "pr"], ["-R"], ["-R", "o/r", "--repo"], ["--template", "pr", "ap"], ["-x", "pr"]],
)
def test_gh_command_word_problems(args: list[str]) -> None:
    index, problem = agent_gate._gh_command_word(args)
    assert index is None
    assert problem


def test_builtin_list_is_complete() -> None:
    needed = {"alias", "api", "attestation", "auth", "browse", "cache", "codespace"}
    needed |= {"completion", "config", "extension", "gist", "gpg-key", "issue", "label", "org"}
    needed |= {"pr", "project", "release", "repo", "ruleset", "run", "search", "secret"}
    needed |= {"ssh-key", "status", "variable", "workflow", "help", "version", "copilot"}
    needed |= {"preview", "agent-task", "skills", "licenses"}
    assert needed <= agent_gate._GH_BUILTINS
    assert "co" not in agent_gate._GH_BUILTINS  # a default alias


# --- ReDoS / linear time (CodeQL py/redos, round 2) -------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "gh " + "-R " * 5000,  # value options, no positional
        "gh " + "-R " * 5001,  # ... the last one without a value
        "gh " + "-x " * 5000,
        "gh " + "alias " * 5000,
        "sh <<EOF\ngh " + "-R " * 5000 + "\nEOF",
        # round 3: env -S splitting, fd-number stripping, recovered calls
        "env " + "-S a " * 5000 + "gh pr view 5",
        "gh pr view " + "2>f " * 5000,
        "sh <<EOF\n" + "gh pr merge 5\n" * 2000 + "EOF",
    ],
)
def test_long_gh_option_runs_classify_in_linear_time(gated: Path, command: str) -> None:
    start = time.perf_counter()
    agent_gate.evaluate(command, str(gated))
    assert time.perf_counter() - start < 1.0


@pytest.mark.parametrize(
    "text",
    [
        "x " + "gh -R " * 20000,
        "echo '" + "gh -R " * 20000 + "' | sh",
        "gh " + "'-R' " * 20000,
        ("a " + "$(" * 50 + "gh ") * 400,
        "gh " + '"x\\"' * 20000,
    ],
)
def test_gh_text_walk_is_linear(text: str) -> None:
    """The gh walk alone (the merge / approve hint regexes predate #228 and are not part of
    it) stays fast on long and repetitive text."""
    ctx = agent_gate._make_ctx("/", {}, Path("/nonexistent-gate"))
    ctx.gated = frozenset({"o/r"})
    ctx.gh_named = True
    start = time.perf_counter()
    agent_gate._judge_gh_text(text, ctx, "", deep=True)
    assert time.perf_counter() - start < 1.0
