"""Agent gate PR1, part 2: git config, aliases, gh api graphql and gh repo sync.

* A bare `git push` / `git push <remote>` is DENY when repo or user git config makes it
  reach main/development (push.default=matching, remote.*.push, remote.*.mirror,
  branch.<cur>.merge with upstream/tracking/simple), or when the config has an include
  or cannot be parsed. Explicit feature refspecs stay allowed.
* A non-builtin git subcommand is looked up as alias.<name>: shell aliases and aliases
  that mention push are DENY; so is an unknown subcommand whose config cannot be read.
* `gh api graphql` (and curl to .../graphql) with updateRef(s) / deleteRef / createRef /
  mergePullRequest is DENY, also when the query sits in an --input / @file body.
* `gh repo sync` targeting main/development (or the default branch) is DENY.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from shell_runner import agent_gate, git_config
from shell_runner.catalog import Tier
from shell_runner.classifier import ClassificationResult, classify

AGENT = "focused-code-modifier"


def _git(*args: str, cwd: Path) -> None:
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, env=env)


def _repo(path: Path, branch: str = "feat") -> Path:
    path.mkdir(parents=True, exist_ok=True)
    _git("init", "-q", "-b", branch, cwd=path)
    _git(
        "-c", "user.name=t", "-c", "user.email=t@example.invalid",
        "commit", "-q", "--allow-empty", "-m", "init",
        cwd=path,
    )  # fmt: skip
    return path


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    return _repo(tmp_path / "repo")


@pytest.fixture
def global_cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "global.gitconfig"
    path.write_text("")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(path))
    return path


def _cls(command: str, cwd: Path) -> ClassificationResult:
    return classify(command, str(cwd), AGENT)


def _category(cls: ClassificationResult) -> str | None:
    return cls.matched_rule.category if cls.matched_rule else None


def _denied(cls: ClassificationResult) -> None:
    assert cls.tier == Tier.DENY, cls.decision_path
    assert _category(cls) == agent_gate.CATEGORY_PUSH, cls.decision_path


def _allowed(cls: ClassificationResult) -> None:
    assert not (_category(cls) or "").startswith("agent_gate"), cls.decision_path
    assert not any("agent_gate" in p for p in cls.decision_path), cls.decision_path


BARE = ["git push", "git push origin", "git push -u origin"]
FEATURE = ["git push origin feat", "git push origin HEAD:feat"]


# ---------------------------------------------------------------------------
# git config parser
# ---------------------------------------------------------------------------


def test_parser_syntax() -> None:
    text = (
        "# comment\n"
        "[core]\n"
        "\tbare = false ; trailing\n"
        '[remote "origin"]\n'
        "\turl = git@example:o/r.git\n"
        "\tpush = refs/heads/*:refs/heads/*\n"
        "\tpush = HEAD:refs/heads/x\n"
        "[branch.Feat]\n"
        "  merge = refs/heads/main\n"
        '[alias]\n  lg = "log --oneline # not a comment"\n  multi = a \\\n b\n  flag\n'
    )
    entries = dict.fromkeys(k for k, _ in git_config.parse(text, "t"))
    assert "remote.origin.push" in entries
    cfg = git_config.GitConfig(tuple(git_config.parse(text, "t")))
    assert cfg.get_all("remote.origin.push") == ["refs/heads/*:refs/heads/*", "HEAD:refs/heads/x"]
    assert cfg.get("core.bare") == "false"
    assert cfg.get("branch.feat.merge") == "refs/heads/main"  # legacy: case-insensitive
    assert cfg.get("alias.lg") == "log --oneline # not a comment"
    assert cfg.get("alias.multi") == "a b"
    assert cfg.get("alias.flag") == "true"
    assert cfg.get("ALIAS.LG") == "log --oneline # not a comment"


@pytest.mark.parametrize(
    "text",
    ['[remote "origin"\n', "key = value\n", "[a]\nk v\n", '[a]\nk = "open\n', "[a]\nk = \\q\n"],
)
def test_parser_errors(text: str) -> None:
    with pytest.raises(git_config.GitConfigError):
        git_config.parse(text, "t")


# ---------------------------------------------------------------------------
# bare push vs. git config
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cmd", BARE)
def test_push_default_matching_denied(repo: Path, cmd: str) -> None:
    _git("config", "push.default", "matching", cwd=repo)
    _denied(_cls(cmd, repo))


@pytest.mark.parametrize("cmd", FEATURE)
def test_explicit_feature_refspec_ignores_config(repo: Path, cmd: str) -> None:
    _git("config", "push.default", "matching", cwd=repo)
    _git("config", "remote.origin.push", "refs/heads/*:refs/heads/*", cwd=repo)
    (repo / ".git" / "config").write_text(
        (repo / ".git" / "config").read_text() + "[include]\n\tpath = other\n"
    )
    _allowed(_cls(cmd, repo))


@pytest.mark.parametrize(
    ("refspec", "denied"),
    [
        ("refs/heads/*:refs/heads/*", True),
        ("HEAD:refs/heads/main", True),
        ("refs/heads/feat:refs/heads/development", True),
        ("+refs/heads/feat:main", True),
        (":", True),
        ("refs/heads/feat:refs/heads/feat", False),
        ("HEAD:refs/heads/review/feat", False),
    ],
)
def test_remote_push_refspec(repo: Path, refspec: str, denied: bool) -> None:
    _git("config", "remote.origin.url", "https://example.invalid/o/r.git", cwd=repo)
    _git("config", "remote.origin.push", refspec, cwd=repo)
    cls = _cls("git push", repo)
    if denied:
        _denied(cls)
    else:
        _allowed(cls)


def test_remote_mirror_denied(repo: Path) -> None:
    _git("config", "remote.backup.mirror", "true", cwd=repo)
    _denied(_cls("git push", repo))
    _denied(_cls("git push backup", repo))


@pytest.mark.parametrize(
    ("default", "denied"),
    [("upstream", True), ("tracking", True), ("simple", True), (None, True), ("current", False)],
)
def test_branch_merge_to_protected(repo: Path, default: str | None, denied: bool) -> None:
    _git("config", "branch.feat.remote", "origin", cwd=repo)
    _git("config", "branch.feat.merge", "refs/heads/main", cwd=repo)
    if default:
        _git("config", "push.default", default, cwd=repo)
    cls = _cls("git push", repo)
    if denied:
        _denied(cls)
    else:
        _allowed(cls)


def test_branch_merge_to_feature_allowed(repo: Path) -> None:
    _git("config", "branch.feat.merge", "refs/heads/feat", cwd=repo)
    _git("config", "push.default", "upstream", cwd=repo)
    _allowed(_cls("git push", repo))


def test_global_config_file(repo: Path, global_cfg: Path) -> None:
    global_cfg.write_text("[push]\n\tdefault = matching\n")
    _denied(_cls("git push", repo))
    _allowed(_cls("git push origin feat", repo))


def test_home_gitconfig(repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (home / ".gitconfig").write_text("[push]\n\tdefault = matching\n")
    monkeypatch.delenv("GIT_CONFIG_GLOBAL", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("HOME", str(home))
    _denied(_cls("git push", repo))


def test_xdg_gitconfig(repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    xdg = tmp_path / "xdg"
    (xdg / "git").mkdir(parents=True)
    (xdg / "git" / "config").write_text('[remote "origin"]\n\tmirror = yes\n')
    monkeypatch.delenv("GIT_CONFIG_GLOBAL", raising=False)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    _denied(_cls("git push", repo))


def test_repo_include_denies_bare_push(repo: Path) -> None:
    _git("config", "include.path", "extra.cfg", cwd=repo)
    _denied(_cls("git push", repo))
    _allowed(_cls("git push origin feat", repo))


def test_global_include_if_denies_bare_push(repo: Path, global_cfg: Path) -> None:
    global_cfg.write_text('[includeIf "gitdir:~/work/"]\n\tpath = ~/.work.gitconfig\n')
    _denied(_cls("git push origin", repo))


def test_unparseable_config_denies_bare_push(repo: Path, global_cfg: Path) -> None:
    global_cfg.write_text('[remote "origin"\n\tpush = x\n')
    cls = _cls("git push", repo)
    _denied(cls)
    assert "config" in cls.matched_rule.reason  # type: ignore[union-attr]
    _allowed(_cls("git push origin feat", repo))


def test_worktree_config(tmp_path: Path) -> None:
    main = _repo(tmp_path / "main")
    wt = tmp_path / "wt"
    _git("worktree", "add", "-q", "-b", "other", str(wt), cwd=main)
    _git("config", "extensions.worktreeConfig", "true", cwd=main)
    _git("config", "--worktree", "push.default", "matching", cwd=wt)
    _denied(_cls("git push", wt))
    _allowed(_cls("git push", main))


def test_worktree_config_ignored_without_extension(tmp_path: Path) -> None:
    main = _repo(tmp_path / "main")
    wt = tmp_path / "wt"
    _git("worktree", "add", "-q", "-b", "other", str(wt), cwd=main)
    gitdir = main / ".git" / "worktrees" / "wt"
    (gitdir / "config.worktree").write_text("[push]\n\tdefault = matching\n")
    _allowed(_cls("git push", wt))


def test_clean_repo_bare_push_on_feature_allowed(repo: Path) -> None:
    for cmd in BARE:
        _allowed(_cls(cmd, repo))


# ---------------------------------------------------------------------------
# aliases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "cmd"),
    [
        ("push", "git p"),
        ("push", "git p origin feat"),
        ("push --force-with-lease", "git p"),
        ("!git push origin main", "git p"),
        ("!echo hi", "git p"),
        ("-c push.default=current push", "git p"),
        ("log --oneline && push", "git p"),
    ],
)
def test_alias_denied(repo: Path, global_cfg: Path, body: str, cmd: str) -> None:
    global_cfg.write_text(f'[alias]\n\tp = "{body}"\n')
    _denied(_cls(cmd, repo))


def test_alias_chain_denied(repo: Path, global_cfg: Path) -> None:
    global_cfg.write_text("[alias]\n\ta = b --all\n\tb = c\n\tc = push\n")
    _denied(_cls("git a", repo))


def test_repo_alias_denied(repo: Path) -> None:
    _git("config", "alias.ship", "push origin HEAD", cwd=repo)
    _denied(_cls("git ship", repo))


def test_command_line_alias_denied(repo: Path) -> None:
    _denied(_cls("git -c alias.x=push x origin feat", repo))


def test_alias_from_included_file_denied(repo: Path, global_cfg: Path, tmp_path: Path) -> None:
    (tmp_path / "aliases.cfg").write_text("[alias]\n\tsend = push\n")
    global_cfg.write_text(f"[include]\n\tpath = {tmp_path / 'aliases.cfg'}\n")
    _denied(_cls("git send", repo))


def test_harmless_alias_allowed(repo: Path, global_cfg: Path) -> None:
    global_cfg.write_text("[alias]\n\tst = status -sb\n\tlg = log --oneline\n")
    _allowed(_cls("git st", repo))
    _allowed(_cls("git lg -5", repo))


def test_unknown_subcommand_without_alias_allowed(repo: Path) -> None:
    _allowed(_cls("git lfs pull", repo))


def test_unknown_subcommand_unreadable_config_denied(repo: Path, global_cfg: Path) -> None:
    global_cfg.write_text("[alias\n")
    _denied(_cls("git lfs pull", repo))
    _allowed(_cls("git status", repo))  # builtins never consult aliases


def test_unknown_subcommand_unknown_dir_denied(repo: Path) -> None:
    _denied(_cls("cd $X && git foo", repo))


def test_builtin_shadowing_alias_ignored(repo: Path, global_cfg: Path) -> None:
    global_cfg.write_text("[alias]\n\tstatus = push\n")
    _allowed(_cls("git status", repo))


def test_submodule_foreach_push_denied(repo: Path) -> None:
    _denied(_cls("git submodule foreach 'git push origin main'", repo))


# ---------------------------------------------------------------------------
# gh api graphql / curl graphql
# ---------------------------------------------------------------------------

MUTATIONS = ["updateRef", "updateRefs", "deleteRef", "createRef", "mergePullRequest"]


@pytest.mark.parametrize("mutation", MUTATIONS)
def test_graphql_mutation_denied(repo: Path, mutation: str) -> None:
    query = f'mutation {{ {mutation}(input: {{refId: \\"x\\"}}) {{ clientMutationId }} }}'
    _denied(_cls(f'gh api graphql -f query="{query}"', repo))
    _denied(_cls(f"gh api graphql -F query='{query}'", repo))
    _denied(_cls(f"gh api graphql --raw-field 'query={query}'", repo))


def test_graphql_input_file(repo: Path) -> None:
    (repo / "bad.json").write_text('{"query": "mutation { updateRef(input: {}) { ref { id } } }"}')
    (repo / "good.json").write_text('{"query": "query { viewer { login } }"}')
    _denied(_cls("gh api graphql --input bad.json", repo))
    _denied(_cls("gh api graphql --input=bad.json", repo))
    _allowed(_cls("gh api graphql --input good.json", repo))
    _denied(_cls("gh api graphql --input missing.json", repo))
    _denied(_cls("gh api graphql --input -", repo))


def test_graphql_field_from_file(repo: Path) -> None:
    (repo / "q.graphql").write_text("mutation { mergePullRequest(input: {}) { clientMutationId } }")
    _denied(_cls("gh api graphql -F query=@q.graphql", repo))


def test_graphql_query_allowed(repo: Path) -> None:
    _allowed(_cls("gh api graphql -f query='query { viewer { login } }'", repo))
    _allowed(
        _cls(
            "gh api graphql -f query='mutation { addComment(input: {}) { clientMutationId } }'",
            repo,
        )
    )


def test_curl_graphql_mutation_denied(repo: Path) -> None:
    _denied(
        _cls(
            "curl -X POST https://api.github.com/graphql "
            '-d \'{"query":"mutation { deleteRef(input: {refId: 1}) { clientMutationId } }"}\'',
            repo,
        )
    )
    (repo / "m.json").write_text('{"query":"mutation { createRef(input: {}) { ref { id } } }"}')
    _denied(_cls("curl https://api.github.com/graphql --data-binary @m.json", repo))


# ---------------------------------------------------------------------------
# gh repo sync / gh pr merge
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "gh repo sync",
        "gh repo sync o/fork",
        "gh repo sync o/fork --source o/r",
        "gh repo sync --branch main",
        "gh repo sync -b development",
        "gh repo sync --branch=main --force",
        "gh repo sync --branch $B",
    ],
)
def test_gh_repo_sync_denied(repo: Path, cmd: str) -> None:
    _denied(_cls(cmd, repo))


@pytest.mark.parametrize("cmd", ["gh repo sync --branch feat", "gh repo sync o/fork -b feature/x"])
def test_gh_repo_sync_feature_allowed(repo: Path, cmd: str) -> None:
    _allowed(_cls(cmd, repo))


def test_gh_pr_merge_out_of_scope(repo: Path) -> None:
    _allowed(_cls("gh pr merge 12 --squash", repo))
