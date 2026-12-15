"""Agent gate PR3: ``agent_gate_protected_commit``.

Shell git commands that write history / the index (commit, merge, rebase, ...) are T0 in a
repo that has a mode = "deny" [[protected]] entry, in a repo whose slug cannot be
determined while a deny rule exists, and in every repo while policy.toml is invalid. The
slug is read in-process from git config (no subprocess, no network).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from shell_runner import agent_gate
from shell_runner.agent_gate import CATEGORY_PROTECTED_COMMIT as CAT

from .test_agent_gate import (
    VALID_POLICY,
    _assert_gate,
    _assert_not_gated,
    _category,
    _cls,
    _git,
    _repo,
    _write,
    gate,  # noqa: F401  (fixture)
)

HINT = "use mcp-git git_merge/git_rebase (reviewed-tip exemption)"
URL = "https://github.com/o/r.git"
FLAG_ONLY = 'version = 1\n[[protected]]\nrepo = "o/r"\nmode = "flag"\npaths = ["src/**"]\n'
EMPTY_POLICY = "version = 1\n"
GATED_ONLY = 'version = 1\n[gated]\nrepos = ["o/r"]\n'


def _verdict(command: str, cwd: Path, env: dict[str, str] | None = None):
    return agent_gate.evaluate(command, str(cwd), env)


def _denied(command: str, cwd: Path, env: dict[str, str] | None = None) -> str:
    v = _verdict(command, cwd, env)
    assert v is not None, command
    assert v.category == CAT, (command, v)
    assert v.reason.endswith(HINT), v.reason
    return v.reason


def _allowed(command: str, cwd: Path, env: dict[str, str] | None = None) -> None:
    v = _verdict(command, cwd, env)
    assert v is None or v.category != CAT, (command, v)


def _remote_repo(path: Path, url: str | None = URL, branch: str = "feat") -> Path:
    _repo(path, branch)
    if url is not None:
        _git("remote", "add", "origin", url, cwd=path)
    return path


@pytest.fixture
def prot(tmp_path: Path, gate: Path) -> Path:  # noqa: F811
    """A repo whose origin is o/r, with o/r deny-protected by the policy."""
    _write(gate / "policy.toml", VALID_POLICY)
    return _remote_repo(tmp_path / "prot")


# ---------------------------------------------------------------------------
# verbs
# ---------------------------------------------------------------------------

DENIED_FORMS = [
    "commit -m x",
    "commit --amend --no-edit",
    "merge feature",
    "merge --abort",
    "merge --continue",
    "rebase main",
    "rebase --continue",
    "rebase --abort",
    "rebase --skip",
    "cherry-pick abc",
    "cherry-pick --continue",
    "cherry-pick --abort",
    "am p.patch",
    "am --continue",
    "apply p.patch",
    "reset --soft HEAD~1",
    "reset --hard",
    "reset HEAD f",
    "checkout main",
    "checkout -- f",
    "switch other",
    "restore f",
    "restore --staged f",
    "update-ref refs/heads/x HEAD",
    "symbolic-ref HEAD refs/heads/x",
    "revert HEAD",
    "revert --abort",
    "pull",
    "pull --rebase origin main",
    "commit-tree T -m x",
    "read-tree HEAD",
    "update-index --add f",
    "fast-import",
    "stash pop",
    "stash apply",
    "stash apply stash@{1}",
    "worktree add ../w",
]
ALLOWED_FORMS = [
    "status",
    "log --oneline",
    "diff",
    "diff --staged",
    "show HEAD",
    "fetch origin",
    "ls-remote origin",
    "merge-tree a b",
    "write-tree",
    "hash-object f",
    "stash",
    "stash list",
    "stash push -m x",
    "stash show",
    "worktree list",
    "branch -a",
    "remote -v",
    "rev-parse HEAD",
]


@pytest.mark.parametrize("form", DENIED_FORMS)
def test_verbs_denied_with_hint(prot: Path, form: str) -> None:
    reason = _denied(f"git {form}", prot)
    assert "protected repo o/r" in reason
    assert reason.startswith(f"git {form.split()[0]}")


@pytest.mark.parametrize("form", ALLOWED_FORMS)
def test_other_verbs_allowed(prot: Path, form: str) -> None:
    _allowed(f"git {form}", prot)


def test_reason_text(prot: Path) -> None:
    assert _denied("git commit -m x", prot) == f"git commit in protected repo o/r; {HINT}"


def test_push_handling_unchanged(prot: Path) -> None:
    v = _verdict("git push origin feat", prot)
    assert v is None or v.category != CAT
    v = _verdict("git push origin main", prot)
    assert v is not None and v.category == agent_gate.CATEGORY_PUSH


def test_classifier_t0_with_decision_path_note(prot: Path) -> None:
    cls = _cls("git commit -m x", prot)
    _assert_gate(cls, CAT)
    assert any(p.startswith(f"{CAT}: git commit in protected repo o/r") for p in cls.decision_path)
    assert cls.matched_rule is not None and not cls.matched_rule.promotable


def test_classifier_not_gated_outside_deny_repo(tmp_path: Path, gate: Path) -> None:  # noqa: F811
    _write(gate / "policy.toml", VALID_POLICY)
    other = _remote_repo(tmp_path / "other", "git@github.com:x/y.git")
    _assert_not_gated(_cls("git commit -m x", other))


# ---------------------------------------------------------------------------
# which repo: -C, cd, --git-dir, GIT_DIR, --work-tree, GIT_WORK_TREE, -c, linked worktree
# ---------------------------------------------------------------------------


def test_dash_c(prot: Path, tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    _denied(f"git -C {prot} commit -m x", plain)
    _denied("git -C ../prot commit -m x", plain)


def test_dash_c_into_unprotected_repo_allowed(prot: Path, tmp_path: Path) -> None:
    other = _remote_repo(tmp_path / "other", "git@github.com:x/y.git")
    _allowed(f"git -C {other} commit -m x", prot)
    _denied(f"git -C {prot} commit -m x", other)


def test_cd_tracking(prot: Path, tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    _denied(f"cd {prot} && git commit -m x", plain)
    (prot / "sub").mkdir()
    _denied("cd sub && git commit -m x", prot)
    other = _remote_repo(tmp_path / "other", "git@github.com:x/y.git")
    _allowed(f"cd {other} && git commit -m x", prot)


def test_subdirectory_of_repo(prot: Path) -> None:
    (prot / "a" / "b").mkdir(parents=True)
    _denied("git commit -m x", prot / "a" / "b")


def test_git_dir_option(prot: Path, tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    _denied(f"git --git-dir={prot}/.git commit -m x", plain)
    _denied(f"git --git-dir {prot}/.git commit -m x", plain)


def test_git_dir_env(prot: Path, tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    _denied(f"GIT_DIR={prot}/.git git commit -m x", plain)
    _denied("git commit -m x", plain, {"GIT_DIR": f"{prot}/.git"})
    _denied(f"export GIT_DIR={prot}/.git; git commit -m x", plain)


def test_dynamic_git_dir_is_unknown(prot: Path) -> None:
    reason = _denied("git --git-dir=$D commit -m x", prot)
    assert "unknown repo" in reason
    _denied("GIT_DIR=$D git commit -m x", prot)


def test_explicit_git_dir_does_not_hide_a_protected_work_tree(prot: Path, tmp_path: Path) -> None:
    other = _remote_repo(tmp_path / "other", "git@github.com:x/y.git")
    _denied(f"git --git-dir={other}/.git --work-tree={prot} checkout -f main", other)
    _denied(f"GIT_DIR={other}/.git GIT_WORK_TREE={prot} git reset --hard", other)
    _allowed(f"git --git-dir={other}/.git --work-tree={other} commit -m x", other)


def test_ref_and_stash_writes_denied(prot: Path) -> None:
    for form in (
        "branch -f main HEAD",
        "branch -D feat",
        "branch -M new",
        "branch --delete feat",
        "branch --del feat",
        "branch -fd x",
        "tag -f v1",
        "tag -d v1",
        "tag --delete v1",
        "stash branch b",
        "stash drop",
        "stash clear",
    ):
        _denied(f"git {form}", prot)
    for form in ("branch", "branch -a", "branch -vv", "branch newbr", "tag", "tag v2", "tag -l"):
        _allowed(f"git {form}", prot)


def test_worktree_config_and_home_env_are_unknown(prot: Path, tmp_path: Path) -> None:
    other = _remote_repo(tmp_path / "other", "git@github.com:x/y.git")
    assert "unknown repo" in _denied("git -c extensions.worktreeConfig=true commit -m x", other)
    assert "unknown repo" in _denied(f"HOME={tmp_path} git commit -m x", other)
    assert "unknown repo" in _denied(f"XDG_CONFIG_HOME={tmp_path} git commit -m x", other)
    _git("config", "extensions.worktreeConfig", "true", cwd=other)
    assert "unknown repo" in _denied("git commit -m x", other)


def test_included_alias_via_dash_c_is_refused(prot: Path) -> None:
    v = _verdict("git -c include.path=/tmp/x ci -m x", prot)
    assert v is not None


def test_config_changed_earlier_in_the_command(prot: Path, tmp_path: Path) -> None:
    other = _remote_repo(tmp_path / "other", "git@github.com:x/y.git")
    for cmd in (
        "git config remote.origin.url https://github.com/o/r && git commit -m x",
        "git remote set-url origin https://github.com/o/r; git commit -m x",
        "echo '[remote \"origin\"]' > .git/config; git commit -m x",
    ):
        assert "unknown repo" in _denied(cmd, other), cmd
    v = _verdict("git config alias.zz commit && git zz -m x", other)
    assert v is not None
    _allowed("git config user.name t", other)


def test_work_tree_option(prot: Path, tmp_path: Path) -> None:
    other = _remote_repo(tmp_path / "other", "git@github.com:x/y.git")
    _denied(f"git --work-tree={prot} commit -m x", other)
    _denied(f"git --work-tree {prot} commit -m x", other)
    _denied(f"git -C {other} --work-tree=../prot commit -m x", tmp_path)


def test_work_tree_env(prot: Path, tmp_path: Path) -> None:
    other = _remote_repo(tmp_path / "other", "git@github.com:x/y.git")
    _denied(f"GIT_WORK_TREE={prot} git commit -m x", other)
    _denied("git commit -m x", other, {"GIT_WORK_TREE": str(prot)})


def test_dynamic_work_tree_is_unknown(prot: Path) -> None:
    assert "unknown repo" in _denied("git --work-tree=$W commit -m x", prot)
    _denied("GIT_WORK_TREE=$W git commit -m x", prot)


def test_dash_c_config_pair(prot: Path) -> None:
    _denied("git -c user.name=t -c user.email=t@x commit -m x", prot)


def test_dash_c_config_rewriting_urls_is_unknown(prot: Path) -> None:
    reason = _denied("git -c url.git@x:.insteadOf=https://github.com/ commit -m x", prot)
    assert "unknown repo" in reason


def test_config_from_the_environment_is_unknown(prot: Path, tmp_path: Path) -> None:
    other = _remote_repo(tmp_path / "other", "git@github.com:x/y.git")
    assert "unknown repo" in _denied("GIT_CONFIG_COUNT=1 git commit -m x", other)
    assert "unknown repo" in _denied("git --config-env=a.b=C commit -m x", other)


def test_linked_worktree(prot: Path, tmp_path: Path) -> None:
    wt = tmp_path / "wt"
    _git("worktree", "add", "-q", "-b", "side", str(wt), cwd=prot)
    assert (wt / ".git").is_file()
    _denied("git commit -m x", wt)
    _denied(f"git -C {wt} merge main", tmp_path)


# ---------------------------------------------------------------------------
# slug forms
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://GitHub.com/O/R.git",
        "HTTPS://github.com/o/r",
        "https://user:tok@github.com/o/r.git",
        "https://github.com:443/o/r.git",
        "https://github.com/o/r/",
        "ssh://git@github.com/o/r.git",
        "ssh://git@github.com:22/o/r.git",
        "git@github.com:o/r.git",
        "git@github.com:o/r",
    ],
)
def test_url_forms_resolve_to_protected_slug(tmp_path: Path, gate: Path, url: str) -> None:  # noqa: F811
    _write(gate / "policy.toml", VALID_POLICY)
    _denied("git commit -m x", _remote_repo(tmp_path / "r", url))


def test_non_matching_slug_allowed(tmp_path: Path, gate: Path) -> None:  # noqa: F811
    _write(gate / "policy.toml", VALID_POLICY)
    _allowed("git commit -m x", _remote_repo(tmp_path / "r", "https://github.com/o/r2.git"))
    _allowed("git commit -m x", _remote_repo(tmp_path / "r3", "https://github.com/x/r.git"))


def test_flag_entry_slug_is_not_protected(tmp_path: Path, gate: Path) -> None:  # noqa: F811
    _write(gate / "policy.toml", VALID_POLICY)  # o/other is mode = "flag"
    _allowed("git commit -m x", _remote_repo(tmp_path / "r", "https://github.com/o/other.git"))


def test_gated_and_detected_do_not_protect(tmp_path: Path, gate: Path) -> None:  # noqa: F811
    _write(gate / "policy.toml", GATED_ONLY)
    _write(gate / "detected.toml", 'version = 1\n[repos."o/r"]\ndetected_at = "now"\n')
    _allowed("git commit -m x", _remote_repo(tmp_path / "r"))


# ---------------------------------------------------------------------------
# slugs are pooled over every remote url / pushurl
# ---------------------------------------------------------------------------


def test_two_remotes_one_denied(tmp_path: Path, gate: Path) -> None:  # noqa: F811
    _write(gate / "policy.toml", VALID_POLICY)
    r = _remote_repo(tmp_path / "r", "https://github.com/o/fork.git")
    _git("remote", "add", "upstream", "git@github.com:o/r.git", cwd=r)
    assert "protected repo o/r" in _denied("git commit -m x", r)


def test_two_remotes_none_denied(tmp_path: Path, gate: Path) -> None:  # noqa: F811
    _write(gate / "policy.toml", VALID_POLICY)
    r = _remote_repo(tmp_path / "r", "https://github.com/o/fork.git")
    _git("remote", "add", "upstream", "git@github.com:x/y.git", cwd=r)
    _allowed("git commit -m x", r)


def test_non_github_second_remote_is_skipped(tmp_path: Path, gate: Path) -> None:  # noqa: F811
    _write(gate / "policy.toml", VALID_POLICY)
    r = _remote_repo(tmp_path / "r", "https://github.com/o/fork.git")
    _git("remote", "add", "mirror", "https://gitlab.com/o/r.git", cwd=r)
    _allowed("git commit -m x", r)


def test_pushurl_slug_is_pooled(tmp_path: Path, gate: Path) -> None:  # noqa: F811
    _write(gate / "policy.toml", VALID_POLICY)
    r = _remote_repo(tmp_path / "r", "https://github.com/o/fork.git")
    _git("remote", "set-url", "--push", "origin", "https://github.com/o/r.git", cwd=r)
    assert "protected repo o/r" in _denied("git commit -m x", r)


# ---------------------------------------------------------------------------
# UNKNOWN repo: denied while a deny rule exists, allowed without one
# ---------------------------------------------------------------------------


def _no_remote(tmp_path: Path, mp: pytest.MonkeyPatch) -> tuple[str, Path]:
    return "git commit -m x", _remote_repo(tmp_path / "r", None)


def _only_non_github_remotes(tmp_path: Path, mp: pytest.MonkeyPatch) -> tuple[str, Path]:
    r = _remote_repo(tmp_path / "r", "https://gitlab.com/o/r.git")
    _git("remote", "add", "up", "git@example.invalid:o/r.git", cwd=r)
    return "git commit -m x", r


def _insteadof_repo(tmp_path: Path, mp: pytest.MonkeyPatch) -> tuple[str, Path]:
    r = _remote_repo(tmp_path / "r")
    _git("config", "url.https://example.invalid/.insteadOf", "https://github.com/", cwd=r)
    return "git commit -m x", r


def _pushinsteadof_repo(tmp_path: Path, mp: pytest.MonkeyPatch) -> tuple[str, Path]:
    r = _remote_repo(tmp_path / "r")
    _git("config", "url.https://example.invalid/.pushInsteadOf", "https://github.com/", cwd=r)
    return "git commit -m x", r


def _insteadof_global(tmp_path: Path, mp: pytest.MonkeyPatch) -> tuple[str, Path]:
    cfg = tmp_path / "global.cfg"
    cfg.write_text('[url "https://example.invalid/"]\n\tinsteadOf = https://github.com/\n')
    mp.setenv("GIT_CONFIG_GLOBAL", str(cfg))
    return "git commit -m x", _remote_repo(tmp_path / "r")


def _bare(tmp_path: Path, mp: pytest.MonkeyPatch) -> tuple[str, Path]:
    b = tmp_path / "bare.git"
    _git("init", "-q", "--bare", str(b), cwd=tmp_path)
    _git("remote", "add", "origin", URL, cwd=b)
    return f"git --git-dir={b} commit-tree T", tmp_path


def _non_github(tmp_path: Path, mp: pytest.MonkeyPatch) -> tuple[str, Path]:
    return "git commit -m x", _remote_repo(tmp_path / "r", "https://gitlab.com/o/r.git")


def _include(tmp_path: Path, mp: pytest.MonkeyPatch) -> tuple[str, Path]:
    r = _remote_repo(tmp_path / "r")
    _git("config", "include.path", "extra.cfg", cwd=r)
    return "git commit -m x", r


def _includeif(tmp_path: Path, mp: pytest.MonkeyPatch) -> tuple[str, Path]:
    r = _remote_repo(tmp_path / "r")
    _git("config", "includeIf.gitdir:/x/.path", "extra.cfg", cwd=r)
    return "git commit -m x", r


def _dynamic_c(tmp_path: Path, mp: pytest.MonkeyPatch) -> tuple[str, Path]:
    return "git -C $X commit -m x", _remote_repo(tmp_path / "r")


def _non_repo(tmp_path: Path, mp: pytest.MonkeyPatch) -> tuple[str, Path]:
    plain = tmp_path / "plain"
    plain.mkdir()
    return "git commit -m x", plain


def _broken_config(tmp_path: Path, mp: pytest.MonkeyPatch) -> tuple[str, Path]:
    r = _remote_repo(tmp_path / "r")
    with (r / ".git" / "config").open("a") as fh:
        fh.write("\n[broken\n")
    return "git commit -m x", r


def _unreadable_dynamic_cd(tmp_path: Path, mp: pytest.MonkeyPatch) -> tuple[str, Path]:
    return "cd $SOMEWHERE && git commit -m x", _remote_repo(tmp_path / "r")


UNKNOWN_CASES = {
    "no_remote": _no_remote,
    "only_non_github_remotes": _only_non_github_remotes,
    "insteadof_repo": _insteadof_repo,
    "pushinsteadof_repo": _pushinsteadof_repo,
    "insteadof_global": _insteadof_global,
    "bare": _bare,
    "non_github": _non_github,
    "include": _include,
    "includeif": _includeif,
    "dynamic_c": _dynamic_c,
    "non_repo": _non_repo,
    "broken_config": _broken_config,
    "dynamic_cd": _unreadable_dynamic_cd,
}


@pytest.mark.parametrize("name", UNKNOWN_CASES)
def test_unknown_repo_denied_with_deny_rule(
    name: str,
    tmp_path: Path,
    gate: Path,
    monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:
    _write(gate / "policy.toml", VALID_POLICY)
    command, cwd = UNKNOWN_CASES[name](tmp_path, monkeypatch)
    reason = _denied(command, cwd)
    assert reason.startswith("git commit")
    assert reason.endswith(f" with unknown repo while deny rules exist; {HINT}")


@pytest.mark.parametrize("policy", [None, EMPTY_POLICY, FLAG_ONLY, GATED_ONLY])
@pytest.mark.parametrize("name", UNKNOWN_CASES)
def test_unknown_repo_allowed_without_deny_rule(
    name: str,
    policy: str | None,
    tmp_path: Path,
    gate: Path,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if policy is not None:
        _write(gate / "policy.toml", policy)
    command, cwd = UNKNOWN_CASES[name](tmp_path, monkeypatch)
    _allowed(command, cwd)
    _assert_not_gated(_cls(command, cwd))


# ---------------------------------------------------------------------------
# policy states
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("policy", [None, EMPTY_POLICY, FLAG_ONLY, GATED_ONLY])
def test_no_deny_rule_allows(tmp_path: Path, gate: Path, policy: str | None) -> None:  # noqa: F811
    if policy is not None:
        _write(gate / "policy.toml", policy)
    repo = _remote_repo(tmp_path / "r")
    for form in DENIED_FORMS:
        _allowed(f"git {form}", repo)


@pytest.mark.parametrize(
    "bad", ["version = 2\n", "not toml [", "version = 1\n[[protected]]\nrepo = 3\n", ""]
)
def test_invalid_policy_denies_in_every_repo(tmp_path: Path, gate: Path, bad: str) -> None:  # noqa: F811
    _write(gate / "policy.toml", bad)
    other = _remote_repo(tmp_path / "other", "git@github.com:x/y.git")
    plain = tmp_path / "plain"
    plain.mkdir()
    for cwd in (other, plain):
        reason = _denied("git commit -m x", cwd)
        assert "policy is invalid" in reason
    _allowed("git status", other)


def test_invalid_policy_classifier(tmp_path: Path, gate: Path) -> None:  # noqa: F811
    _write(gate / "policy.toml", "version = 2\n")
    other = _remote_repo(tmp_path / "other", "git@github.com:x/y.git")
    _assert_gate(_cls("git merge x", other), CAT)


def test_policy_reload_changes_verdict(prot: Path, gate: Path) -> None:  # noqa: F811
    _denied("git commit -m x", prot)
    _write(gate / "policy.toml", EMPTY_POLICY)
    _allowed("git commit -m x", prot)


def test_multiple_deny_repos(tmp_path: Path, gate: Path) -> None:  # noqa: F811
    _write(
        gate / "policy.toml",
        'version = 1\n[[protected]]\nrepo = "a/b"\nmode = "deny"\npaths = ["x"]\n'
        '[[protected]]\nrepo = "C/D"\nmode = "deny"\npaths = ["y"]\n',
    )
    _denied("git commit -m x", _remote_repo(tmp_path / "r1", "git@github.com:a/b.git"))
    _denied("git commit -m x", _remote_repo(tmp_path / "r2", "git@github.com:c/d.git"))
    _allowed("git commit -m x", _remote_repo(tmp_path / "r3", "git@github.com:e/f.git"))


# ---------------------------------------------------------------------------
# aliases
# ---------------------------------------------------------------------------


def test_alias_in_repo_config(prot: Path) -> None:
    _git("config", "alias.ci", "commit", cwd=prot)
    assert _denied("git ci -m x", prot).startswith("git commit in protected repo o/r")


def test_alias_in_global_config(
    prot: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "global.cfg"
    cfg.write_text("[alias]\n\tci = commit\n\tsp = stash pop\n")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(cfg))
    _denied("git ci -m x", prot)
    _denied("git sp", prot)


def test_command_line_alias(prot: Path) -> None:
    _denied("git -c alias.x=commit x -m m", prot)
    _denied("git -c alias.y='stash pop' y", prot)


def test_alias_chain(prot: Path) -> None:
    _git("config", "alias.a", "b", cwd=prot)
    _git("config", "alias.b", "c", cwd=prot)
    _git("config", "alias.c", "rebase --continue", cwd=prot)
    _denied("git a", prot)


def test_alias_to_allowed_verb(prot: Path) -> None:
    _git("config", "alias.st", "status -s", cwd=prot)
    _git("config", "alias.sl", "stash list", cwd=prot)
    _allowed("git st", prot)
    _allowed("git sl", prot)


def test_alias_in_unprotected_repo_allowed(tmp_path: Path, gate: Path) -> None:  # noqa: F811
    _write(gate / "policy.toml", VALID_POLICY)
    other = _remote_repo(tmp_path / "other", "git@github.com:x/y.git")
    _git("config", "alias.ci", "commit", cwd=other)
    _allowed("git ci -m x", other)


def test_alias_unreadable_situations_still_refused(prot: Path) -> None:
    v = _verdict("git -C $X ci -m x", prot)
    assert v is not None  # dynamic -C: the alias source is unknown (push category, as before)
    v = _verdict("GIT_CONFIG_COUNT=1 git ci", prot)
    assert v is not None


# ---------------------------------------------------------------------------
# unparsed / hidden text
# ---------------------------------------------------------------------------


def test_heredoc_with_git_commit(prot: Path) -> None:
    cmd = "cat <<EOF\ngit commit -m x\nEOF"
    v = _verdict(cmd, prot)
    assert v is not None and v.category == CAT


def test_heredoc_commit_beside_a_visible_one(tmp_path: Path, prot: Path) -> None:
    other = _remote_repo(tmp_path / "other", "git@github.com:x/y.git")
    cmd = "git commit -m x\ncat <<EOF\ngit commit -m y\nEOF"
    v = _verdict(cmd, other)
    assert v is not None and v.category == CAT
    _allowed("git commit -m x", other)


def test_unterminated_quote_with_git_commit(prot: Path) -> None:
    v = _verdict('git commit -m "unterminated', prot)
    assert v is not None and v.category == CAT


def test_unparsed_text_allowed_without_deny_rule(tmp_path: Path, gate: Path) -> None:  # noqa: F811
    repo = _remote_repo(tmp_path / "r")
    _allowed("cat <<EOF\ngit commit -m x\nEOF", repo)
    _allowed('git commit -m "unterminated', repo)


def test_unparsed_text_denied_with_invalid_policy(tmp_path: Path, gate: Path) -> None:  # noqa: F811
    _write(gate / "policy.toml", "version = 2\n")
    v = _verdict("cat <<EOF\ngit merge x\nEOF", tmp_path)
    assert v is not None and v.category == CAT


def test_unparsed_text_without_git_is_fine(prot: Path) -> None:
    _allowed("cat <<EOF\nplease commit your work\nEOF", prot)


def test_nested_shell(prot: Path) -> None:
    _denied("bash -c 'git commit -m x'", prot)
    _denied("sh -c 'cd . && git merge x'", prot)
    _denied("echo y | xargs git commit -m", prot)


# ---------------------------------------------------------------------------
# resolve_slugs / deny_repos
# ---------------------------------------------------------------------------


def _fake_git_dir(root: Path, config: str) -> Path:
    git_dir = root / ".git"
    git_dir.mkdir(parents=True)
    (git_dir / "config").write_text(config)
    return git_dir


def test_resolve_slugs_none_for_no_git_dir() -> None:
    assert agent_gate.resolve_slugs(None) is None


@pytest.mark.parametrize(
    ("url", "slug"),
    [
        ("https://github.com/Owner/Repo.git", "owner/repo"),
        ("git@github.com:Owner/Repo", "owner/repo"),
        ("ssh://git@github.com:2222/o/r.git", "o/r"),
        ("https://tok@github.com/o/r/", "o/r"),
        ("https://gitlab.com/o/r.git", None),
        ("https://github.com.evil.example/o/r.git", None),
        ("https://github.com/o", None),
        ("file:///srv/o/r.git", None),
        ("", None),
    ],
)
def test_resolve_slugs_urls(tmp_path: Path, url: str, slug: str | None) -> None:
    gd = _fake_git_dir(tmp_path, f'[remote "origin"]\n\turl = {url}\n')
    assert agent_gate.resolve_slugs(gd) == (frozenset({slug}) if slug else None)


def test_resolve_slugs_pools_urls_pushurls_and_remotes(tmp_path: Path) -> None:
    gd = _fake_git_dir(
        tmp_path,
        '[remote "origin"]\n\turl = git@github.com:o/r.git\n\turl = https://github.com/o/s\n'
        "\tpushurl = https://github.com/X/Y\n"
        '[remote "my.up"]\n\turl = https://github.com/a/b.git\n'
        '[remote "gl"]\n\turl = https://gitlab.com/c/d.git\n',
    )
    assert agent_gate.resolve_slugs(gd) == frozenset({"o/r", "o/s", "x/y", "a/b"})


@pytest.mark.parametrize(
    "extra",
    [
        '[url "x:"]\n\tinsteadOf = https://github.com/\n',
        '[url "x:"]\n\tpushInsteadOf = https://github.com/\n',
        "[include]\n\tpath = more\n",
        '[includeIf "gitdir:/x/"]\n\tpath = more\n',
        "[core]\n\tbare = true\n",
    ],
)
def test_resolve_slugs_unknown_when(tmp_path: Path, extra: str) -> None:
    gd = _fake_git_dir(tmp_path, '[remote "origin"]\n\turl = https://github.com/o/r.git\n' + extra)
    assert agent_gate.resolve_slugs(gd) is None


def test_resolve_slugs_unknown_for_unparseable_or_missing_config(tmp_path: Path) -> None:
    assert agent_gate.resolve_slugs(_fake_git_dir(tmp_path / "a", "[broken\n")) is None
    empty = tmp_path / "b" / ".git"
    empty.mkdir(parents=True)
    assert agent_gate.resolve_slugs(empty) is None
    assert agent_gate.resolve_slugs(tmp_path / "missing" / ".git") is None


def test_resolve_slugs_global_insteadof(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    gd = _fake_git_dir(tmp_path, '[remote "origin"]\n\turl = https://github.com/o/r.git\n')
    assert agent_gate.resolve_slugs(gd) == frozenset({"o/r"})
    cfg = tmp_path / "g.cfg"
    cfg.write_text('[url "x:"]\n\tinsteadOf = https://github.com/\n')
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(cfg))
    assert agent_gate.resolve_slugs(gd) is None


def test_resolve_slugs_does_not_run_git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    def boom(*a: object, **k: object) -> None:
        raise AssertionError("subprocess used")

    monkeypatch.setattr(subprocess, "Popen", boom)
    gd = _fake_git_dir(tmp_path, '[remote "origin"]\n\turl = https://github.com/o/r.git\n')
    assert agent_gate.resolve_slugs(gd) == frozenset({"o/r"})


def test_deny_repos_extraction() -> None:
    p = agent_gate.ProtectedPaths
    policy = agent_gate.Policy(
        gated_repos=("g/h",),
        protected=(p("a/b", "deny", ("x",)), p("c/d", "flag", ("y",)), p("e/f", "deny", ("z",))),
    )
    assert agent_gate.deny_repos(policy) == frozenset({"a/b", "e/f"})
    assert agent_gate.deny_repos(agent_gate.Policy()) == frozenset()


def test_category_is_enumerated() -> None:
    assert CAT == "agent_gate_protected_commit"
    assert agent_gate.evaluate("true", "/") is None


def test_evaluate_never_raises(prot: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_: Path | None) -> frozenset[str] | None:
        raise RuntimeError("boom")

    monkeypatch.setattr(agent_gate, "resolve_slugs", boom)
    v = agent_gate.evaluate("git commit -m x", str(prot))
    assert v is not None and v.category == agent_gate.CATEGORY_CONFIG
    assert _category(_cls("git status", prot)) != CAT
