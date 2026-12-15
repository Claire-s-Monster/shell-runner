"""Agent gate PR2: gated merges, gated ref / protection writes, protected shell writes.

* ``agent_gate_gated_merge``: every merge route (gh pr merge, REST merge endpoints, GraphQL
  merge mutations) when the target repo is gated (policy [gated].repos or detected.toml), or
  unknown while the gated set is non-empty, or the gate state is untrustworthy.
* ``agent_gate_gated_ref``: gh api writes to git/refs, branch protection and rulesets of a
  gated repo (the same unknown-repo rule).
* ``agent_gate_protected_write``: a shell write into a ``[[protected]]`` mode = "deny" path
  (or the .git dir) of a deny repo.
"""

from __future__ import annotations

# ruff: noqa: F811  (the imported `gate` / `prot` fixtures are requested by argument name)
from pathlib import Path

import pytest

from shell_runner import agent_gate, policy_globs
from shell_runner.agent_gate import (
    CATEGORY_CONFIG,
    CATEGORY_GATED_MERGE,
    CATEGORY_GATED_REF,
    CATEGORY_PROTECTED_WRITE,
    CATEGORY_PUSH,
)

from .test_agent_gate import (
    _assert_gate,
    _assert_not_gated,
    _bump,
    _cls,
    _detected,
    _git,
    _write,
    gate,  # noqa: F401  (fixture)
)
from .test_agent_gate_protected_commit import URL, _remote_repo, prot  # noqa: F401  (fixture)

MERGE_HINT = "; the owner merges gated repos by hand"
WRITE_HINT = (
    "; protected by ~/.config/agent-gate/policy.toml, break-glass is the owner editing it by hand"
)
GATED_POLICY = 'version = 1\n[gated]\nrepos = ["o/r"]\n'
EMPTY_POLICY = "version = 1\n"
OTHER_URL = "https://github.com/x/y.git"


def _verdict(command: str, cwd: Path, env: dict[str, str] | None = None):
    return agent_gate.evaluate(command, str(cwd), env)


def _category_of(command: str, cwd: Path) -> str | None:
    v = _verdict(command, cwd)
    return v.category if v else None


def _denied(command: str, cwd: Path, cat: str, hint: str, env: dict[str, str] | None = None) -> str:
    v = _verdict(command, cwd, env)
    assert v is not None, command
    assert v.category == cat, (command, v)
    assert v.reason.endswith(hint), v.reason
    return v.reason


def _merge_denied(command: str, cwd: Path, env: dict[str, str] | None = None) -> str:
    return _denied(command, cwd, CATEGORY_GATED_MERGE, MERGE_HINT, env)


def _ref_denied(command: str, cwd: Path) -> str:
    return _denied(command, cwd, CATEGORY_GATED_REF, WRITE_HINT)


def _write_denied(command: str, cwd: Path) -> str:
    return _denied(command, cwd, CATEGORY_PROTECTED_WRITE, WRITE_HINT)


def _not(command: str, cwd: Path, *cats: str, env: dict[str, str] | None = None) -> None:
    v = _verdict(command, cwd, env)
    assert v is None or v.category not in cats, (command, v)


NEW_CATS = (CATEGORY_GATED_MERGE, CATEGORY_GATED_REF, CATEGORY_PROTECTED_WRITE)


@pytest.fixture
def gated(tmp_path: Path, gate: Path) -> Path:  # noqa: F811
    """A repo whose origin is o/r, gated by the policy."""
    _write(gate / "policy.toml", GATED_POLICY)
    return _remote_repo(tmp_path / "gated")


@pytest.fixture
def plain(tmp_path: Path, gated: Path) -> Path:
    """A repo whose origin x/y is not gated (the gated set is non-empty)."""
    return _remote_repo(tmp_path / "plain", OTHER_URL)


@pytest.fixture
def nowhere(tmp_path: Path) -> Path:
    d = tmp_path / "nowhere"
    d.mkdir()
    return d


# ---------------------------------------------------------------------------
# gh pr merge
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "gh pr merge 5 -R o/r",
        "gh pr merge 5 --auto -R o/r",
        "gh pr merge 5 --admin -R o/r",
        "gh pr merge 5 -R O/R",
        "gh pr merge 5 -Ro/r",
        "gh pr merge 5 --repo o/r",
        "gh pr merge 5 --repo=o/r",
        "gh pr merge 5 -R github.com/o/r",
        "gh pr -R o/r merge 5",
        "gh -R o/r pr merge 5",
        "gh pr merge https://github.com/o/r/pull/5",
        "/usr/bin/gh pr merge 5 -R o/r",
        "GH_REPO=o/r gh pr merge 5",
        "env GH_REPO=o/r gh pr merge 5",
        "export GH_REPO=o/r; gh pr merge 5",
        "echo hi && gh pr merge 5 -R o/r",
    ],
)
def test_gh_pr_merge_in_gated_repo_from_plain_cwd(plain: Path, nowhere: Path, command: str) -> None:
    # the named repo is gated, whatever the cwd (a plain repo, or none at all)
    _merge_denied(command, plain)
    _merge_denied(command, nowhere)


@pytest.mark.parametrize(
    "command",
    [
        "gh pr merge 5",
        "gh pr merge",
        "gh pr merge 5 --squash",
        "gh pr merge 5 --auto --squash",
        "gh pr merge 5 --admin",
        "gh pr merge --delete-branch --merge 5",
        "echo hi && gh pr merge 5",
        "/usr/bin/gh pr merge 5",
    ],
)
def test_gh_pr_merge_from_gated_cwd(gated: Path, command: str) -> None:
    reason = _merge_denied(command, gated)
    assert "o/r" in reason


def test_gh_pr_merge_from_gated_subdirectory(gated: Path) -> None:
    (gated / "sub").mkdir()
    _merge_denied("gh pr merge 5", gated / "sub")
    _merge_denied("cd sub && gh pr merge 5", gated)


def test_gh_pr_merge_gh_repo_from_request_env(plain: Path) -> None:
    _merge_denied("gh pr merge 5", plain, {"GH_REPO": "o/r"})


def test_gh_pr_merge_cd_into_gated(gated: Path, plain: Path) -> None:
    _merge_denied(f"cd {gated} && gh pr merge 5", plain)


def test_gh_pr_merge_in_non_gated_repo_allowed(plain: Path) -> None:
    for command in ("gh pr merge 5", "gh pr merge 5 --auto", "gh pr merge 5 --admin"):
        _not(command, plain, *NEW_CATS)


def test_gh_pr_merge_explicit_non_gated_target_allowed(gated: Path) -> None:
    _not("gh pr merge 5 -R x/y", gated, *NEW_CATS)
    _not("gh pr merge https://github.com/x/y/pull/5", gated, *NEW_CATS)
    _not("GH_REPO=x/y gh pr merge 5", gated, *NEW_CATS)


def test_gh_other_subcommands_allowed(gated: Path) -> None:
    for command in ("gh pr view 5", "gh pr list", "gh pr checkout 5", "gh pr create", "gh pr diff"):
        _not(command, gated, *NEW_CATS)


def test_gh_pr_merge_gated_by_detected_toml(tmp_path: Path, gate: Path) -> None:
    _write(gate / "detected.toml", _detected("o/r"))
    repo = _remote_repo(tmp_path / "det")
    _merge_denied("gh pr merge 5", repo)
    _not("gh pr merge 5 -R x/y", repo, *NEW_CATS)
    _merge_denied("gh pr merge 5 -R o/r", tmp_path)


def test_gh_pr_merge_unknown_cwd(gated: Path, nowhere: Path) -> None:
    reason = _merge_denied("gh pr merge 5", nowhere)
    assert "unknown" in reason


@pytest.mark.parametrize(
    "command",
    [
        "gh pr merge 5 -R $REPO",
        "gh pr merge 5 --repo=${R}",
        'gh pr merge 5 -R "$(cat r)"',
        "gh pr merge 5 -R o",
        "gh pr merge 5 -R a/b/c/d",
        "GH_REPO=$X gh pr merge 5",
    ],
)
def test_gh_pr_merge_unknown_target_refused(plain: Path, command: str) -> None:
    _merge_denied(command, plain)


def test_gh_pr_merge_unknown_cwd_repo_without_remote(gated: Path, tmp_path: Path) -> None:
    bare_remote = _remote_repo(tmp_path / "noremote", None)
    _merge_denied("gh pr merge 5", bare_remote)


def test_gh_pr_merge_pooled_slugs_any_match(gated: Path, tmp_path: Path) -> None:
    repo = _remote_repo(tmp_path / "two", OTHER_URL)
    _git("remote", "add", "upstream", URL, cwd=repo)
    _merge_denied("gh pr merge 5", repo)


def test_empty_gated_set_allows_everything(tmp_path: Path, gate: Path, nowhere: Path) -> None:
    _write(gate / "policy.toml", EMPTY_POLICY)
    repo = _remote_repo(tmp_path / "r")
    for cwd in (repo, nowhere):
        for command in (
            "gh pr merge 5",
            "gh pr merge 5 -R $X",
            "gh api repos/o/r/pulls/5/merge -X PUT",
            "gh api -X POST repos/o/r/git/refs -f ref=refs/heads/feature",
            "gh api -X PUT repos/o/r/branches/x/protection",
        ):
            _not(command, cwd, *NEW_CATS)
    _not(
        "gh api graphql -f query='mutation { enqueuePullRequest(input:{}) { x } }'",
        nowhere,
        *NEW_CATS,
    )
    _not("gh api graphql --input q.json", nowhere, *NEW_CATS)


def test_no_policy_file_allows_everything(tmp_path: Path, gate: Path) -> None:
    repo = _remote_repo(tmp_path / "r")
    _not("gh pr merge 5", repo, *NEW_CATS)
    _not("gh pr merge 5", tmp_path, *NEW_CATS)


def test_invalid_policy_refuses_merges(tmp_path: Path, gate: Path) -> None:
    _write(gate / "policy.toml", "version = 9\n")
    repo = _remote_repo(tmp_path / "r", OTHER_URL)
    reason = _merge_denied("gh pr merge 5", repo)
    assert "invalid" in reason
    _merge_denied("gh pr merge 5 -R x/y", repo)
    _merge_denied("gh api -X PUT repos/x/y/pulls/5/merge", repo)
    _ref_denied("gh api -X POST repos/x/y/git/refs -f ref=refs/heads/f", repo)


def test_corrupt_detected_toml_refuses_merges(tmp_path: Path, gate: Path) -> None:
    _write(gate / "detected.toml", '[repos."o/')
    repo = _remote_repo(tmp_path / "r", OTHER_URL)
    reason = _merge_denied("gh pr merge 5", repo)
    assert "detected.toml" in reason
    _merge_denied("gh api -X PUT repos/x/y/pulls/5/merge", repo)


def test_gated_set_change_is_picked_up(tmp_path: Path, gate: Path) -> None:
    repo = _remote_repo(tmp_path / "r")
    _not("gh pr merge 5", repo, *NEW_CATS)
    _write(gate / "policy.toml", GATED_POLICY)
    _bump(gate / "policy.toml", 3)
    _merge_denied("gh pr merge 5", repo)


# ---------------------------------------------------------------------------
# REST merge routes
# ---------------------------------------------------------------------------

REST_MERGES = [
    "gh api repos/o/r/pulls/5/merge",  # implicit GET still refused (any method)
    "gh api -X PUT repos/o/r/pulls/5/merge -f merge_method=squash",
    "gh api --method PUT /repos/o/r/pulls/5/merge",
    "gh api repos/O/R/pulls/5/merge",
    "gh api repos/o/r/pulls/5/merge?x=1",
    "gh api repos/o/r/merges -f base=feat -f head=other",
    "gh api -X POST repos/o/r/merges",
    "gh api -X DELETE repos/o/r/pulls/5/merge",
    "gh api repos/o/r/pulls/$N/merge -X PUT",
    "curl -X PUT -H 'Authorization: token t' https://api.github.com/repos/o/r/pulls/5/merge",
    "curl -XPUT https://api.github.com/repos/o/r/pulls/5/merge -d '{}'",
    'curl https://api.github.com/repos/o/r/merges -d \'{"base":"x"}\'',
    "curl --url=https://api.github.com/repos/o/r/merges -d x",
    "curl https://api.github.com/repos/o/r/pulls/5/merge",
    "wget --method=PUT https://api.github.com/repos/o/r/pulls/5/merge",
    "wget -qO- https://api.github.com/repos/o/r/merges",
    "http PUT api.github.com/repos/o/r/pulls/5/merge",
    "http PUT https://api.github.com/repos/o/r/pulls/5/merge merge_method=squash",
    "curl https://ghe.example/api/v3/repos/o/r/pulls/5/merge -X PUT",
    "echo go; gh api -X PUT repos/o/r/pulls/5/merge",
]


@pytest.mark.parametrize("command", REST_MERGES)
def test_rest_merge_routes_refused_for_gated_repo(plain: Path, command: str) -> None:
    reason = _merge_denied(command, plain)
    assert "o/r" in reason.lower()


@pytest.mark.parametrize(
    "command",
    [
        "gh api -X PUT repos/{owner}/{repo}/pulls/5/merge",
        "gh api repos/{owner}/{repo}/merges -f base=a -f head=b",
        "gh api -X PUT repos/$OWNER/r/pulls/5/merge",
        "curl -X PUT https://api.github.com/repos/o/$REPO/pulls/5/merge",
    ],
)
def test_rest_merge_unknown_repo_refused(plain: Path, command: str) -> None:
    _merge_denied(command, plain)


@pytest.mark.parametrize(
    "command",
    [
        "gh api repos/x/y/pulls/5/merge",
        "gh api -X PUT repos/x/y/pulls/5/merge",
        "gh api -X POST repos/x/y/merges",
        "curl -X PUT https://api.github.com/repos/x/y/pulls/5/merge",
        "gh api repos/o/r/pulls/5",  # not a merge route
        "gh api repos/o/r/pulls/5/commits",
        "gh api repos/o/r/mergeability",
        "gh api repos/o/r/pulls/5/merge-queue-x",
        "curl https://api.github.com/repos/o/r/pulls",
    ],
)
def test_rest_non_merge_or_non_gated_allowed(plain: Path, command: str) -> None:
    _not(command, plain, *NEW_CATS)


# ---------------------------------------------------------------------------
# GraphQL merge mutations
# ---------------------------------------------------------------------------

MUTATIONS = ["enablePullRequestAutoMerge", "enqueuePullRequest", "mergeBranch"]


def _gql(name: str) -> str:
    return f"gh api graphql -f query='mutation {{ {name}(input: {{pullRequestId: \"PR_x\"}}) {{ clientMutationId }} }}'"


@pytest.mark.parametrize("name", MUTATIONS)
def test_graphql_merge_mutation_refused_when_gated_set_non_empty(plain: Path, name: str) -> None:
    reason = _merge_denied(_gql(name), plain)
    assert "unknown" in reason


@pytest.mark.parametrize("name", MUTATIONS)
def test_graphql_merge_mutation_allowed_when_gated_set_empty(
    tmp_path: Path, gate: Path, name: str
) -> None:
    _write(gate / "policy.toml", EMPTY_POLICY)
    _not(_gql(name), _remote_repo(tmp_path / "r"), *NEW_CATS, CATEGORY_PUSH)


@pytest.mark.parametrize("name", MUTATIONS)
def test_graphql_merge_mutation_via_curl(plain: Path, name: str) -> None:
    body = '{"query":"mutation { ' + name + '(input:{}) { x } }"}'
    _merge_denied(f"curl -d '{body}' https://api.github.com/graphql", plain)


def test_graphql_merge_pull_request_keeps_pr1_deny(plain: Path, tmp_path: Path, gate: Path) -> None:
    command = _gql("mergePullRequest")
    assert _category_of(command, plain) == CATEGORY_PUSH  # PR1 all-repo deny, unchanged
    _write(gate / "policy.toml", EMPTY_POLICY)
    _bump(gate / "policy.toml", 3)
    assert _category_of(command, plain) == CATEGORY_PUSH


def test_graphql_input_and_file_are_unknown_merges(plain: Path, tmp_path: Path) -> None:
    body = tmp_path / "q.graphql"
    _write(body, "query { viewer { login } }")
    for command in (
        f"gh api graphql --input {body}",
        f"gh api graphql --input={body}",
        f"gh api graphql -f query=@{body}",
        f"gh api graphql -F query=@{body}",
    ):
        reason = _merge_denied(command, plain)
        assert "unknown" in reason


def test_graphql_stdin_body_refused(plain: Path) -> None:
    category = _category_of("echo '{}' | gh api graphql --input -", plain)
    assert category in (CATEGORY_GATED_MERGE, CATEGORY_PUSH)


def test_graphql_plain_query_allowed(plain: Path) -> None:
    _not("gh api graphql -f query='query { viewer { login } }'", plain, *NEW_CATS)
    _not("gh api user", plain, *NEW_CATS)


def test_graphql_ref_mutations_refused_in_gated_world(plain: Path) -> None:
    for name in ("createRef", "updateRef", "updateRefs", "deleteRef"):
        assert _category_of(_gql(name), plain) in (CATEGORY_PUSH, CATEGORY_GATED_REF), name


# ---------------------------------------------------------------------------
# gh api ref / protection / ruleset writes
# ---------------------------------------------------------------------------

REF_WRITES = [
    "gh api -X POST repos/o/r/git/refs -f ref=refs/heads/feature/x -f sha=abc",
    "gh api repos/o/r/git/refs -f ref=refs/heads/feature/x -f sha=abc",  # -f implies POST
    "gh api -X PATCH repos/o/r/git/refs/heads/feature/x -f sha=abc -F force=true",
    "gh api -X DELETE repos/o/r/git/refs/heads/feature/x",
    "gh api -X DELETE repos/o/r/git/refs/tags/v1",
    "gh api -X PATCH /repos/O/R/git/refs/heads/topic -f sha=abc",
    "curl -X POST https://api.github.com/repos/o/r/git/refs --data-urlencode ref=refs/heads/f",
    "curl -X DELETE https://api.github.com/repos/o/r/git/refs/heads/feature",
    "wget --method=DELETE https://api.github.com/repos/o/r/git/refs/heads/feature",
    "http DELETE api.github.com/repos/o/r/git/refs/heads/feature",
    "gh api -X PUT repos/o/r/branches/main/protection --input p.json",
    "gh api -X PUT repos/o/r/branches/feature/x/protection -f a=b",
    "gh api -X DELETE repos/o/r/branches/main/protection",
    "gh api -X PATCH repos/o/r/branches/main/protection/required_status_checks -f a=b",
    "gh api -X POST repos/o/r/branches/main/protection/enforce_admins",
    "gh api -X POST repos/o/r/rulesets --input r.json",
    "gh api -X PUT repos/o/r/rulesets/5 -f name=x",
    "gh api -X PATCH repos/o/r/rulesets/5 -f name=x",
    "gh api -X DELETE repos/o/r/rulesets/5",
    "curl -X PUT https://api.github.com/repos/o/r/branches/main/protection -d '{}'",
    "curl -X DELETE https://api.github.com/repos/o/r/rulesets/5",
    "gh api -X POST repos/{owner}/{repo}/git/refs -f ref=refs/heads/feature",
    "gh api -X DELETE repos/$OWNER/r/git/refs/tags/v1",
    "gh api -X PUT repos/{owner}/{repo}/branches/main/protection",
    "gh api -X POST orgs/o/rulesets --input r.json",
    "gh api -X POST repositories/123/git/refs -f ref=refs/heads/feature",
]


@pytest.mark.parametrize("command", REF_WRITES)
def test_gated_ref_and_protection_writes_refused(plain: Path, command: str) -> None:
    _ref_denied(command, plain)


@pytest.mark.parametrize(
    "command",
    [
        "gh api -X POST repos/x/y/git/refs -f ref=refs/heads/feature/x -f sha=abc",
        "gh api -X DELETE repos/x/y/git/refs/heads/feature/x",
        "gh api -X PUT repos/x/y/branches/feature/protection",
        "gh api -X POST repos/x/y/rulesets",
        "gh api repos/o/r/git/refs/heads/feature",  # GET
        "gh api repos/o/r/git/refs",
        "gh api -X GET repos/o/r/git/refs/heads/feature",
        "gh api repos/o/r/branches/main/protection",
        "gh api repos/o/r/rulesets",
        "gh api repos/o/r/rulesets/5",
        "curl https://api.github.com/repos/o/r/git/refs",
        "curl -I https://api.github.com/repos/o/r/rulesets",
        "gh api -X POST repos/o/r/issues -f title=t",
        "gh api -X PUT repos/o/r/branches/feature",
    ],
)
def test_ref_reads_and_non_gated_writes_allowed(plain: Path, command: str) -> None:
    _not(command, plain, *NEW_CATS)


def test_ref_writes_in_detected_gated_repo(tmp_path: Path, gate: Path) -> None:
    _write(gate / "detected.toml", _detected("o/r"))
    cwd = _remote_repo(tmp_path / "r", OTHER_URL)
    _ref_denied("gh api -X POST repos/o/r/git/refs -f ref=refs/heads/f", cwd)
    _not("gh api -X POST repos/x/y/git/refs -f ref=refs/heads/f", cwd, *NEW_CATS)


def test_pr1_main_development_ref_rule_unchanged(plain: Path, gated: Path) -> None:
    for repo in ("x/y", "o/r"):
        for ref in ("main", "development"):
            command = f"gh api -X PATCH repos/{repo}/git/refs/heads/{ref} -f sha=abc"
            assert _category_of(command, plain) == CATEGORY_PUSH, (repo, ref)
    command = "gh api -X POST repos/x/y/git/refs -f ref=refs/heads/main -f sha=a"
    assert _category_of(command, plain) == CATEGORY_PUSH


def test_gated_ref_unparsed_text_not_refused(plain: Path) -> None:
    _not("echo repos/o/r/git/refs", plain, *NEW_CATS)


# ---------------------------------------------------------------------------
# unparseable / hidden / nested merge text
# ---------------------------------------------------------------------------


def test_unparseable_text_naming_merge_refused_when_gated(gated: Path) -> None:
    _merge_denied('gh pr merge 5 "unterminated', gated)
    _merge_denied("gh api -X PUT repos/o/r/pulls/5/merge 'unterminated", gated)


def test_unparseable_text_allowed_when_gated_set_empty(tmp_path: Path, gate: Path) -> None:
    _write(gate / "policy.toml", EMPTY_POLICY)
    _not('gh pr merge 5 "unterminated', tmp_path, *NEW_CATS)


def test_heredoc_with_merge_refused(gated: Path) -> None:
    _merge_denied("bash <<'EOF'\ngh pr merge 5\nEOF", gated)


def test_nested_shell_merge_refused(gated: Path, plain: Path) -> None:
    _merge_denied("sh -c 'gh pr merge 5'", gated)
    _merge_denied('bash -c "gh pr merge 5 -R o/r"', plain)
    _merge_denied("eval 'gh pr merge 5'", gated)
    _merge_denied("echo $(gh pr merge 5)", gated)


def test_inline_interpreter_code_with_merge_refused(gated: Path) -> None:
    _merge_denied("python -c \"import subprocess; subprocess.run(['gh','pr','merge','5'])\"", gated)


def test_commit_message_mentioning_merge_not_refused(gated: Path) -> None:
    _not("git log --grep 'gh pr merge'", gated, *NEW_CATS)
    _not("git commit -m 'document gh pr merge'", gated, *NEW_CATS)


def test_deep_nesting_with_merge_refused(gated: Path) -> None:
    cmd = "gh pr merge 5"
    for _ in range(6):
        cmd = "sh -c " + "'" + cmd.replace("'", "'\\''") + "'"
    _merge_denied(cmd, gated)


# ---------------------------------------------------------------------------
# classifier integration
# ---------------------------------------------------------------------------


def test_classifier_t0_for_new_categories(gated: Path, prot: Path, tmp_path: Path) -> None:  # noqa: F811
    _assert_gate(_cls("gh pr merge 5", gated), CATEGORY_GATED_MERGE)
    _assert_gate(
        _cls("gh api -X POST repos/o/r/git/refs -f ref=refs/heads/f", tmp_path), CATEGORY_GATED_REF
    )
    _assert_gate(_cls("echo x > src/a.py", prot), CATEGORY_PROTECTED_WRITE)
    _assert_not_gated(_cls("echo x > README.md", prot))


# ---------------------------------------------------------------------------
# protected shell writes
# ---------------------------------------------------------------------------

WRITE_FORMS = [
    "echo x > {R}/src/a.py",
    "echo x >> {R}/src/a.py",
    "echo x | tee {R}/src/a.py",
    "echo x | tee -a {R}/src/a.py",
    "cp f {R}/src/a.py",
    "cp -t {R}/src f",
    "mv f {R}/src/a.py",
    "mv {R}/src/a.py /tmp/gone",
    "rm {R}/src/a.py",
    "rm -rf {R}/src",
    "sed -i s/a/b/ {R}/src/a.py",
    "dd if=/dev/zero of={R}/src/a.py",
    "truncate -s 0 {R}/src/a.py",
    "ln -s f {R}/src/a.py",
    "install -m 644 f {R}/src/a.py",
    "chmod +x {R}/src/a.py",
    "touch {R}/src/a.py",
    "python -c \"open('{R}/src/a.py','w').write('x')\"",
    'python3 -c \'import pathlib; pathlib.Path("{R}/src/a.py").write_text("x")\'',
    "rsync -a f {R}/src/a.py",
    "vim {R}/src/a.py",
    "patch {R}/src/a.py",
    "sponge {R}/src/a.py",
    "curl -o {R}/src/a.py https://example.com/x",
    "curl --output {R}/src/a.py https://example.com/x",
    "wget -O {R}/src/a.py https://example.com/x",
    "unzip x.zip -d {R}/src",
    "echo x > {R}/src/*.py",
    "rm {R}/src/*.py",
    "echo x > {R}/.github/workflows/ci.yml",
    "cp f {R}/.github/workflows/*.yml",
]


@pytest.mark.parametrize("form", WRITE_FORMS)
def test_write_into_protected_path_refused(prot: Path, tmp_path: Path, form: str) -> None:
    (prot / "src").mkdir(exist_ok=True)
    reason = _write_denied(form.replace("{R}", str(prot)), tmp_path)
    assert "o/r" in reason


def test_reason_names_repo_and_target(prot: Path, tmp_path: Path) -> None:
    reason = _write_denied(f"echo x > {prot}/src/a.py", tmp_path)
    assert "protected repo o/r" in reason
    assert f"{prot}/src/a.py" in reason


@pytest.mark.parametrize(
    "command",
    [
        "cd {R} && echo x > src/a.py",
        "cd {R}/src && echo x > a.py",
        "cd {R}/src && rm -f a.py",
        "cd {R} && cp f src/a.py",
        "cd {R}; sed -i s/a/b/ src/a.py",
        "cd {R} && cd src && touch b.py",
        "cd {R} && vim src/a.py",
        "echo x > src/a.py",
        "echo x > ./src/../src/a.py",
        "cp f ./src/a.py",
        "touch src/new/deeper/a.py",
    ],
)
def test_relative_targets(prot: Path, command: str) -> None:
    (prot / "src").mkdir(exist_ok=True)
    cmd = command.replace("{R}", str(prot))
    if "{R}" in command:
        _write_denied(cmd, prot.parent)
    else:
        _write_denied(cmd, prot)


def test_relative_path_in_subdirectory_cwd(prot: Path) -> None:
    (prot / "src").mkdir()
    _write_denied("echo x > a.py", prot / "src")
    _write_denied("echo x > ../src/a.py", prot / "src")
    _not("echo x > a.txt", prot, CATEGORY_PROTECTED_WRITE)


def test_symlink_into_repo(prot: Path, tmp_path: Path) -> None:
    (prot / "src").mkdir()
    link = tmp_path / "lnk"
    link.symlink_to(prot / "src")
    _write_denied(f"echo x > {link}/a.py", tmp_path)
    _write_denied(f"cp f {link}/new.py", tmp_path)
    _write_denied(f"cd {link} && echo x > a.py", tmp_path)
    file_link = tmp_path / "flink"
    file_link.symlink_to(prot / "src" / "a.py")
    _write_denied(f"echo x > {file_link}", tmp_path)


def test_not_yet_existing_file_and_dirs(prot: Path, tmp_path: Path) -> None:
    assert not (prot / "src").exists()
    _write_denied(f"echo x > {prot}/src/deep/er/new.py", tmp_path)
    _write_denied(f"mkdir -p {prot}/src/deep", tmp_path)
    _write_denied(f"touch {prot}/src/x", tmp_path)


@pytest.mark.parametrize(
    "form",
    [
        "echo x > {R}/.git/hooks/pre-commit",
        "echo x >> {R}/.git/config",
        "cp f {R}/.git/hooks/pre-push",
        "rm {R}/.git/index",
        "rm -rf {R}/.git",
        "tee {R}/.git/info/exclude",
        "sed -i s/a/b/ {R}/.git/config",
        "python -c \"open('{R}/.git/config','w')\"",
        "vim {R}/.git/config",
        "chmod +x {R}/.git/hooks/pre-commit",
        "ln -sf f {R}/.git/hooks/pre-commit",
    ],
)
def test_write_into_git_dir_refused(prot: Path, tmp_path: Path, form: str) -> None:
    reason = _write_denied(form.replace("{R}", str(prot)), tmp_path)
    assert ".git" in reason


def test_reading_git_dir_allowed(prot: Path, tmp_path: Path) -> None:
    for command in (f"cat {prot}/.git/config", f"ls {prot}/.git/hooks", f"grep x {prot}/.git/HEAD"):
        _not(command, tmp_path, CATEGORY_PROTECTED_WRITE)


def test_worktree_dot_git_file(prot: Path, tmp_path: Path) -> None:
    wt = tmp_path / "wt"
    _git("worktree", "add", "-q", "-b", "wtb", str(wt), cwd=prot)
    assert (wt / ".git").is_file()
    _write_denied(f"echo x > {wt}/src/a.py", tmp_path)
    _write_denied(f"echo x > {wt}/.git", tmp_path)
    _write_denied(f"cd {wt} && echo x > src/a.py", tmp_path)
    _not(f"echo x > {wt}/README.md", tmp_path, CATEGORY_PROTECTED_WRITE)


def test_write_into_resolved_git_dir_of_worktree(prot: Path, tmp_path: Path) -> None:
    wt = tmp_path / "wt"
    _git("worktree", "add", "-q", "-b", "wtb", str(wt), cwd=prot)
    gitdir = next((prot / ".git" / "worktrees").iterdir())
    _write_denied(f"echo x > {gitdir}/HEAD", tmp_path)


@pytest.mark.parametrize(
    "command",
    [
        "echo x > {R}/README.md",
        "echo x > {R}/docs/a.md",
        "echo x > {R}/srcs/a.py",
        "echo x > {R}/.github/workflows/readme.md",
        "echo x > {R}/.github/workflows/sub/ci.yml",  # * does not cross /
        "echo x > {R}/.github/CODEOWNERS",
        "cp f {R}/tests/t.py",
        "rm {R}/README.md",
        "vim {R}/README.md",
        "python -c \"open('{R}/README.md','w')\"",
        "cat {R}/src/a.py",
        "ls {R}/src",
        "head -n1 {R}/src/a.py > /tmp/out-gate-test",
        "grep -r x {R}/src",
        "git -C {R} add -A",
        "git -C {R} diff src/a.py",
        "git -C {R} log -- src",
        "echo x > {R}/../elsewhere.txt",
    ],
)
def test_non_protected_paths_allowed(prot: Path, tmp_path: Path, command: str) -> None:
    (prot / "src").mkdir(exist_ok=True)
    _not(command.replace("{R}", str(prot)), tmp_path, CATEGORY_PROTECTED_WRITE)


def test_write_outside_any_repo_allowed(prot: Path, tmp_path: Path) -> None:
    out = tmp_path / "plain_dir"
    out.mkdir()
    _not(f"echo x > {out}/src/a.py", tmp_path, CATEGORY_PROTECTED_WRITE)
    _not("echo x > /tmp/agent-gate-pr2-test.txt", tmp_path, CATEGORY_PROTECTED_WRITE)
    _not(f"cd {out} && echo x > a.py", tmp_path, CATEGORY_PROTECTED_WRITE)


def test_flag_mode_is_ignored(prot: Path, tmp_path: Path) -> None:
    other = _remote_repo(tmp_path / "other", "https://github.com/o/other.git")
    (other / "docs").mkdir()
    _not(f"echo x > {other}/docs/a.md", tmp_path, CATEGORY_PROTECTED_WRITE)
    _not(f"echo x > {other}/.git/config", tmp_path, CATEGORY_PROTECTED_WRITE)
    # a flag-only policy has no deny rule at all
    only_flag = 'version = 1\n[[protected]]\nrepo = "o/r"\nmode = "flag"\npaths = ["src/**"]\n'
    _write(prot.parent / "agent-gate" / "policy.toml", only_flag)
    _bump(prot.parent / "agent-gate" / "policy.toml", 5)
    _not(f"echo x > {prot}/src/a.py", tmp_path, CATEGORY_PROTECTED_WRITE)
    _not(f"echo x > {other}/anything", tmp_path, CATEGORY_PROTECTED_WRITE)


def test_slug_from_second_remote(prot: Path, tmp_path: Path) -> None:
    repo = _remote_repo(tmp_path / "multi", OTHER_URL)
    _git("remote", "add", "upstream", URL, cwd=repo)
    _write_denied(f"echo x > {repo}/src/a.py", tmp_path)
    _write_denied(f"echo x > {repo}/.git/config", tmp_path)
    _not(f"echo x > {repo}/README.md", tmp_path, CATEGORY_PROTECTED_WRITE)


def test_pushurl_slug_counts(prot: Path, tmp_path: Path) -> None:
    repo = _remote_repo(tmp_path / "pu", OTHER_URL)
    _git("config", "remote.origin.pushurl", URL, cwd=repo)
    _write_denied(f"echo x > {repo}/src/a.py", tmp_path)


def test_unknown_repo_refused_while_deny_rules_exist(prot: Path, tmp_path: Path) -> None:
    noremote = _remote_repo(tmp_path / "noremote", None)
    reason = _write_denied(f"echo x > {noremote}/anything.txt", tmp_path)
    assert "unknown" in reason
    _write_denied(f"cd {noremote} && echo x > a", tmp_path)
    nongithub = _remote_repo(tmp_path / "ng", "https://gitlab.com/o/r.git")
    _write_denied(f"echo x > {nongithub}/a", tmp_path)


def test_unknown_repo_via_insteadof_and_include(prot: Path, tmp_path: Path) -> None:
    rewritten = _remote_repo(tmp_path / "rw")
    _git("config", "url.https://example.org/.insteadOf", "gh:", cwd=rewritten)
    _write_denied(f"echo x > {rewritten}/a", tmp_path)
    included = _remote_repo(tmp_path / "inc")
    _git("config", "include.path", "../other", cwd=included)
    _write_denied(f"echo x > {included}/a", tmp_path)


def test_unknown_repo_outside_is_allowed(prot: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    _not(f"echo x > {outside}/a", tmp_path, CATEGORY_PROTECTED_WRITE)
    _not("echo x > a", outside, CATEGORY_PROTECTED_WRITE)


def test_unknown_repo_allowed_without_deny_rules(tmp_path: Path, gate: Path) -> None:
    _write(gate / "policy.toml", GATED_POLICY)
    noremote = _remote_repo(tmp_path / "noremote", None)
    _not(f"echo x > {noremote}/a", tmp_path, CATEGORY_PROTECTED_WRITE)
    _not(f"echo x > {noremote}/.git/config", tmp_path, CATEGORY_PROTECTED_WRITE)


def test_no_policy_means_no_write_rule(tmp_path: Path, gate: Path) -> None:
    repo = _remote_repo(tmp_path / "r")
    _not(f"echo x > {repo}/src/a.py", tmp_path, CATEGORY_PROTECTED_WRITE)


def test_invalid_policy_does_not_add_write_refusals(tmp_path: Path, gate: Path) -> None:
    _write(gate / "policy.toml", "version = 9\n")
    repo = _remote_repo(tmp_path / "r")
    _not(f"echo x > {repo}/src/a.py", tmp_path, CATEGORY_PROTECTED_WRITE)


def test_nested_shell_write_refused(prot: Path, tmp_path: Path) -> None:
    _write_denied(f"sh -c 'echo x > {prot}/src/a.py'", tmp_path)
    _write_denied(f"bash -c 'cd {prot} && touch src/a.py'", tmp_path)


def test_home_form_target(prot: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    _write_denied("echo x > ~/prot/src/a.py", tmp_path)
    _write_denied("echo x > $HOME/prot/src/a.py", tmp_path)


def test_known_variable_substitution(prot: Path, tmp_path: Path) -> None:
    _write_denied(f"D={prot}/src; echo x > $D/a.py", tmp_path)


def test_dynamic_targets_left_to_path_guard(prot: Path, tmp_path: Path) -> None:
    _not("echo x > $UNKNOWN/a.py", tmp_path, CATEGORY_PROTECTED_WRITE)
    _not(f"echo x > {prot}/src/$(date).py", tmp_path, CATEGORY_PROTECTED_WRITE)


# --- glob semantics through evaluate ---------------------------------------


def _globs_policy(gate: Path, *paths: str) -> None:
    quoted = ", ".join(f'"{p}"' for p in paths)
    _write(
        gate / "policy.toml",
        f'version = 1\n[[protected]]\nrepo = "o/r"\nmode = "deny"\npaths = [{quoted}]\n',
    )


@pytest.fixture
def grepo(tmp_path: Path, gate: Path) -> Path:  # noqa: F811
    return _remote_repo(tmp_path / "g")


def test_glob_directory_entry_covers_everything_beneath(grepo: Path, gate: Path) -> None:  # noqa: F811
    _globs_policy(gate, "docs")
    _write_denied(f"echo x > {grepo}/docs/a/b/c.md", grepo.parent)
    _write_denied(f"echo x > {grepo}/docs", grepo.parent)
    _not(f"echo x > {grepo}/docs2/a.md", grepo.parent, CATEGORY_PROTECTED_WRITE)
    _not(f"echo x > {grepo}/x/docs/a.md", grepo.parent, CATEGORY_PROTECTED_WRITE)


def test_glob_leading_double_star(grepo: Path, gate: Path) -> None:  # noqa: F811
    _globs_policy(gate, "**/*.lock")
    _write_denied(f"echo x > {grepo}/a.lock", grepo.parent)
    _write_denied(f"echo x > {grepo}/x/y/a.lock", grepo.parent)
    _not(f"echo x > {grepo}/a.lock.txt", grepo.parent, CATEGORY_PROTECTED_WRITE)


def test_glob_middle_double_star_zero_or_more_dirs(grepo: Path, gate: Path) -> None:  # noqa: F811
    _globs_policy(gate, "src/**/gen.py")
    _write_denied(f"echo x > {grepo}/src/gen.py", grepo.parent)
    _write_denied(f"echo x > {grepo}/src/a/b/gen.py", grepo.parent)
    _not(f"echo x > {grepo}/src/a/other.py", grepo.parent, CATEGORY_PROTECTED_WRITE)
    _not(f"echo x > {grepo}/gen.py", grepo.parent, CATEGORY_PROTECTED_WRITE)


def test_glob_trailing_double_star(grepo: Path, gate: Path) -> None:  # noqa: F811
    _globs_policy(gate, "pkg/**")
    _write_denied(f"echo x > {grepo}/pkg/a", grepo.parent)
    _write_denied(f"echo x > {grepo}/pkg/a/b/c", grepo.parent)
    _not(f"echo x > {grepo}/pkgx/a", grepo.parent, CATEGORY_PROTECTED_WRITE)


def test_glob_star_does_not_cross_slash(grepo: Path, gate: Path) -> None:  # noqa: F811
    _globs_policy(gate, "ci/*.yml", "a?c.txt")
    _write_denied(f"echo x > {grepo}/ci/x.yml", grepo.parent)
    _not(f"echo x > {grepo}/ci/sub/x.yml", grepo.parent, CATEGORY_PROTECTED_WRITE)
    _write_denied(f"echo x > {grepo}/abc.txt", grepo.parent)
    _not(f"echo x > {grepo}/a/c.txt", grepo.parent, CATEGORY_PROTECTED_WRITE)


def test_glob_anchored_and_case_sensitive(grepo: Path, gate: Path) -> None:  # noqa: F811
    _globs_policy(gate, "src/**")
    _not(f"echo x > {grepo}/sub/src/a.py", grepo.parent, CATEGORY_PROTECTED_WRITE)
    _not(f"echo x > {grepo}/SRC/a.py", grepo.parent, CATEGORY_PROTECTED_WRITE)


def test_destructive_verb_on_directory_above_protected_files(grepo: Path, gate: Path) -> None:  # noqa: F811
    _globs_policy(gate, "src/**")
    (grepo / "src").mkdir()
    _write_denied(f"rm -rf {grepo}/src", grepo.parent)
    _write_denied(f"mv {grepo}/src /tmp/elsewhere-gate-test", grepo.parent)
    _write_denied(f"cp -r x {grepo}/src", grepo.parent)


ABOVE_FORMS = [
    "rm -rf src",
    "rm -r src",
    "rm -fr ./src",
    "rm -R src",
    "rm --recursive src",
    "mv src /tmp/gate-moved",
    "mv /tmp/gate-in src",
    "rm -rf .github",
    "mv .github /tmp/gate-moved",
    "find .github -delete",
    "find src -type f -delete",
    "find src -name '*.py' -exec rm {} +",
    "find . -delete",
    "chmod -R 000 src",
    "chown -R nobody src",
    "cp -r /tmp/gate-in src",
    "cp -a /tmp/gate-in src",
    "rsync -a --delete /tmp/gate-in/ src/",
    "rsync --delete-after -a /tmp/gate-in/ src",
    "tar -xf /tmp/a.tar -C src",
    "tar -xf /tmp/a.tar",
    "unzip /tmp/a.zip -d src",
    "rm -rf .",
    "rm -rf ..",
    "cd src && rm -rf .",
]
ABOVE_ALLOWED = [
    "rm -r docs",
    "rm -rf build",
    "rm src/other.py",  # a file outside the protected globs
    "rm -r src/other",
    "mv docs /tmp/gate-moved",
    "chmod -R 755 docs",
    "cp -r /tmp/gate-in docs",
    "find docs -delete",
    "find src -name x",
    "rsync -a /tmp/gate-in/ src/",
    "tar -tf /tmp/a.tar",
    "cp /tmp/gate-in src/other.py",
]


@pytest.fixture
def above_repo(grepo: Path, gate: Path) -> Path:
    _globs_policy(gate, "src/oracle/**", ".github/workflows/*.yml")
    for d in ("src/oracle", "src/other", ".github/workflows", "docs", "build"):
        (grepo / d).mkdir(parents=True)
    return grepo


@pytest.mark.parametrize("form", ABOVE_FORMS)
def test_directory_above_protected_glob_refused(above_repo: Path, form: str) -> None:
    cwd = above_repo / "src" if form.startswith("cd src") else above_repo
    if form.startswith("cd src"):
        form = form.replace("cd src && ", "")
        cwd = above_repo / "src"
    elif form == "rm -rf ..":
        cwd = above_repo / "docs"
    reason = _write_denied(form, cwd)
    assert "protected repo o/r" in reason


@pytest.mark.parametrize("form", ABOVE_ALLOWED)
def test_directory_not_above_protected_glob_allowed(above_repo: Path, form: str) -> None:
    _not(form, above_repo, CATEGORY_PROTECTED_WRITE)


def test_repo_root_as_target_refused(above_repo: Path, tmp_path: Path) -> None:
    _write_denied(f"rm -rf {above_repo}", tmp_path)
    _write_denied(f"mv {above_repo} /tmp/gate-moved", tmp_path)
    _write_denied(f"find {above_repo} -delete", tmp_path)


def test_ancestor_of_repo_root_is_a_known_gap(above_repo: Path, tmp_path: Path) -> None:
    _not(f"rm -rf {tmp_path}/nothing-here", tmp_path, CATEGORY_PROTECTED_WRITE)


@pytest.mark.parametrize(
    "form",
    [
        "mv src/oracle/x.py /tmp/gate-moved",
        "mv src/oracle /tmp/gate-moved",
        "rm src/oracle/x.py",
        "rm -f src/oracle/sub/y.py",
        "truncate -s 0 src/oracle/x.py",
        ": > src/oracle/x.py",
        "> src/oracle/x.py",
        "ln -sf /tmp/gate-in src/oracle/x.py",
        "ln -sf /tmp/gate-in .github/workflows/ci.yml",
        "cp /tmp/gate-in src/oracle/x.py",
        "shred src/oracle/x.py",
    ],
)
def test_source_and_overwrite_forms_refused(above_repo: Path, form: str) -> None:
    (above_repo / "src/oracle/x.py").write_text("x")
    _write_denied(form, above_repo)


def test_multiple_entries_for_one_repo_are_pooled(grepo: Path, gate: Path) -> None:  # noqa: F811
    _write(
        gate / "policy.toml",
        'version = 1\n[[protected]]\nrepo = "o/r"\nmode = "deny"\npaths = ["a/**"]\n'
        '[[protected]]\nrepo = "O/R"\nmode = "deny"\npaths = ["b/**"]\n',
    )
    _write_denied(f"echo x > {grepo}/a/x", grepo.parent)
    _write_denied(f"echo x > {grepo}/b/x", grepo.parent)


# --- review round 1 (Sourcery) -------------------------------------------------


def test_wildcard_target_expands_to_protected_file(grepo: Path, gate: Path) -> None:  # noqa: F811
    _globs_policy(gate, "ci/secret.yml")
    (grepo / "ci").mkdir()
    (grepo / "ci/secret.yml").write_text("x")
    _write_denied("rm ci/s*.yml", grepo)
    _write_denied("rm ci/secre?.yml", grepo)
    _write_denied(f"rm {grepo}/c*/secret.yml", grepo.parent)
    _not("rm ci/n*.yml", grepo, CATEGORY_PROTECTED_WRITE)


def test_destructive_dir_under_wildcard_glob_segment(grepo: Path, gate: Path) -> None:  # noqa: F811
    _globs_policy(gate, "pkg/*/gen/*.py")
    (grepo / "pkg/a/gen").mkdir(parents=True)
    (grepo / "docs").mkdir()
    _write_denied("rm -rf pkg/a", grepo)
    _write_denied("rm -rf pkg/a/gen", grepo)
    _write_denied("mv pkg/a /tmp/gate-moved", grepo)
    _not("rm -rf docs", grepo, CATEGORY_PROTECTED_WRITE)
    _not("rm -rf pkg/a/other", grepo, CATEGORY_PROTECTED_WRITE)


def test_dot_prefixed_glob_protects_like_plain_glob(grepo: Path, gate: Path) -> None:  # noqa: F811
    _globs_policy(gate, "./src/**", "./docs//a.md")
    _write_denied(f"echo x > {grepo}/src/a.py", grepo.parent)
    _write_denied(f"echo x > {grepo}/docs/a.md", grepo.parent)
    assert (
        policy_globs.compile_glob("./src/**").pattern == policy_globs.compile_glob("src/**").pattern
    )
    with pytest.raises(ValueError):
        policy_globs.compile_glob("./")


def test_copy_creating_protected_basename_refused(grepo: Path, gate: Path) -> None:  # noqa: F811
    _globs_policy(gate, "conf/*.lock")
    (grepo / "conf").mkdir()
    _write_denied("cp /tmp/gate-in/a.lock conf", grepo)
    _write_denied("cp /tmp/gate-in/a.lock conf/", grepo)
    _write_denied("cp -t conf /tmp/gate-in/a.lock", grepo)
    _write_denied("mv /tmp/gate-in/a.lock conf", grepo)
    _not("cp /tmp/gate-in/a.txt conf", grepo, CATEGORY_PROTECTED_WRITE)


def test_recursive_chgrp_and_bsdtar_destination(above_repo: Path, tmp_path: Path) -> None:
    _write_denied("chgrp -R staff src", above_repo)
    _write_denied("chgrp staff src/oracle/x.py", above_repo)
    _not("chgrp -R staff docs", above_repo, CATEGORY_PROTECTED_WRITE)
    _write_denied(f"bsdtar -xf /tmp/a.tar -C {above_repo}/src", tmp_path)
    _write_denied("bsdtar -xf /tmp/a.tar -C src", above_repo)
    _not("bsdtar -xf /tmp/a.tar -C docs", above_repo, CATEGORY_PROTECTED_WRITE)


@pytest.mark.parametrize(
    "form",
    [
        "find -L {r}/src -delete",
        "find -H {r}/src -name x -delete",
        "find -P {r}/src -delete",
        "find -O3 {r}/src -delete",
        "find -D tree {r}/src -delete",
    ],
)
def test_find_global_options_before_start_point(
    above_repo: Path, tmp_path: Path, form: str
) -> None:
    _write_denied(form.format(r=above_repo), tmp_path)
    _not(f"find -L {above_repo}/docs -delete", tmp_path, CATEGORY_PROTECTED_WRITE)


def test_editor_names_target_in_unknown_repo(prot: Path, tmp_path: Path) -> None:  # noqa: F811
    noremote = _remote_repo(tmp_path / "noremote", None)
    _write_denied(f"vim {noremote}/a.py", tmp_path)
    _write_denied(f"nano {noremote}/a.py", tmp_path)
    _not(f"cat {noremote}/a.py", tmp_path, CATEGORY_PROTECTED_WRITE)


# --- caching and fail-closed ---------------------------------------------------


def test_repo_lookup_cached_per_evaluate(
    prot: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[object] = []
    real = agent_gate.resolve_slugs

    def spy(git_dir):  # type: ignore[no-untyped-def]
        calls.append(git_dir)
        return real(git_dir)

    monkeypatch.setattr(agent_gate, "resolve_slugs", spy)
    cmd = " ; ".join(f"echo x > {prot}/README{i}.md" for i in range(6))
    _not(cmd, tmp_path, CATEGORY_PROTECTED_WRITE)
    assert len(calls) == 1


def test_exception_in_write_check_fails_closed(
    prot: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise RuntimeError("kaboom")

    monkeypatch.setattr(agent_gate, "resolve_slugs", boom)
    v = _verdict(f"echo x > {prot}/README.md", tmp_path)
    assert v is not None
    assert v.category == CATEGORY_CONFIG
    assert "kaboom" in v.reason


def test_exception_in_gated_lookup_fails_closed(
    gated: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom() -> frozenset[str]:
        raise RuntimeError("kaboom")

    monkeypatch.setattr(agent_gate, "gated_repos", boom)
    v = _verdict("gh pr merge 5", gated)
    assert v is not None
    assert v.category == CATEGORY_CONFIG
    assert "kaboom" in v.reason


# ---------------------------------------------------------------------------
# policy_globs (port of mcp-git identity/agent_gate/globs.py)
# ---------------------------------------------------------------------------


def _m(pattern: str, path: str) -> bool:
    return policy_globs.matches_any((policy_globs.compile_glob(pattern),), path)


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        ("src/**", "src/a.py", True),
        ("src/**", "src/a/b/c.py", True),
        ("src/**", "src", False),
        ("src/**", "srcx/a.py", False),
        ("src/*.py", "src/a.py", True),
        ("src/*.py", "src/a/b.py", False),
        ("src/?.py", "src/a.py", True),
        ("src/?.py", "src/ab.py", False),
        ("src/?.py", "src//.py", False),
        ("**/*.lock", "a.lock", True),
        ("**/*.lock", "x/y/a.lock", True),
        ("**/*.lock", "a.lockx", False),
        ("a/**/b", "a/b", True),
        ("a/**/b", "a/x/y/b", True),
        ("a/**/b", "a/x/y/c", False),
        ("a/**/b", "ab", False),
        (".github/workflows", ".github/workflows/ci.yml", True),
        (".github/workflows", ".github/workflows", True),
        (".github/workflows", ".github", False),
        ("docs/*.md", "docs/a.md", True),
        ("docs/*.md", "docs/sub/a.md", False),
        ("SRC/**", "src/a.py", False),
        ("/src/**", "src/a.py", True),
        ("src/**/", "src/a.py", True),
        ("[ab].txt", "a.txt", True),
        ("[ab].txt", "c.txt", False),
        ("[!ab].txt", "c.txt", True),
        ("[!ab].txt", "a.txt", False),
        ("a[b", "a[b", True),
        ("a.b", "axb", False),
        ("*", "a", True),
        ("*", "a/b", True),  # the prefix "a" matches
        ("src/*", "src/a/b", True),  # the prefix "src/a" matches: a directory covers beneath
    ],
)
def test_glob_matching(pattern: str, path: str, expected: bool) -> None:
    assert _m(pattern, path) is expected


@pytest.mark.parametrize("pattern", ["", "   ", "/", "!src/**"])
def test_compile_glob_rejects_empty_and_negated(pattern: str) -> None:
    with pytest.raises(ValueError, match="unsupported glob"):
        policy_globs.compile_glob(pattern)


def test_compile_glob_invalid_class_is_value_error() -> None:
    with pytest.raises(ValueError, match="invalid glob"):
        policy_globs.compile_glob("[z-a].txt")


def test_normalize_repo_path() -> None:
    assert policy_globs.normalize_repo_path("./a//b/") == "a/b"
    assert policy_globs.normalize_repo_path("/a/./b") == "a/b"
    assert policy_globs.normalize_repo_path("a\\b") == "a/b"
    assert policy_globs.normalize_repo_path(".") == ""
    assert policy_globs.normalize_repo_path("") == ""


def test_matches_any_tests_every_prefix_and_every_pattern() -> None:
    pats = tuple(policy_globs.compile_glob(p) for p in ("x/y", "docs"))
    assert policy_globs.matches_any(pats, "x/y/z/w.txt")
    assert policy_globs.matches_any(pats, "docs/a")
    assert not policy_globs.matches_any(pats, "x/z")
    assert not policy_globs.matches_any((), "x")


def test_invalid_deny_glob_fails_closed(tmp_path: Path, gate: Path) -> None:  # noqa: F811
    _write(
        gate / "policy.toml",
        'version = 1\n[[protected]]\nrepo = "o/r"\nmode = "deny"\npaths = ["[z-a].txt"]\n',
    )
    repo = _remote_repo(tmp_path / "r")
    _write_denied(f"echo x > {repo}/anything.txt", tmp_path)
    _not("echo x > /tmp/gate-pr2-outside.txt", tmp_path, CATEGORY_PROTECTED_WRITE)
