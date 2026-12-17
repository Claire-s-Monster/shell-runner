"""Agent gate: PR approvals in a gated repo are T0 (``agent_gate_gated_approve``).

gh pr review --approve, REST review create / submit with event=APPROVE, the GraphQL review
mutations; fail closed when the event or the repo cannot be determined.
"""

from __future__ import annotations

# ruff: noqa: F811  (the imported `gate` fixture is requested by argument name)
from pathlib import Path

import pytest

from shell_runner import agent_gate
from shell_runner.agent_gate import CATEGORY_GATED_APPROVE

from .test_agent_gate import _write, gate  # noqa: F401  (fixture)
from .test_agent_gate_protected_commit import _remote_repo

APPROVE_HINT = "; the owner approves gated repos by hand"
GATED_POLICY = 'version = 1\n[gated]\nrepos = ["o/r"]\n'
EMPTY_POLICY = "version = 1\n"
OTHER_URL = "https://github.com/x/y.git"


def _verdict(command: str, cwd: Path, env: dict[str, str] | None = None):
    return agent_gate.evaluate(command, str(cwd), env)


def _denied(command: str, cwd: Path, env: dict[str, str] | None = None) -> str:
    v = _verdict(command, cwd, env)
    assert v is not None, command
    assert v.category == CATEGORY_GATED_APPROVE, (command, v)
    assert v.reason.endswith(APPROVE_HINT), v.reason
    return v.reason


def _not(command: str, cwd: Path) -> None:
    """The gate allows `command` outright: no verdict at all, not just no approve verdict."""
    v = _verdict(command, cwd)
    assert v is None, (command, v)


@pytest.fixture
def gated(tmp_path: Path, gate: Path) -> Path:  # noqa: F811
    _write(gate / "policy.toml", GATED_POLICY)
    return _remote_repo(tmp_path / "gated")


@pytest.fixture
def plain(tmp_path: Path, gated: Path) -> Path:
    return _remote_repo(tmp_path / "plain", OTHER_URL)


@pytest.fixture
def nowhere(tmp_path: Path) -> Path:
    d = tmp_path / "nowhere"
    d.mkdir()
    return d


# --- gh pr review --approve -------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "gh pr review 5 --approve -R o/r",
        "gh pr review 5 -a -R o/r",
        "gh pr review -R o/r 5 --approve",
        "gh pr review --approve 5 --repo o/r",
        "gh pr review 5 --approve --repo=o/r",
        "gh pr review 5 --approve -b LGTM -R o/r",
        "gh pr review 5 -a -b 'looks good' -R O/R",
        "gh pr review 5 -ab LGTM -R o/r",
        "gh pr -R o/r review 5 --approve",
        "gh -R o/r pr review 5 --approve",
        "gh pr review https://github.com/o/r/pull/5 --approve",
        "/usr/bin/gh pr review 5 --approve -R o/r",
        "GH_REPO=o/r gh pr review 5 --approve",
        "echo hi && gh pr review 5 --approve -R o/r",
    ],
)
def test_gh_pr_review_approve_named_gated_repo(plain: Path, nowhere: Path, command: str) -> None:
    _denied(command, plain)
    _denied(command, nowhere)


@pytest.mark.parametrize(
    "command",
    ["gh pr review 5 --approve", "gh pr review --approve", "gh pr review 5 -a -b ok"],
)
def test_gh_pr_review_approve_from_gated_cwd(gated: Path, command: str) -> None:
    assert "o/r" in _denied(command, gated)


def test_gh_pr_review_approve_unknown_repo_refused(plain: Path, nowhere: Path) -> None:
    _denied("gh pr review 5 --approve -R $REPO", plain)
    _denied("gh pr review 5 --approve", nowhere)


@pytest.mark.parametrize(
    "command",
    [
        "gh pr review 5 --comment -b hi",
        "gh pr review 5 --request-changes -b no",
        "gh pr review 5 -r -b no",
        "gh pr view 5",
        "gh pr merge-not-this 5",
    ],
)
def test_gh_pr_review_non_approve_allowed(gated: Path, command: str) -> None:
    _not(command, gated)


def test_gh_pr_review_approve_non_gated_allowed(gated: Path, plain: Path) -> None:
    _not("gh pr review 5 --approve", plain)
    _not("gh pr review 5 --approve -R x/y", gated)
    _not("gh pr review https://github.com/x/y/pull/5 --approve", gated)


# --- REST -------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "gh api -X POST repos/o/r/pulls/5/reviews -f event=APPROVE",
        "gh api repos/o/r/pulls/5/reviews -f event=APPROVE",
        "gh api repos/o/r/pulls/5/reviews -F event=approve",
        "gh api repos/o/r/pulls/5/reviews --field event=Approve",
        "gh api repos/o/r/pulls/5/reviews --raw-field event=APPROVE",
        "gh api repos/o/r/pulls/5/reviews --raw-field=event=APPROVE",
        "gh api repos/o/r/pulls/5/reviews -fevent=APPROVE -f body=hi",
        "gh api -X POST repos/O/R/pulls/5/reviews/77/events -f event=APPROVE",
        "gh api --method POST /repos/o/r/pulls/5/reviews -f body=x -f event=APPROVE",
        'curl -X POST https://api.github.com/repos/o/r/pulls/5/reviews -d \'{"event":"APPROVE"}\'',
        'curl https://api.github.com/repos/o/r/pulls/5/reviews --data \'{"event": "approve"}\'',
        "curl -X POST https://api.github.com/repos/o/r/pulls/5/reviews/9/events -d event=APPROVE",
        "curl -X POST https://api.github.com/repos/o/r/pulls/5/reviews --data-urlencode event=APPROVE",
        'wget --post-data=\'{"event":"APPROVE"}\' https://api.github.com/repos/o/r/pulls/5/reviews',
    ],
)
def test_rest_approve_in_gated_repo(plain: Path, command: str) -> None:
    _denied(command, plain)


@pytest.mark.parametrize(
    "command",
    [
        "gh api repos/o/r/pulls/5/reviews --input review.json",
        "gh api repos/o/r/pulls/5/reviews --input -",
        "gh api repos/o/r/pulls/5/reviews -f event=$EV",
        'gh api repos/o/r/pulls/5/reviews -f event="$(cat ev)"',
        'gh api repos/o/r/pulls/5/reviews -f "$FIELD"',
        "gh api repos/o/r/pulls/5/reviews/9/events --input -",
        "curl -X POST https://api.github.com/repos/o/r/pulls/5/reviews -d @body.json",
        'curl -X POST https://api.github.com/repos/o/r/pulls/5/reviews -d "$BODY"',
        "curl -X POST https://api.github.com/repos/o/r/pulls/5/reviews -d @-",
    ],
)
def test_rest_review_fail_closed_when_event_unknown(plain: Path, command: str) -> None:
    _denied(command, plain)


def test_rest_review_body_file_is_read(plain: Path, tmp_path: Path) -> None:
    approve = tmp_path / "approve.json"
    approve.write_text('{"event": "APPROVE"}')
    comment = tmp_path / "comment.json"
    comment.write_text('{"event": "COMMENT", "body": "x"}')
    base = "gh api repos/o/r/pulls/5/reviews --input"
    _denied(f"{base} {approve}", plain)
    _not(f"{base} {comment}", plain)


@pytest.mark.parametrize(
    "command",
    [
        "gh api repos/o/r/pulls/5/reviews -f event=COMMENT -f body=hi",
        "gh api repos/o/r/pulls/5/reviews -f event=REQUEST_CHANGES",
        "gh api repos/o/r/pulls/5/reviews/9/events -f event=COMMENT",
        "gh api repos/o/r/pulls/5/reviews",
        "gh api repos/o/r/pulls/5/reviews/9/comments",
        "gh api -X GET repos/o/r/pulls/5/reviews",
        "gh api repos/o/r/pulls/5/reviews/9",
        "curl https://api.github.com/repos/o/r/pulls/5/reviews",
        'curl -X POST https://api.github.com/repos/o/r/pulls/5/reviews -d \'{"event":"COMMENT"}\'',
        'curl -X POST https://api.github.com/repos/o/r/pulls/5/comments -d \'{"body":"APPROVE"}\'',
    ],
)
def test_rest_non_approve_allowed(gated: Path, command: str) -> None:
    _not(command, gated)


def test_rest_approve_non_gated_allowed(gated: Path, plain: Path) -> None:
    _not("gh api -X POST repos/x/y/pulls/5/reviews -f event=APPROVE", plain)
    _not("gh api -X POST repos/x/y/pulls/5/reviews -f event=APPROVE", gated)
    _not("gh api repos/x/y/pulls/5/reviews --input -", gated)


def test_rest_approve_unknown_repo_refused(plain: Path) -> None:
    _denied("gh api repos/{owner}/{repo}/pulls/5/reviews -f event=APPROVE", plain)
    _denied("gh api repos/$O/$R/pulls/5/reviews -f event=APPROVE", plain)


# --- GraphQL ----------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        'gh api graphql -f query=\'mutation { addPullRequestReview(input:{pullRequestId:"X", '
        "event: APPROVE}) { clientMutationId } }'",
        'gh api graphql -f query=\'mutation { submitPullRequestReview(input:{pullRequestId:"X", '
        "event: APPROVE}) { clientMutationId } }'",
        "gh api graphql -f query='mutation($e: PullRequestReviewEvent!) "
        "{ addPullRequestReview(input:{event: $e}) { clientMutationId } }' -f e=APPROVE",
        "gh api graphql -f query='mutation { addPullRequestReview(input:{event: approve}) "
        "{ clientMutationId } }'",
        'curl -X POST https://api.github.com/graphql -d \'{"query":"mutation { '
        "addPullRequestReview(input:{event: APPROVE}) { clientMutationId } }\"}'",
    ],
)
def test_graphql_approve_refused(plain: Path, command: str) -> None:
    _denied(command, plain)


@pytest.mark.parametrize(
    "command",
    [
        "gh api graphql -f query='mutation($e: PullRequestReviewEvent!) "
        "{ addPullRequestReview(input:{event: $e}) { clientMutationId } }' -f e=$EV",
        "gh api graphql -f query='mutation($e: PullRequestReviewEvent!) "
        "{ submitPullRequestReview(input:{event: $e}) { clientMutationId } }'",
        'gh api graphql -f query="mutation { addPullRequestReview(input:{event: $EV}) { x } }"',
    ],
)
def test_graphql_review_fail_closed_when_event_unknown(plain: Path, command: str) -> None:
    _denied(command, plain)


@pytest.mark.parametrize(
    "command",
    [
        "gh api graphql -f query='mutation { addPullRequestReview(input:{event: COMMENT}) "
        "{ clientMutationId } }'",
        "gh api graphql -f query='mutation { submitPullRequestReview(input:{event: REQUEST_CHANGES}) "
        "{ clientMutationId } }'",
        "gh api graphql -f query='mutation($e: PullRequestReviewEvent!) "
        "{ addPullRequestReview(input:{event: $e}) { clientMutationId } }' -f e=COMMENT",
        "gh api graphql -f query='query { viewer { login } }'",
    ],
)
def test_graphql_non_approve_allowed(gated: Path, command: str) -> None:
    _not(command, gated)


def test_graphql_approve_empty_gated_set_allowed(tmp_path: Path, gate: Path) -> None:
    _write(gate / "policy.toml", EMPTY_POLICY)
    cmd = (
        "gh api graphql -f query='mutation { addPullRequestReview(input:{event: APPROVE}) "
        "{ clientMutationId } }'"
    )
    _not(cmd, tmp_path)


# --- unanalysed text, empty gated set, gate state ---------------------------


def test_inline_python_and_heredoc_approve_refused(plain: Path) -> None:
    _denied(
        "python3 -c \"import requests; requests.post('https://api.github.com/repos/o/r/"
        "pulls/5/reviews', json={'event': 'APPROVE'})\"",
        plain,
    )
    _denied("bash -c 'gh pr review 5 --approve -R o/r'", plain)
    _denied("cat <<EOF\ngh pr review 5 --approve -R o/r\nEOF", plain)


def test_inline_python_comment_review_allowed(plain: Path) -> None:
    _not(
        "python3 -c \"import requests; requests.post('https://api.github.com/repos/o/r/"
        "pulls/5/reviews', json={'event': 'COMMENT'})\"",
        plain,
    )


def test_empty_gated_set_keeps_current_behaviour(tmp_path: Path, gate: Path) -> None:
    _write(gate / "policy.toml", EMPTY_POLICY)
    repo = _remote_repo(tmp_path / "r")
    for cwd in (repo, tmp_path):
        _not("gh pr review 5 --approve", cwd)
        _not("gh pr review 5 --approve -R o/r", cwd)
        _not("gh api -X POST repos/o/r/pulls/5/reviews -f event=APPROVE", cwd)
        _not("gh api repos/o/r/pulls/5/reviews --input -", cwd)


def test_no_policy_file_allows_approve(tmp_path: Path, gate: Path) -> None:
    repo = _remote_repo(tmp_path / "r")
    _not("gh pr review 5 --approve", repo)


def test_invalid_policy_refuses_approve(tmp_path: Path, gate: Path) -> None:
    _write(gate / "policy.toml", "version = 9\n")
    repo = _remote_repo(tmp_path / "r", OTHER_URL)
    assert "invalid" in _denied("gh pr review 5 --approve", repo)
    _denied("gh api repos/x/y/pulls/5/reviews -f event=APPROVE", repo)


@pytest.mark.parametrize(
    "body",
    [
        '{"event"   : "APPROVE"}',
        '{"event"\n: "APPROVE"}',
        '{"event" :\n   "approve"}',
        '{ "event"\t:\t"APPROVE" }',
    ],
)
def test_rest_approve_spaced_json(plain: Path, tmp_path: Path, body: str) -> None:
    url = "https://api.github.com/repos/O/R/pulls/5/reviews"
    _denied(f"curl -X POST {url} -d '{body}'", plain)
    f = tmp_path / "b.json"
    f.write_text(body)
    _denied(f"gh api repos/o/r/pulls/5/reviews --input {f}", plain)


def test_rest_spaced_json_non_approve_allowed(plain: Path, gated: Path) -> None:
    url = "https://api.github.com/repos/o/r/pulls/5/reviews"
    _not(f'curl -X POST {url} -d \'{{"event"   : "COMMENT"}}\'', gated)
    _not(f'curl -X POST {url} -d \'{{"body": "hi"}}\'', gated)


def test_rest_no_event_approve_word_refused(gated: Path) -> None:
    url = "https://api.github.com/repos/o/r/pulls/5/reviews"
    _denied(f'curl -X POST {url} -d \'{{"body": "please approve"}}\'', gated)


@pytest.mark.parametrize(
    "command",
    [
        "http POST https://api.github.com/repos/o/r/pulls/5/reviews event:='\"APPROVE\"'",
        "http POST https://api.github.com/repos/o/r/pulls/5/reviews event=APPROVE",
        "xh POST https://api.github.com/repos/o/r/pulls/5/reviews event:='\"approve\"'",
    ],
)
def test_httpie_raw_json_event_approve_refused(plain: Path, command: str) -> None:
    _denied(command, plain)


def test_httpie_raw_json_event_comment_allowed(gated: Path) -> None:
    url = "https://api.github.com/repos/o/r/pulls/5/reviews"
    _not(f"http POST {url} event:='\"COMMENT\"'", gated)


def test_oversized_body_file_is_unreadable_not_truncated(plain: Path, tmp_path: Path) -> None:
    big = tmp_path / "big.json"
    pad = " " * (agent_gate._MAX_BODY_BYTES + 10)
    big.write_text('{"body": "x"' + pad + ', "event": "APPROVE"}')
    assert agent_gate._read_body(str(big), [str(tmp_path)]) is None
    _denied(f"gh api repos/o/r/pulls/5/reviews --input {big}", plain)


def test_detected_toml_gates_approve(tmp_path: Path, gate: Path) -> None:
    _write(gate / "detected.toml", '[repos."o/r"]\ndetected_at = "2026-01-01"\n')
    repo = _remote_repo(tmp_path / "det")
    _denied("gh pr review 5 --approve", repo)
    _not("gh pr review 5 --approve -R x/y", repo)
