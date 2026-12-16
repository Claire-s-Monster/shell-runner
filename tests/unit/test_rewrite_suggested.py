"""Issue #219 phase 1: git -C and <glob> rule gaps, and the rewrite_suggested rewrites."""

from __future__ import annotations

import dataclasses
import os
from pathlib import Path

import pytest

from shell_runner import executor, offload, rewrite
from shell_runner.catalog import Rule, Tier
from shell_runner.classifier import PERMISSIVENESS, ClassificationResult, classify

AGENT = "some-agent"
ENV = {"HOME": "/nonexistent-home"}
T1, T2, T3 = Tier.AUTO_LOG, Tier.AUTO_CAPPED, Tier.APPROVE_ONCE


@pytest.fixture(autouse=True)
def _roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(executor, "_CWD_ROOTS", [tmp_path.resolve()])
    monkeypatch.setenv("SHELL_RUNNER_CONFIG_DIR", str(tmp_path / "no-rules"))


@pytest.fixture
def work(tmp_path: Path) -> Path:
    root = (tmp_path / "work").resolve()
    (root / "sub").mkdir(parents=True)
    (root / "notes.txt").write_text("x\n")
    return root


def _cls(command: str, cwd: Path | str) -> ClassificationResult:
    return classify(command, str(cwd), AGENT, env=ENV)


async def _classify(command: str, cwd: str, agent_id: str) -> ClassificationResult:
    return classify(command, cwd, agent_id, env=ENV)


def _low(command: str, cwd: Path) -> bool:
    return _cls(command, cwd).tier in (T1, T2)


def _prompts(command: str, cwd: Path) -> bool:
    return PERMISSIVENESS[_cls(command, cwd).tier] <= PERMISSIVENESS[T3]


async def _suggest(command: str, cwd: Path, **kw: object) -> rewrite.Suggestion | None:
    return await rewrite.suggest(
        command, str(cwd), AGENT, _cls(command, cwd), classify=_classify, **kw
    )


# --- Task A1: git -C <path> <read subcommand> ---------------------------------------


def test_git_dash_c_read_matches_plain_git(work: Path, tmp_path: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    for target in (work / "sub", other):  # <cwd_path> and <abs_path> operands
        assert _cls(f"git -C {target} rev-parse --abbrev-ref HEAD HEAD", work).tier == T2
        assert _cls(f"git -C {target} status -sb", work).tier == T2
        assert _cls(f"git -C {target} log --oneline -5", work).tier == T2
    assert _cls("git rev-parse --abbrev-ref HEAD HEAD", work).tier == T2
    assert _cls("git -C ./sub diff --stat", work).tier == T2


@pytest.mark.parametrize(
    "command",
    [
        "git -C {sub} push origin main",
        "git -C {sub} commit -m x",
        "git -C {sub} reset --hard",
        "git -C {sub} checkout -- notes.txt",
        "git -C {sub} -c core.pager=x log",
        "git -C {sub} --exec-path=/x log",
        "git -C /etc status",
        "git -C ~/.ssh status",
        "git -C sub status",  # bare word operand: only the rewrite handles it
    ],
)
def test_git_dash_c_other_forms_stay_prompting(work: Path, command: str) -> None:
    assert _prompts(command.format(sub=work / "sub"), work)


# --- Task A2: <glob> for metadata verbs ----------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "ls -d pixi.toml .pixi/envs/*",
        "ls *.py",
        "ls -la src/*",
        "ls -d pixi.toml .pixi/envs/*; df -h --output=pcent,avail .",
        "du -sh *",
        "du -sh sub/* notes.txt",
        "stat *.txt",
        "stat -c %s *.txt",
        "find *",
        "find sub/*",
    ],
)
def test_glob_operand_is_fine_for_metadata_verbs(work: Path, command: str) -> None:
    assert _low(command, work), command


@pytest.mark.parametrize(
    "command",
    [
        "cat *.txt",
        "head -n 5 *.txt",
        "tail -n 5 *.txt",
        "grep foo *.txt",
        "wc -l *.txt",
        "less *.txt",
        "find * -exec rm {} ;",
        "find * -execdir rm {} ;",
        "find * -ok rm {} ;",
        "find * -delete",
        "find * -fprint out.txt",
        "find * -fls out.txt",
        "find * -fprintf out.txt x",
        "find * -okdir rm {} ;",
    ],
)
def test_glob_operand_stays_prompting_for_content_readers_and_find_actions(
    work: Path, command: str
) -> None:
    assert _prompts(command, work), command


@pytest.mark.parametrize(
    "command",
    ["find . -delete", "find sub -exec cat {} ;", "find . -fprint out.txt", "find *.txt -delete"],
)
def test_find_actions_are_guarded_even_without_a_glob(work: Path, command: str) -> None:
    cls = _cls(command, work)
    assert PERMISSIVENESS[cls.tier] <= PERMISSIVENESS[T3], command
    assert cls.path_guarded, command


# --- Task B: rewrites --------------------------------------------------------------------


async def test_git_c_becomes_cwd_relocation(work: Path) -> None:
    got = await _suggest("git -C sub rev-parse --abbrev-ref HEAD HEAD", work)
    assert got == rewrite.Suggestion(
        kind="git_c",
        reason="`git -C sub` is `git` run with cwd set to that directory",
        command="git rev-parse --abbrev-ref HEAD HEAD",
        cwd=os.path.realpath(work / "sub"),
    )
    assert got.next_steps() == (
        "Nothing was executed and no approval prompt was created. Re-issue exactly this call "
        f"with cwd={os.path.realpath(work / 'sub')!r}: command='git rev-parse --abbrev-ref HEAD "
        "HEAD' (same agent_id and other parameters)."
    )
    assert got.path_steps() == [
        "rewrite_suggested: git_c: `git -C sub` is `git` run with cwd set to that directory",
        "suggested_command: git rev-parse --abbrev-ref HEAD HEAD",
        f"suggested_cwd: {os.path.realpath(work / 'sub')}",
    ]


async def test_git_c_relative_dir_resolves_against_cwd(work: Path) -> None:
    got = await _suggest("git -C ./sub/../sub log --oneline", work)  # <cwd_path>: already T2
    assert got is None
    got = await _suggest("git -C 'sub' status", work)
    assert got is not None
    assert (got.command, got.cwd) == ("git status", os.path.realpath(work / "sub"))


@pytest.mark.parametrize(
    "command",
    [
        "git -C missing status",
        "git -C notes.txt status",  # a file, not a directory
        "git -C sub push origin main",  # the suggestion would be T4
        "git -C sub -c core.pager=x log",  # global option: not a plain subcommand
        "git -C sub status > out.txt",
        "git -C sub log | head",
        "git -C sub status; git -C sub log",
        "git -C $D status",
        "git -C ~/x status",
        "git -C sub* status",
        "git -C -x status",
    ],
)
async def test_git_c_negative(work: Path, command: str) -> None:
    got = await _suggest(command, work)
    assert got is None or got.kind != "git_c"


async def test_compound_is_split_in_order(work: Path) -> None:
    cmd = "git status && git log --oneline -3; ls -l notes.txt"
    got = await _suggest(cmd, work)  # whole compound is prompting-eligible via a T3 stand-in
    assert got is None  # real classifier: whole command is already T2
    t3 = _cls("zzz-unknown-tool", work)
    assert t3.tier == T3
    got = await rewrite.suggest(cmd, str(work), AGENT, t3, classify=_classify)
    assert got == rewrite.Suggestion(
        kind="split",
        reason="each part is a routine command that runs without approval on its own",
        commands=("git status", "git log --oneline -3", "ls -l notes.txt"),
        note=(
            "The original used `&&`: each call now runs regardless of the earlier ones, so stop "
            "yourself if one fails."
        ),
    )
    assert got.next_steps() == (
        "Nothing was executed and no approval prompt was created. Issue these 3 commands as "
        "separate shell_execute calls, in this order, each with the same cwd and agent_id: "
        "(1) 'git status' (2) 'git log --oneline -3' (3) 'ls -l notes.txt' "
        "The original used `&&`: each call now runs regardless of the earlier ones, so stop "
        "yourself if one fails."
    )


async def test_semicolon_split_has_no_and_note(work: Path) -> None:
    t3 = _cls("zzz-unknown-tool", work)
    got = await rewrite.suggest("git status; ls", str(work), AGENT, t3, classify=_classify)
    assert got is not None
    assert (got.commands, got.note) == (("git status", "ls"), None)


@pytest.mark.parametrize(
    "command",
    [
        "git status && zzz-unknown-tool",  # one part still prompts
        "git status && git push origin main",
        "git status | head",
        "git status || ls",
        "git status & ls",
        "git status; ls > out.txt",
        "git status; (ls)",
        "git status; echo $(ls)",
        "git status; echo `ls`",
        "git status\nls",
        "git status; ls #c",
        "git status;; ls",
        "git status; ls;",
        "git status && 'ls",
        "cd sub && git status",  # shell state would not survive separate calls
        "cd sub; ls",
        "FOO=1 git status; ls",
        "export FOO=1; ls",
        "ls; env FOO=1 git status",
    ],
)
async def test_split_negative(work: Path, command: str) -> None:
    t3 = _cls("zzz-unknown-tool", work)
    got = await rewrite.suggest(command, str(work), AGENT, t3, classify=_classify)
    assert got is None or got.kind != "split", command


async def test_trailing_stderr_dup_is_dropped(work: Path) -> None:
    cmd = "cat notes.txt 2>&1"
    assert _cls(cmd, work).tier == T3
    got = await _suggest(cmd, work)
    assert got == rewrite.Suggestion(
        kind="drop_stderr_dup",
        reason="the trailing `2>&1` is what keeps this command from running without approval; "
        "stderr is returned separately",
        command="cat notes.txt",
    )
    assert got.next_steps() == (
        "Nothing was executed and no approval prompt was created. Re-issue exactly this call: "
        "command='cat notes.txt' (same agent_id and other parameters)."
    )


@pytest.mark.parametrize(
    "command",
    [
        "rm notes.txt 2>&1",  # still T4 without it
        "zzz-unknown-tool 2>&1",
        "cat notes.txt > out.txt 2>&1",  # write target
        "cat notes.txt 2>&1 | head",  # not trailing
        "echo 'a 2>&1",
        "cat notes.txt |  2>&1",
        "2>&1",
    ],
)
async def test_stderr_dup_negative(work: Path, command: str) -> None:
    assert await _suggest(command, work) is None


# --- exclusions ---------------------------------------------------------------------------


async def test_never_suggested_when_original_is_denied(work: Path) -> None:
    cls = _cls("sudo cat notes.txt 2>&1", work)
    assert cls.tier == Tier.DENY
    assert await _suggest("sudo cat notes.txt 2>&1", work) is None


async def test_never_suggested_for_detach(work: Path) -> None:
    assert await _suggest("cat notes.txt 2>&1", work, detach=True) is None
    assert await _suggest("cat notes.txt 2>&1", work) is not None


@pytest.mark.parametrize(
    "change",
    [
        {"path_guarded": True},
        {"flagged": True},
        {"non_promotable": True},
        {"script_unpinnable": True},
        {"non_durable_reason": "PYTHONPATH=x"},
        {"protected_matches": ("m",)},
        {
            "matched_rule": Rule(
                pattern="agent_gate:agent_gate_push",
                tier=Tier.DENY,
                category="agent_gate_push",
                source="manual",
                reason="r",
            )
        },
        {"tier": Tier.DENY, "command_tier": Tier.DENY},
    ],
)
async def test_classification_flags_block_every_rewrite(work: Path, change: dict) -> None:
    cmd = "cat notes.txt 2>&1"
    cls = dataclasses.replace(_cls(cmd, work), **change)
    assert await rewrite.suggest(cmd, str(work), AGENT, cls, classify=_classify) is None


@pytest.mark.parametrize(
    "command",
    [
        "FOO=1 cat notes.txt 2>&1",
        "env FOO=1 cat notes.txt 2>&1",
        "cd sub && cat ../notes.txt 2>&1",
        "echo hi > out.txt 2>&1",
        "tee out.txt 2>&1",
        "cp notes.txt sub/ 2>&1",
        "git -C sub log --output=o.txt 2>&1",
    ],
)
async def test_write_env_and_state_commands_are_never_rewritten(work: Path, command: str) -> None:
    assert await _suggest(command, work) is None, command


async def test_candidate_that_is_guarded_or_prompting_is_not_suggested(work: Path) -> None:
    async def guarded(command: str, cwd: str, agent_id: str) -> ClassificationResult:
        return dataclasses.replace(_cls(command, cwd), path_guarded=True)

    cmd = "cat notes.txt 2>&1"
    assert await rewrite.suggest(cmd, str(work), AGENT, _cls(cmd, work), classify=guarded) is None

    async def prompting(command: str, cwd: str, agent_id: str) -> ClassificationResult:
        return _cls("zzz-unknown-tool", cwd)

    assert await rewrite.suggest(cmd, str(work), AGENT, _cls(cmd, work), classify=prompting) is None


async def test_candidate_is_classified_in_the_suggested_cwd(work: Path) -> None:
    seen: list[tuple[str, str]] = []

    async def spy(command: str, cwd: str, agent_id: str) -> ClassificationResult:
        seen.append((command, cwd))
        return _cls(command, cwd)

    cmd = "git -C sub status"
    await rewrite.suggest(cmd, str(work), AGENT, _cls(cmd, work), classify=spy)
    assert seen == [("git status", os.path.realpath(work / "sub"))]


async def test_git_c_outside_cwd_roots_is_not_suggested(work: Path) -> None:
    outside = Path("/usr")
    cmd = f"git -C {outside} status"
    assert await _suggest(cmd, work) is None


async def test_classifier_timeout_falls_back_to_prompt(work: Path) -> None:
    async def slow(command: str, cwd: str, agent_id: str) -> ClassificationResult:
        raise offload.OffloadTimeout

    cmd = "git -C sub status"
    assert await rewrite.suggest(cmd, str(work), AGENT, _cls(cmd, work), classify=slow) is None


@pytest.mark.parametrize("command", ["ls ~/.ssh/*", "du ~/.ssh/*", "stat ~/.aws/cred*"])
def test_credential_rooted_glob_stays_prompting(work: Path, command: str) -> None:
    home = {"HOME": str(work.parent / "home")}
    assert classify(command, str(work), AGENT, env=home).tier not in (T1, T2)
