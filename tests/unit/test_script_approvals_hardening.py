"""approve_script hardening from the PR #154 review (issue #153): fail closed.

Revoke kills the source prompt's grant; head links are bound with their realpath; a sourced
file, inline code, stdin programs and unpinned wrappers make a command ineligible.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from shell_runner import script_pin
from shell_runner.persistence import Persistence

from .test_script_approvals import (  # noqa: F401  (fixtures are imported for use here)
    SCRIPT_CMD,
    _approve_script,
    _decide,
    _env,
    _execute,
    _fresh_db,
    calls,
    client,
    db,
    script,
    tool_dir,
)

# --- 1. revoke invalidates the source prompt's one-run grant ---------------------------


def test_revoke_kills_the_unused_one_run_grant(
    client: TestClient, db: Persistence, calls: list, script: Path, tmp_path: Path
) -> None:
    approved = _approve_script(client, SCRIPT_CMD, tmp_path)
    resp = client.post(
        "/script_approvals/revoke",
        json={"id": approved["script_approval_id"], "approver_agent_id": "primary"},
    )
    assert resp.status_code == 200, resp.text
    # the token no longer works, and the token-less re-submit prompts instead of running
    assert db.consume_approve_token(token=approved["approve_token"]) is None
    assert _execute(client, SCRIPT_CMD, tmp_path)["decision"] == "prompt_required"
    assert calls == []


def test_revoke_leaves_an_already_consumed_prompt_alone(
    client: TestClient, db: Persistence, calls: list, script: Path, tmp_path: Path
) -> None:
    approved = _approve_script(client, SCRIPT_CMD, tmp_path)
    assert _execute(client, SCRIPT_CMD, tmp_path)["decision"] == "executed"
    prompt_id = approved["approved"]["id"]
    client.post(
        "/script_approvals/revoke",
        json={"id": approved["script_approval_id"], "approver_agent_id": "primary"},
    )
    row = db.get_pending_prompt(prompt_id)
    assert row is not None
    assert row["approve_decision"] == "approve_script"
    assert row["consumed_at"] is not None  # still spent: the one-run grant cannot run again
    # the revocation is recorded as a deny, so a later restore_approval cannot un-consume it
    assert db.restore_approval(prompt_id, detach_only=False) is False
    assert _execute(client, SCRIPT_CMD, tmp_path)["decision"] == "prompt_required"
    assert len(calls) == 1


def test_revoke_records_a_deny_for_an_unused_grant(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    approved = _approve_script(client, SCRIPT_CMD, tmp_path)
    client.post(
        "/script_approvals/revoke",
        json={"id": approved["script_approval_id"], "approver_agent_id": "primary"},
    )
    with sqlite3.connect(db.db_path) as conn:
        decisions = [
            r[0]
            for r in conn.execute(
                "SELECT effective_decision FROM prompt_decisions WHERE prompt_id = ? "
                "ORDER BY rowid",
                (approved["approved"]["id"],),
            )
        ]
    assert decisions[-1] == "deny"  # the audit matches the prompt row
    row = db.get_pending_prompt(approved["approved"]["id"])
    assert row is not None
    assert row["approve_decision"] == "deny"


# --- 2. the link chain is pinned with the realpath --------------------------------------


def test_a_head_symlink_is_pinned_with_its_realpath(tool_dir: Path, tmp_path: Path) -> None:
    real = tmp_path / "real.sh"
    real.write_text("#!/bin/sh\necho a\n")
    real.chmod(0o755)
    link = tool_dir / "linked.sh"
    link.symlink_to(real)
    pin = script_pin.approval_pin("linked.sh", str(tmp_path))
    assert pin is not None
    assert pin.paths[f"{script_pin.LINK_PREFIX}{link}"] == str(real.resolve())
    assert str(real.resolve()) in pin.paths

    # retarget to byte-identical content elsewhere: the pin changes
    twin = tmp_path / "twin.sh"
    twin.write_bytes(real.read_bytes())
    twin.chmod(0o755)
    link.unlink()
    link.symlink_to(twin)
    moved = script_pin.approval_pin("linked.sh", str(tmp_path))
    assert moved is not None
    assert moved.sha256 != pin.sha256
    assert not script_pin.approval_pin_matches("linked.sh", str(tmp_path), pin.sha256, pin.paths)


def test_a_plain_head_file_has_no_link_entry(tool_dir: Path, tmp_path: Path) -> None:
    pin = script_pin.approval_pin("stale-artifacts.sh", str(tmp_path))
    assert pin is not None
    assert not any(k.startswith(script_pin.LINK_PREFIX) for k in pin.paths)


# --- 3. a sourced file plus a bare head -------------------------------------------------


def test_source_plus_a_bare_head_is_unpinnable(tool_dir: Path, tmp_path: Path) -> None:
    (tmp_path / "env.sh").write_text("PATH=/elsewhere:$PATH\n")
    pin = script_pin.approval_pin("source ./env.sh && stale-artifacts.sh", str(tmp_path))
    assert pin is not None
    assert pin.unpinnable
    assert not script_pin.approval_pin_usable(pin)
    dotted = script_pin.approval_pin(". ./env.sh; stale-artifacts.sh", str(tmp_path))
    assert dotted is not None
    assert dotted.unpinnable


@pytest.mark.parametrize(
    "command",
    [
        "source ./env.sh && ./x.sh",
        "source ./env.sh && bash ./x.sh",
        "source ./env.sh && timeout 5 ./x.sh",
    ],
)
def test_source_before_any_later_command_is_unpinnable(
    command: str, script: Path, tmp_path: Path
) -> None:
    # the sourced file may cd, change PATH or define functions: fail closed
    (tmp_path / "env.sh").write_text("cd /elsewhere\n")
    script.chmod(0o755)
    pin = script_pin.approval_pin(command, str(tmp_path))
    assert pin is not None
    assert not script_pin.approval_pin_usable(pin)


# --- 4. inline code and stdin programs --------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "python -W ignore -c 'print(1)'",
        "python3 -B -u -c 'print(1)'",
        "bash -x -c 'ls'",
        "bash -ec 'ls'",
        "perl -w -e 'print 1'",
        "perl -E 'say 1'",
        "ruby -w -e 'p 1'",
        "node --eval 'console.log(1)'",
        "node -p '1'",
        "timeout 5 python -W ignore -c 'x'",
        "echo ls | bash",
        "cat prog.sh | python3",
        "bash <<EOF",
        "bash <<-EOF",
        "bash <<< 'ls'",
        "python3 < prog.py",
        "timeout 5 bash <<< 'ls'",
    ],
)
def test_inline_code_and_stdin_programs_are_refused(command: str) -> None:
    assert script_pin.env_altering_reason(command) is not None


@pytest.mark.parametrize(
    "command",
    ["python3 -I ./x.py", "bash ./x.sh arg", "echo hi | grep h", "./x.sh <<< 'input'"],
)
def test_script_runs_with_plain_options_stay_eligible(command: str) -> None:
    assert script_pin.env_altering_reason(command) is None


# --- 5. wrapper option parsing ----------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "time -x ./x.sh",
        "time --posix ./x.sh",
        "time -p -f ./x.sh",
        "timeout --bogus 5 ./x.sh",
        "nice --bogus ./x.sh",
        "timeout -x 5 ./x.sh",
    ],
)
def test_an_unclassifiable_wrapper_option_is_refused(command: str) -> None:
    assert script_pin.env_altering_reason(command) is not None


@pytest.mark.parametrize(
    "command",
    ["time -p ./x.sh", "time -p -p ./x.sh", "time ./x.sh", "timeout -k 1 5 ./x.sh"],
)
def test_modelled_wrapper_options_are_skipped(command: str) -> None:
    assert script_pin.env_altering_reason(command) is None


def test_time_p_hiding_an_env_prefix_is_still_caught() -> None:
    assert script_pin.env_altering_reason("time -p env FOO=1 ./x.sh") is not None
    assert script_pin.env_altering_reason("time -p bash -c 'ls'") is not None


# --- 6. a wrapper living in a user tool dir ---------------------------------------------


def test_a_wrapper_in_a_user_tool_dir_is_refused(
    tool_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wrapper = tool_dir / "timeout"
    wrapper.write_text('#!/bin/sh\nexec "$@"\n')
    wrapper.chmod(0o755)
    assert script_pin.env_altering_reason(f"{wrapper} 5 ./x.sh") is not None
    # a bare name that resolves to the user tool dir (it comes first on the PATH)
    monkeypatch.setattr(script_pin, "spawn_path", lambda: f"{tool_dir}:/usr/bin:/bin")
    assert script_pin.env_altering_reason("timeout 5 ./x.sh") is not None


def test_a_system_wrapper_is_still_accepted(tool_dir: Path) -> None:
    assert script_pin.env_altering_reason("timeout 5 ./x.sh") is None


# --- 7. PR #154 review round 2 ------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "pypy3 -c 'print(1)' && bash ./x.sh",
        "pypy -c 'import foo'",
        "mksh -c 'ls'",
        "python3 '-cprint(1)' && bash ./x.sh",
        "lua -e 'print(1)' x.lua",
        "function stale-artifacts.sh { echo changed; }; stale-artifacts.sh",
        "foo() { echo changed; }; foo",
        "trap 'PATH=/other/bin' DEBUG; stale-artifacts.sh",
        "for PATH in /tmp/x; do stale-artifacts.sh; done",
        "for LD_PRELOAD in /tmp/x.so; do ./x.sh; done",
    ],
)
def test_review_round2_forms_are_refused(command: str) -> None:
    assert script_pin.env_altering_reason(command) is not None


@pytest.mark.parametrize(
    "command", ["bash -e ./x.sh", "python3 -E -s ./x.py", "for f in a b; do ./x.sh; done"]
)
def test_harmless_options_on_a_file_run_stay_eligible(command: str) -> None:
    assert script_pin.env_altering_reason(command) is None


def test_a_relative_spawn_path_entry_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    for bad in ("bin:/usr/bin", "/usr/bin::/bin", "/usr/bin:"):
        monkeypatch.setattr(script_pin, "spawn_path", lambda bad=bad: bad)
        assert script_pin.env_altering_reason("bash ./x.sh") is not None


def test_single_script_pin_digests_the_path_map(script: Path, tmp_path: Path) -> None:
    pin = script_pin.approval_pin(SCRIPT_CMD, str(tmp_path))
    assert pin is not None
    assert pin.sha256 not in pin.paths.values()  # not the bare file digest


def test_a_stale_approve_script_does_not_overwrite_a_newer_decision(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    from shell_runner.persistence import PromptChangedError, ScriptApprovalRule

    prompt = _execute(client, SCRIPT_CMD, tmp_path)["prompt"]
    pin = script_pin.approval_pin(SCRIPT_CMD, str(tmp_path))
    assert pin is not None
    stale = ScriptApprovalRule(pin.sha256, pin.paths_json, "primary", None, True)
    # another approver decides the prompt after the route read it (decision was NULL)
    db.decide_prompt(prompt_id=prompt["id"], decision="deny", approver_agent_id="primary")
    with pytest.raises(PromptChangedError):
        db.decide_prompt(
            prompt_id=prompt["id"],
            decision="approve_script",
            approver_agent_id="primary",
            script_rule=stale,
        )
    assert db.list_script_approvals() == []
    row = db.get_pending_prompt(prompt["id"])
    assert row is not None
    assert row["approve_decision"] == "deny"


def test_replacing_a_rule_kills_the_replaced_rules_unused_grant(
    client: TestClient, db: Persistence, script: Path, tmp_path: Path
) -> None:
    # two agents prompt for the same key before either is approved
    p_first = _execute(client, SCRIPT_CMD, tmp_path)
    p_other = _execute(client, SCRIPT_CMD, tmp_path, "focused-ghc-ci-analyzer")
    assert p_first["decision"] == p_other["decision"] == "prompt_required"
    first = _decide(client, p_first["prompt"]["id"])
    assert first.status_code == 200, first.text
    second = _decide(client, p_other["prompt"]["id"])  # same key: replaces the first rule
    assert second.status_code == 200, second.text
    assert second.json()["script_approval_id"] != first.json()["script_approval_id"]
    old = db.get_pending_prompt(p_first["prompt"]["id"])
    assert old is not None
    assert old["approve_decision"] == "deny"
    assert old["approve_token"] is None


def test_the_banner_offers_no_script_action_for_a_refused_prompt(
    client: TestClient, tmp_path: Path
) -> None:
    (tmp_path / "x.sh").write_text("echo hi\n")
    result = _execute(client, "bash ./x.sh > /etc/shell-runner-test.out", tmp_path)
    assert result["decision"] == "prompt_required"
    prompt = result["prompt"]
    pending = client.post("/pending", json={"prompt_id": prompt["id"]}).json()["prompts"][0]
    assert pending["script_pinned"] is False


# --- 8. PR #154 Copilot review-body findings -----------------------------------------------


def test_an_unpinned_out_of_cwd_redirect_is_refused_on_confirm(
    client: TestClient, tmp_path: Path
) -> None:
    (tmp_path / "x.sh").write_text("echo hi\n")
    result = _execute(client, "bash ./x.sh > /etc/out", tmp_path)
    assert result["decision"] == "prompt_required"
    prompt = result["prompt"]
    pending = client.post("/pending", json={"prompt_id": prompt["id"]}).json()["prompts"][0]
    assert pending["script_pinned"] is False
    assert _decide(client, prompt["id"]).status_code == 400


def test_an_empty_spawn_path_is_not_replaced_by_the_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from shell_runner import executor

    monkeypatch.setenv("PATH", "")
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "")
    assert executor.spawn_path() == ""
    assert script_pin.env_altering_reason("bash ./x.sh") is not None
    monkeypatch.delenv("PATH")
    assert executor.spawn_path() == executor._FALLBACK_PATH


@pytest.mark.parametrize(
    "command",
    [
        "for HOME in /tmp/x; do bash ~/job.sh; done",
        "select HOME in /tmp/x; do bash ~/job.sh; done",
        "HOME=/tmp/x bash ~/job.sh",
        "HOME=/tmp/x; bash ~/job.sh",
    ],
)
def test_reassigning_home_is_refused(command: str) -> None:
    assert script_pin.env_altering_reason(command) is not None


@pytest.mark.parametrize("assignment", ["HOME=/tmp/x", "HOME+=/x"])
def test_a_home_assignment_is_non_durable(assignment: str) -> None:
    assert script_pin.loader_env_reason(assignment) is not None
