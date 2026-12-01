"""approve_script hardening from the PR #154 review (issue #153): fail closed.

Revoke kills the source prompt's grant; head links are bound with their realpath; a sourced
file, inline code, stdin programs and unpinned wrappers make a command ineligible.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from shell_runner import script_pin
from shell_runner.persistence import Persistence

from .test_script_approvals import (  # noqa: F401  (fixtures are imported for use here)
    SCRIPT_CMD,
    _approve_script,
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


def test_source_with_only_literal_path_heads_stays_pinnable(
    script: Path, tmp_path: Path
) -> None:
    (tmp_path / "env.sh").write_text("X=1\n")
    pin = script_pin.approval_pin("source ./env.sh && ./x.sh", str(tmp_path))
    assert pin is not None
    assert script_pin.approval_pin_usable(pin)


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
    ["python3 ./x.py", "bash ./x.sh arg", "echo hi | grep h", "./x.sh <<< 'input'"],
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
