"""Issue #157: trusting PATH dirs (POST/GET /extra_path_dirs, /extra_path_dirs/revoke).

approve_script is refused while the spawn PATH holds a dir outside the trusted set; the
primary session can trust such a dir, which re-pins the pending prompt.
"""

from __future__ import annotations

import asyncio
import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from httpx import Response

import shell_runner.server as srv
from shell_runner import executor
from shell_runner.classifier import ApprovalRuleMatch
from shell_runner.mcp_wrapper import TOOLS
from shell_runner.models import ExecuteRequest
from shell_runner.persistence import Persistence
from shell_runner.server import app

AGENT = "focused-code-modifier"
PRIMARY = "primary"


@pytest.fixture(autouse=True)
def _env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shell_runner.server.db", Persistence(db_path=tmp_path / "t.sqlite3"))
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "")
    # the integration conftest reloads executor around each test, which drops the provider
    # the server installed at import
    executor.set_extra_dir_provider(lambda: srv.db.active_extra_path_dirs())


@pytest.fixture(autouse=True)
def stat_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, dict[str, int]]:
    """Per-path stat tweaks ("mode_or", "uid", "gid") for the dir validation. /tmp (an
    ancestor of every tmp_path) is world-writable: only the dirs under test count."""
    overrides: dict[str, dict[str, int]] = {}
    ancestors = {str(p) for p in tmp_path.parents}
    real_stat = srv._dir_stat

    def fake(path: Path) -> SimpleNamespace:
        st = real_stat(path)
        tweak = overrides.get(str(path), {})
        mode = st.st_mode & ~(stat.S_IWOTH | stat.S_IWGRP) if str(path) in ancestors else st.st_mode
        uid = st.st_uid
        if str(path) in ancestors and uid == executor._overflow_uid() and uid != os.geteuid():
            uid = 0  # root-owned /tmp seen through PrivateUsers: outside the system prefixes
        return SimpleNamespace(
            st_mode=mode | tweak.get("mode_or", 0),
            st_uid=tweak.get("uid", uid),
            st_gid=tweak.get("gid", st.st_gid),
        )

    monkeypatch.setattr(srv, "_dir_stat", fake)
    # the executor re-validates every stored dir with the same rules on each trust check
    monkeypatch.setattr(executor, "_stat_path", lambda path: fake(Path(path)))
    return overrides


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def helpers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An untrusted dir on the spawn PATH, outside the cwd, holding an executable."""
    directory = tmp_path / "helpers"
    directory.mkdir()
    tool = directory / "helper"
    tool.write_text("#!/bin/sh\necho helper\n")
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"/usr/bin:/bin:{directory}")
    return directory


@pytest.fixture
def project(tmp_path: Path) -> Path:
    directory = tmp_path / "proj"
    directory.mkdir()
    (directory / "x.sh").write_text("echo hi\n")
    return directory


def _add(
    client: TestClient, path: object, approver: str | None = PRIMARY, **extra: object
) -> Response:
    body = {"path": path, "approver_agent_id": approver, **extra}
    return client.post("/extra_path_dirs", json=body)


def _prompt(client: TestClient, project: Path) -> dict:
    resp = client.post(
        "/execute", json={"command": "bash ./x.sh", "cwd": str(project), "agent_id": AGENT}
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["decision"] == "prompt_required"
    return resp.json()["prompt"]


def _pending(client: TestClient, prompt_id: str) -> dict:
    return client.post("/pending", json={"prompt_id": prompt_id}).json()["prompts"][0]


# --- validation ----------------------------------------------------------------------------


def test_a_relative_path_is_rejected(client: TestClient, helpers: Path) -> None:
    resp = _add(client, "helpers")
    assert resp.status_code == 400
    assert "absolute" in resp.json()["detail"]


def test_a_missing_path_is_rejected(client: TestClient, tmp_path: Path) -> None:
    resp = _add(client, str(tmp_path / "nope"))
    assert resp.status_code == 400
    assert "existing directory" in resp.json()["detail"]


def test_a_file_is_rejected(client: TestClient, helpers: Path) -> None:
    assert _add(client, str(helpers / "helper")).status_code == 400


def test_a_world_writable_dir_is_rejected(client: TestClient, tmp_path: Path) -> None:
    directory = tmp_path / "ww"
    directory.mkdir()
    directory.chmod(0o777)
    resp = _add(client, str(directory))
    assert resp.status_code == 400
    assert "world-writable" in resp.json()["detail"]


def test_a_dir_below_a_world_writable_parent_is_rejected(
    client: TestClient, tmp_path: Path
) -> None:
    parent = tmp_path / "ww"
    child = parent / "bin"
    child.mkdir(parents=True)
    parent.chmod(0o777)
    resp = _add(client, str(child))
    assert resp.status_code == 400
    assert "world-writable" in resp.json()["detail"]


def test_a_dir_under_the_prompt_cwd_is_rejected(client: TestClient, project: Path) -> None:
    inside = project / "bin"
    inside.mkdir()
    prompt = _prompt(client, project)
    resp = _add(client, str(inside), prompt_id=prompt["id"])
    assert resp.status_code == 400
    assert "cwd" in resp.json()["detail"]
    assert srv.db.list_extra_path_dirs() == []


def test_a_symlink_into_the_cwd_is_judged_by_its_realpath(
    client: TestClient, project: Path, tmp_path: Path
) -> None:
    (project / "bin").mkdir()
    link = tmp_path / "link"
    link.symlink_to(project / "bin")
    prompt = _prompt(client, project)
    assert _add(client, str(link), prompt_id=prompt["id"]).status_code == 400


@pytest.mark.real_peer_auth
@pytest.mark.parametrize("approver", [None, "", "focused-code-modifier", PRIMARY])
def test_no_claim_trusts_a_dir_without_a_human_peer(
    client: TestClient, helpers: Path, approver: str | None
) -> None:
    resp = _add(client, str(helpers), approver=approver)
    assert resp.status_code == 403
    assert resp.json()["detail"].startswith("human-only")
    assert srv.db.list_extra_path_dirs() == []


def test_self_approval_is_rejected(client: TestClient, helpers: Path, project: Path) -> None:
    prompt_id = srv.db.create_pending_prompt(
        agent_id=PRIMARY,
        cwd=str(project),
        raw_cmd="bash ./x.sh",
        normalized_template="bash ./x.sh",
        command_tier=3,
        matched_rule_category=None,
        decision_path=[],
    )
    resp = _add(client, str(helpers), prompt_id=prompt_id)
    assert resp.status_code == 403
    assert "self-approval" in resp.json()["detail"]


def test_an_unknown_prompt_is_404(client: TestClient, helpers: Path) -> None:
    assert _add(client, str(helpers), prompt_id="nope").status_code == 404


def test_a_group_writable_dir_is_rejected_unless_the_group_is_private(
    client: TestClient, tmp_path: Path, stat_overrides: dict[str, dict[str, int]]
) -> None:
    directory = tmp_path / "grp"
    directory.mkdir()
    stat_overrides[str(directory)] = {"mode_or": stat.S_IWGRP, "gid": 0}  # root's group
    resp = _add(client, str(directory))
    assert resp.status_code == 400
    assert "group-writable" in resp.json()["detail"]


def test_a_group_writable_parent_is_rejected(
    client: TestClient, tmp_path: Path, stat_overrides: dict[str, dict[str, int]]
) -> None:
    parent = tmp_path / "shared"
    child = parent / "bin"
    child.mkdir(parents=True)
    stat_overrides[str(parent)] = {"mode_or": stat.S_IWGRP, "gid": 0}
    assert _add(client, str(child)).status_code == 400


def test_a_dir_owned_by_another_user_is_rejected(
    client: TestClient, tmp_path: Path, stat_overrides: dict[str, dict[str, int]]
) -> None:
    directory = tmp_path / "theirs"
    directory.mkdir()
    stat_overrides[str(directory)] = {"uid": 4242}
    resp = _add(client, str(directory))
    assert resp.status_code == 400
    assert "owned by uid 4242" in resp.json()["detail"]


def test_a_private_group_may_write(
    client: TestClient,
    tmp_path: Path,
    stat_overrides: dict[str, dict[str, int]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    directory = tmp_path / "mine"
    directory.mkdir()
    # group-writable, group reported private independently of the host's account database
    stat_overrides[str(directory)] = {"mode_or": stat.S_IWGRP, "gid": 4242}
    # (the host's /tmp parents are group-writable too: every group counts as private here)
    monkeypatch.setattr(executor, "private_group", lambda _uid, _gid: True)
    resp = _add(client, str(directory))
    assert resp.status_code == 200, resp.text
    assert srv.db.active_extra_path_dirs() == [os.path.realpath(directory)]
    # ... and still trusted when re-validated on a later check
    assert executor.db_extra_dirs() == [os.path.realpath(directory)]
    monkeypatch.setattr(executor, "private_group", lambda _uid, _gid: False)
    assert executor.db_extra_dirs() == []  # no longer a private group: untrusted again
    monkeypatch.setattr(executor, "private_group", lambda _uid, _gid: True)
    assert executor.db_extra_dirs() == [os.path.realpath(directory)]


def test_a_dir_with_an_extended_acl_is_rejected(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "acl"
    directory.mkdir()
    monkeypatch.setattr(executor, "has_extended_acl", lambda p: p == str(directory))
    resp = _add(client, str(directory))
    assert resp.status_code == 400
    assert "ACL" in resp.json()["detail"]
    assert srv.db.list_extra_path_dirs() == []


@pytest.mark.parametrize("prompt_agent", ["primary-session-1", "Primary", "primary"])
def test_a_primary_alias_cannot_trust_for_a_primary_prompt(
    client: TestClient, helpers: Path, project: Path, prompt_agent: str
) -> None:
    prompt_id = srv.db.create_pending_prompt(
        agent_id=prompt_agent,
        cwd=str(project),
        raw_cmd="bash ./x.sh",
        normalized_template="bash ./x.sh",
        command_tier=3,
        matched_rule_category=None,
        decision_path=[],
    )
    for approver in ("primary", "primary-session-2"):
        resp = _add(client, str(helpers), approver=approver, prompt_id=prompt_id)
        assert resp.status_code == 403
        assert "self-approval" in resp.json()["detail"]
    assert srv.db.list_extra_path_dirs() == []


def test_a_refresh_that_lost_a_race_recomputes_instead_of_overwriting(
    client: TestClient, helpers: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prompt = _prompt(client, project)
    stale = srv.db.get_pending_prompt(prompt["id"])
    assert stale is not None
    assert stale["untrusted_path_dirs"] is not None
    # a concurrent request trusted the dir and refreshed first
    _add(client, str(helpers), prompt_id=prompt["id"])
    assert _pending(client, prompt["id"])["untrusted_path_dirs"] is None
    # this refresh started from the older state: its CAS fails, it re-reads and recomputes
    asyncio.run(srv._refresh_prompt_path_state(stale))
    row = _pending(client, prompt["id"])
    assert (row["untrusted_path_dirs"], row["script_pinned"]) == (None, True)


def test_approve_script_re_validates_at_decision_time_after_a_revoke(
    client: TestClient, helpers: Path, project: Path
) -> None:
    dir_id = _add(client, str(helpers)).json()["dir"]["id"]
    resp = client.post(
        "/execute", json={"command": "helper", "cwd": str(project), "agent_id": AGENT}
    )
    prompt = _pending(client, resp.json()["prompt"]["id"])
    assert prompt["script_pinned"] is True
    client.post("/extra_path_dirs/revoke", json={"id": dir_id, "approver_agent_id": PRIMARY})
    # the stored pin is stale, but the decision recomputes the PATH state and refuses
    refused = client.post(
        "/approve_pending",
        json={
            "prompt_id": prompt["id"],
            "decision": "approve_script",
            "approver_agent_id": PRIMARY,
        },
    )
    assert refused.status_code == 400
    assert "spawn PATH contains untrusted dir(s)" in refused.json()["detail"]


def test_the_epoch_guard_re_runs_the_environment_check_before_the_spawn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rule = ApprovalRuleMatch("script", 1, "t", "honoured", 0)
    monkeypatch.setattr(srv.db, "rule_still_active", lambda _k, _i: True)
    guard = srv._epoch_guard(SimpleNamespace(approval_rule=rule), "helper")  # type: ignore[arg-type]
    assert guard is not None
    monkeypatch.setattr(srv.script_pin, "env_altering_reason", lambda _c: None)
    assert guard() is True
    monkeypatch.setattr(
        srv.script_pin, "env_altering_reason", lambda _c: "spawn PATH contains untrusted dir(s): x"
    )
    assert guard() is False  # a PATH dir revoked after the last check stops the run


# --- add / list / revoke -------------------------------------------------------------------


def test_add_list_revoke_roundtrip(client: TestClient, helpers: Path) -> None:
    resp = _add(client, str(helpers), reason="my tools")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["added"] is True
    assert body["dir"]["path"] == os.path.realpath(helpers)
    assert (body["dir"]["added_by"], body["dir"]["reason"]) == ("banner", "my tools")
    dir_id = body["dir"]["id"]

    listed = client.get("/extra_path_dirs").json()["dirs"]
    assert [d["id"] for d in listed] == [dir_id]

    epoch = srv.db.rule_epoch()
    revoked = client.post(
        "/extra_path_dirs/revoke", json={"id": dir_id, "approver_agent_id": PRIMARY}
    )
    assert revoked.status_code == 200
    assert revoked.json()["dir"]["revoked_by"] == "banner"
    assert srv.db.rule_epoch() == epoch + 1
    assert client.get("/extra_path_dirs").json()["dirs"] == []
    everything = client.get("/extra_path_dirs", params={"include_revoked": True}).json()["dirs"]
    assert [d["revoked_at"] is not None for d in everything] == [True]

    again = client.post(
        "/extra_path_dirs/revoke", json={"id": dir_id, "approver_agent_id": PRIMARY}
    )
    assert again.status_code == 404


@pytest.mark.real_peer_auth
def test_revoke_needs_a_human_peer(client: TestClient, helpers: Path) -> None:
    row, _ = srv.db.add_extra_path_dir(os.path.realpath(helpers), added_by="banner")
    for approver in (None, AGENT, PRIMARY):
        resp = client.post(
            "/extra_path_dirs/revoke", json={"id": row["id"], "approver_agent_id": approver}
        )
        assert resp.status_code == 403
    assert len(srv.db.list_extra_path_dirs()) == 1


def test_adding_twice_is_a_no_op_note(client: TestClient, helpers: Path) -> None:
    first = _add(client, str(helpers)).json()
    second = _add(client, str(helpers)).json()
    assert second["added"] is False
    assert second["dir"]["id"] == first["dir"]["id"]
    assert "already trusted" in second["note"]


@pytest.mark.parametrize("path", ["/usr/bin", "/bin"])
def test_a_system_dir_is_a_no_op_success(client: TestClient, path: str) -> None:
    resp = _add(client, path)
    assert resp.status_code == 200
    body = resp.json()
    assert (body["added"], body["dir"]) == (False, None)
    assert "already trusted" in body["note"]
    assert srv.db.list_extra_path_dirs() == []


def test_the_server_env_bin_is_a_no_op_success(client: TestClient) -> None:
    resp = _add(client, executor.server_env_bin_dirs()[0])
    assert resp.status_code == 200
    assert resp.json()["added"] is False


# --- prompts ---------------------------------------------------------------------------------


def test_pending_exposes_untrusted_dirs_and_null_without(
    client: TestClient, helpers: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prompt = _prompt(client, project)
    row = _pending(client, prompt["id"])
    assert row["untrusted_path_dirs"] == [str(helpers)]
    assert row["script_pinned"] is False
    listed = client.post("/pending", json={}).json()["prompts"]
    assert [p["untrusted_path_dirs"] for p in listed] == [[str(helpers)]]
    other = srv.db.create_pending_prompt(
        agent_id="a",
        cwd=str(project),
        raw_cmd="ls",
        normalized_template="ls",
        command_tier=3,
        matched_rule_category=None,
        decision_path=[],
    )
    assert _pending(client, other)["untrusted_path_dirs"] is None


def test_approve_script_is_refused_until_the_dir_is_trusted(
    client: TestClient, helpers: Path, project: Path
) -> None:
    prompt = _prompt(client, project)
    refused = client.post(
        "/approve_pending",
        json={
            "prompt_id": prompt["id"],
            "decision": "approve_script",
            "approver_agent_id": PRIMARY,
        },
    )
    assert refused.status_code == 400
    assert "spawn PATH contains untrusted dir(s)" in refused.json()["detail"]
    assert str(helpers) in refused.json()["detail"]


def test_trusting_with_a_prompt_id_re_pins_the_pending_prompt(
    client: TestClient, helpers: Path, project: Path
) -> None:
    prompt = _prompt(client, project)
    resp = _add(client, str(helpers), prompt_id=prompt["id"])
    assert resp.status_code == 200, resp.text
    refreshed = resp.json()["prompt"]
    assert refreshed["untrusted_path_dirs"] is None
    assert refreshed["script_pinned"] is True
    row = _pending(client, prompt["id"])
    assert (row["untrusted_path_dirs"], row["script_pinned"]) == (None, True)
    approved = client.post(
        "/approve_pending",
        json={
            "prompt_id": prompt["id"],
            "decision": "approve_script",
            "approver_agent_id": PRIMARY,
        },
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["script_approval_id"] is not None


def test_a_decided_prompt_is_not_re_pinned(
    client: TestClient, helpers: Path, project: Path
) -> None:
    prompt = _prompt(client, project)
    client.post(
        "/approve_pending",
        json={"prompt_id": prompt["id"], "decision": "deny", "approver_agent_id": PRIMARY},
    )
    resp = _add(client, str(helpers), prompt_id=prompt["id"])
    assert resp.status_code == 200
    row = _pending(client, prompt["id"])
    assert row["untrusted_path_dirs"] == [str(helpers)]
    assert row["script_pinned"] is False


def test_a_revoked_dir_refuses_again(client: TestClient, helpers: Path, project: Path) -> None:
    dir_id = _add(client, str(helpers)).json()["dir"]["id"]
    assert _pending(client, _prompt(client, project)["id"])["untrusted_path_dirs"] is None
    client.post("/extra_path_dirs/revoke", json={"id": dir_id, "approver_agent_id": PRIMARY})
    assert _pending(client, _prompt(client, project)["id"])["untrusted_path_dirs"] == [str(helpers)]


def test_only_a_script_approvable_command_gets_untrusted_dirs(helpers: Path, project: Path) -> None:
    cwd = str(project)
    assert srv._untrusted_dirs_for("bash ./x.sh", cwd, False) == [str(helpers)]
    assert srv._untrusted_dirs_for("bash ./x.sh", cwd, True) is None  # no script pin allowed
    assert srv._untrusted_dirs_for("ls", cwd, False) is None  # nothing to pin
    assert srv._untrusted_dirs_for("FOO=1 bash ./x.sh", cwd, False) is None  # another env reason
    assert srv._untrusted_dirs_for("bash ./missing.sh", cwd, False) is None  # unpinnable


def test_a_non_script_prompt_gets_no_dirs_at_creation_or_refresh(
    client: TestClient, helpers: Path, project: Path
) -> None:
    prompt_id = srv.db.create_pending_prompt(
        agent_id=AGENT,
        cwd=str(project),
        raw_cmd="ls",
        normalized_template="ls",
        command_tier=3,
        matched_rule_category=None,
        decision_path=[],
    )
    assert _add(client, str(helpers), prompt_id=prompt_id).status_code == 200
    assert _pending(client, prompt_id)["untrusted_path_dirs"] is None
    dir_id = srv.db.list_extra_path_dirs()[0]["id"]
    srv.db.revoke_extra_path_dir(dir_id, revoked_by=PRIMARY)
    assert _add(client, str(helpers), prompt_id=prompt_id).status_code == 200
    assert _pending(client, prompt_id)["untrusted_path_dirs"] is None


def test_the_refusal_names_the_banner_action_not_the_env_tail(
    client: TestClient, helpers: Path, project: Path
) -> None:
    prompt = _prompt(client, project)
    detail = client.post(
        "/approve_pending",
        json={
            "prompt_id": prompt["id"],
            "decision": "approve_script",
            "approver_agent_id": PRIMARY,
        },
    ).json()["detail"]
    assert "Trust PATH dir" in detail
    assert "env assignments" not in detail


def test_revoking_a_dir_stops_a_matched_script_run_before_spawn(
    client: TestClient, helpers: Path, project: Path
) -> None:
    dir_id = _add(client, str(helpers)).json()["dir"]["id"]
    resp = client.post(
        "/execute", json={"command": "helper", "cwd": str(project), "agent_id": AGENT}
    )
    assert resp.json()["decision"] == "prompt_required", resp.text
    prompt = _pending(client, resp.json()["prompt"]["id"])
    assert prompt["script_pinned"] is True
    approved = client.post(
        "/approve_pending",
        json={
            "prompt_id": prompt["id"],
            "decision": "approve_script",
            "approver_agent_id": PRIMARY,
        },
    )
    assert approved.status_code == 200, approved.text
    req = ExecuteRequest(command="helper", cwd=str(project), agent_id=AGENT)
    rule = ApprovalRuleMatch(
        "script",
        approved.json()["script_approval_id"],
        prompt["normalized_template"],
        "honoured",
        srv.db.rule_epoch(),
    )
    assert asyncio.run(srv._recheck_rule_epoch(req, rule)) == rule
    client.post("/extra_path_dirs/revoke", json={"id": dir_id, "approver_agent_id": PRIMARY})
    with pytest.raises(srv._RuleRevokedError):
        asyncio.run(srv._recheck_rule_epoch(req, rule))
    again = client.post(
        "/execute", json={"command": "helper", "cwd": str(project), "agent_id": AGENT}
    )
    assert again.json()["decision"] == "prompt_required"


# --- MCP -------------------------------------------------------------------------------------


def _tool(client: TestClient, name: str, arguments: dict) -> dict:
    resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    )
    assert resp.status_code == 200
    return json.loads(resp.json()["result"]["content"][0]["text"])


def test_there_is_no_mcp_tool_to_add_a_trusted_dir(client: TestClient, helpers: Path) -> None:
    assert "shell_add_extra_path_dir" not in TOOLS
    assert {"shell_list_extra_path_dirs", "shell_revoke_extra_path_dir"} <= set(TOOLS)
    assert srv.db.list_extra_path_dirs() == []


def test_the_mcp_tools_list_but_revoke_refuses(client: TestClient, helpers: Path) -> None:
    added = _add(client, str(helpers)).json()
    listed = _tool(client, "shell_list_extra_path_dirs", {})
    assert [d["path"] for d in listed["dirs"]] == [os.path.realpath(helpers)]
    refused = _tool(
        client,
        "shell_revoke_extra_path_dir",
        {"id": added["dir"]["id"], "approver_agent_id": PRIMARY},
    )
    assert refused["human_only"] is True  # agents cannot revoke (#183)
    assert len(_tool(client, "shell_list_extra_path_dirs", {})["dirs"]) == 1
