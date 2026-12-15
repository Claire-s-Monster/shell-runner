"""The banner offers the Script option for any existing `bash|sh [flags] <file>` command.

The approval is pinned to the script's realpath + sha256, never to the (possibly
placeholder-bearing) template. Nothing real runs: _dispatch_approved is spied.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from shell_runner import executor, script_pin
from shell_runner import server as srv
from shell_runner.models import ExecuteResponse
from shell_runner.persistence import Persistence

AGENT = "focused-code-modifier"


@pytest.fixture(autouse=True)
def _fresh_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Persistence:
    fresh = Persistence(db_path=tmp_path / "test.sqlite3")
    monkeypatch.setattr(srv, "db", fresh)
    return fresh


@pytest.fixture(autouse=True)
def _env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(executor, "_CWD_ROOTS", [tmp_path.resolve()])
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "")


@pytest.fixture
def home(monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    # /tmp paths normalize to <tmp_path>, so the fake HOME lives under the repo checkout
    fake = Path(tempfile.mkdtemp(prefix=".fakehome-", dir=Path(__file__).resolve().parents[2]))
    monkeypatch.setenv("HOME", str(fake))
    yield fake
    shutil.rmtree(fake, ignore_errors=True)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    proj = tmp_path / "proj"
    proj.mkdir()
    return proj


@pytest.fixture
def client() -> TestClient:
    return TestClient(srv.app)


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> list[tuple[Any, Any]]:
    recorded: list[tuple[Any, Any]] = []

    async def _spy(req: Any, ctx: Any, *args: Any, **kwargs: Any) -> ExecuteResponse:
        recorded.append((req, ctx))
        return ExecuteResponse(
            decision="executed",
            tier=ctx.final_tier,
            matched_rule=None,
            exit_code=0,
            stdout="",
            stderr="",
            stdout_full_path=None,
            stderr_full_path=None,
            duration_ms=0,
            telemetry_id="spy",
        )

    monkeypatch.setattr(srv, "_dispatch_approved", _spy)
    return recorded


def _execute(client: TestClient, command: str, cwd: Path, detach: bool = False) -> dict:
    body = {"command": command, "cwd": str(cwd), "agent_id": AGENT, "detach": detach}
    resp = client.post("/execute", json=body)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _pending(client: TestClient, prompt_id: str) -> dict:
    return client.post("/pending", json={"prompt_id": prompt_id}).json()["prompts"][0]


def _decide(client: TestClient, prompt_id: str) -> Any:
    return client.post(
        "/approve_pending",
        json={
            "prompt_id": prompt_id,
            "decision": "approve_script",
            "approver_agent_id": "primary",
        },
    )


def _write(path: Path, body: str = "echo hi\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    return path


# --- the Script option is offered -------------------------------------------------------


def test_home_path_script_is_pinned(client: TestClient, home: Path, project: Path) -> None:
    script = _write(home / "skills" / "scripts" / "space-check.sh")
    cmd = f"bash {script}"
    assert srv._approval_pin_sha(cmd, str(project), False) not in (None, script_pin.UNPINNABLE)
    prompt = _execute(client, cmd, project)["prompt"]
    assert "<home_path>" in prompt["template"]
    assert _pending(client, prompt["id"])["script_pinned"] is True


@pytest.mark.parametrize("shell_cmd", ["bash rel/run.sh", "sh rel/run.sh", "bash -x rel/run.sh"])
def test_cwd_relative_script_is_pinned(client: TestClient, project: Path, shell_cmd: str) -> None:
    _write(project / "rel" / "run.sh")
    sha = srv._approval_pin_sha(shell_cmd, str(project), False)
    assert sha not in (None, script_pin.UNPINNABLE)
    prompt = _execute(client, shell_cmd, project)["prompt"]
    assert _pending(client, prompt["id"])["script_pinned"] is True


@pytest.mark.parametrize("shell_cmd", ["sh {p}", "bash -x {p}"])
def test_home_path_with_shell_and_flags_is_pinned(
    client: TestClient, home: Path, project: Path, shell_cmd: str
) -> None:
    script = _write(home / "tools" / "run.sh")
    cmd = shell_cmd.format(p=script)
    prompt = _execute(client, cmd, project)["prompt"]
    assert _pending(client, prompt["id"])["script_pinned"] is True


SOURCE_AS_OPTION_VALUE = (
    "#!/usr/bin/env bash\n"
    "# prints the filesystem\n"
    "df -h --output=source,size,used,avail,pcent,target . | tail -n 1\n"
)


def test_option_value_named_source_does_not_make_script_unpinnable(
    client: TestClient, home: Path, project: Path
) -> None:
    """`df --output=source,...` names a column, it does not source a file."""
    script = _write(home / "skills" / "scripts" / "space-check.sh", SOURCE_AS_OPTION_VALUE)
    cmd = f"bash {script}"
    assert srv._approval_pin_sha(cmd, str(project), False) not in (None, script_pin.UNPINNABLE)
    prompt = _execute(client, cmd, project)["prompt"]
    assert _pending(client, prompt["id"])["script_pinned"] is True


@pytest.mark.parametrize(
    "line",
    [
        "df --x=$(source evil.sh)",
        "df --x=`source evil.sh`",
        'df --x="$(source evil.sh)"',
        "df --x=a$(source evil.sh)",
        "df --x=${source}",
    ],
)
def test_option_value_with_expansion_never_hides_a_source(line: str) -> None:
    """A source inside an option value's expansion is never stripped from the count: the
    scan is not ok, or the sourced file is itself named (and so pinned)."""
    refs, ok = script_pin._shell_source_refs(line + "\n")
    assert (not ok) or refs == ["evil.sh"]


def test_literal_option_value_named_source_is_ok() -> None:
    assert script_pin._shell_source_refs("df -h --output=source,size,target\n") == ([], True)


@pytest.mark.parametrize(
    "body",
    [
        "source $X\n",
        "eval source\n",
        "y=source; $y f\n",
        "--a=1 source f\n",
    ],
)
def test_real_source_words_stay_unpinnable(home: Path, project: Path, body: str) -> None:
    script = _write(home / "scripts" / "bad.sh", body)
    sha = srv._approval_pin_sha(f"bash {script}", str(project), False)
    assert sha == script_pin.UNPINNABLE


# --- negatives ---------------------------------------------------------------------------


def test_missing_file_is_not_pinned(client: TestClient, home: Path, project: Path) -> None:
    cmd = f"bash {home / 'nope.sh'}"
    prompt = _execute(client, cmd, project)["prompt"]
    assert _pending(client, prompt["id"])["script_pinned"] is False


def test_detached_is_not_pinned(client: TestClient, home: Path, project: Path) -> None:
    script = _write(home / "run.sh")
    assert srv._approval_pin_sha(f"bash {script}", str(project), True) is None
    prompt = _execute(client, f"bash {script}", project, detach=True)["prompt"]
    assert _pending(client, prompt["id"])["script_pinned"] is False


# --- approval is bound to realpath + sha, not the placeholder template -------------------


def _rules(db: Persistence) -> list[dict]:
    with sqlite3.connect(db.db_path) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute("SELECT * FROM script_approvals")]


def test_home_script_approval_matches_then_reprompts_on_change(
    client: TestClient,
    _fresh_db: Persistence,
    calls: list,
    home: Path,
    project: Path,
) -> None:
    script = _write(home / "scripts" / "a.sh", "echo one\n")
    cmd = f"bash {script}"
    prompt = _execute(client, cmd, project)["prompt"]
    resp = _decide(client, prompt["id"])
    assert resp.status_code == 200, resp.text
    [rule] = _rules(_fresh_db)
    assert set(json.loads(rule["script_paths"])) == {str(script.resolve())}
    assert _execute(client, cmd, project)["decision"] == "executed"  # one-run token
    # later run: the stored rule auto-approves the unchanged script ...
    assert _execute(client, cmd, project)["decision"] == "executed"
    # ... and the changed content re-prompts
    script.write_text("echo two\n")
    again = _execute(client, cmd, project)
    assert again["decision"] == "prompt_required"


def test_other_script_under_same_template_is_not_auto_approved(
    client: TestClient, _fresh_db: Persistence, home: Path, project: Path, calls: list
) -> None:
    first = _write(home / "scripts" / "a.sh", "echo one\n")
    other = _write(home / "elsewhere" / "b.sh", "echo two\n")
    prompt = _execute(client, f"bash {first}", project)["prompt"]
    assert _decide(client, prompt["id"]).status_code == 200
    assert _execute(client, f"bash {first}", project)["decision"] == "executed"
    assert _execute(client, f"bash {first}", project)["decision"] == "executed"
    res = _execute(client, f"bash {other}", project)
    assert res["decision"] == "prompt_required"
    assert len(_rules(_fresh_db)) == 1
