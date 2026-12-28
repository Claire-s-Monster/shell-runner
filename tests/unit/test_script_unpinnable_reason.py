"""The reason approve_script is withheld is surfaced; pinning decisions are unchanged (#248)."""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from shell_runner import banner, executor, script_pin
from shell_runner import server as srv
from shell_runner.persistence import Persistence
from ui.data import script_unpinnable_note

AGENT = "focused-code-modifier"
STRAY = '#!/usr/bin/env bash\necho start\necho "source of truth"\n'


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


def _write(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    return path


def _detail(client: TestClient, cmd: str, cwd: Path) -> dict:
    body = {"command": cmd, "cwd": str(cwd), "agent_id": AGENT, "detach": False}
    resp = client.post("/execute", json=body)
    assert resp.status_code == 200, resp.text
    pid = resp.json()["prompt"]["id"]
    return client.post("/pending", json={"prompt_id": pid}).json()["prompts"][0]


def test_word_in_quoted_text_is_still_unpinnable_with_line_reason(
    client: TestClient, home: Path, project: Path
) -> None:
    script = _write(home / "scripts" / "msg.sh", STRAY)
    cmd = f"bash {script}"
    assert srv._approval_pin_sha(cmd, str(project), False) == script_pin.UNPINNABLE
    detail = _detail(client, cmd, project)
    assert detail["script_pinned"] is False
    reason = detail["script_unpinnable_reason"]
    assert "`source`" in reason
    assert "line 3" in reason
    assert "approve once" in reason
    assert len(reason) <= script_pin.UNPIN_REASON_MAX
    assert "truth" not in reason  # no script content beyond the line number


def test_pinnable_script_has_no_reason(client: TestClient, home: Path, project: Path) -> None:
    script = _write(home / "scripts" / "ok.sh", "echo hi\n")
    detail = _detail(client, f"bash {script}", project)
    assert detail["script_pinned"] is True
    assert detail["script_unpinnable_reason"] is None


def test_nonliteral_source_keeps_the_old_reason(home: Path, project: Path) -> None:
    script = _write(home / "scripts" / "dyn.sh", "source $X\n")
    assert script_pin.unpin_reason(f"bash {script}", str(project)) == (
        "the script sources a file whose path is not a literal"
    )


def test_nonliteral_source_before_stray_word_keeps_the_nonliteral_reason(
    home: Path, project: Path
) -> None:
    script = _write(home / "scripts" / "both.sh", 'source $X\necho "source of truth"\n')
    assert script_pin.unpin_reason(f"bash {script}", str(project)) == (
        "the script sources a file whose path is not a literal"
    )


def test_nested_stray_word_names_the_sourced_file(home: Path, project: Path) -> None:
    _write(home / "scripts" / "lib.sh", STRAY)
    script = _write(home / "scripts" / "main.sh", f"source {home}/scripts/lib.sh\n")
    reason = script_pin.unpin_reason(f"bash {script}", str(project))
    assert "in `lib.sh`" in reason
    assert "line 3" in reason


def test_source_of_file_named_source_is_not_a_stray_line() -> None:
    assert script_pin._stray_source_line("source source\n") is None
    assert script_pin._shell_source_refs("source source\n") == ([], False)  # decision unchanged


def test_stray_source_line_ignores_comments_and_real_sources() -> None:
    assert script_pin._stray_source_line("# source x\nsource ./a.sh\ndf --o=source\n") is None
    assert script_pin._stray_source_line("true\n# c\nprintf 'source'\n") == 3
    assert script_pin._shell_source_refs(STRAY) == ([], False)  # decision unchanged


def test_banner_row_carries_a_bounded_reason() -> None:
    assert banner._unpin_reason("a `source` word\x1b[31m") is not None
    assert banner._unpin_reason("x" * 500) == "x" * 200
    assert banner._unpin_reason(None) is None
    assert banner._unpin_reason(7) is None


def test_ui_note_for_unpinnable_row() -> None:
    row = {"script_approval_sha256": script_pin.UNPINNABLE}
    assert script_unpinnable_note(row) == (
        "Approve script unavailable: the script cannot be pinned; approve once instead"
    )
    assert script_unpinnable_note({**row, "script_unpinnable_reason": "why"}) == (
        "Approve script unavailable: why"
    )
    assert script_unpinnable_note({"script_approval_sha256": "abc"}) is None
    assert script_unpinnable_note({**row, "detach": 1}) is None
