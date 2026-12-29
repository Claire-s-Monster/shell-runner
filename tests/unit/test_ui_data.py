"""Unit tests for ui/data.py helper functions.

Uses a tmp SQLite DB with the real schema from persistence.py.
"""

import ast
import sqlite3
from pathlib import Path

import pytest

from ui.data import (
    get_health,
    get_pending_prompts,
    get_recent_calls,
    get_similar_approvals,
    parse_decision_path,
)


def _make_db(tmp_path: Path) -> Path:
    db = tmp_path / "telemetry.sqlite3"
    conn = sqlite3.connect(db)
    conn.executescript("""
        CREATE TABLE shell_calls (
            id TEXT PRIMARY KEY,
            ts TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            cwd TEXT NOT NULL,
            raw_cmd TEXT NOT NULL,
            normalized_template TEXT NOT NULL,
            command_tier INTEGER NOT NULL,
            final_tier INTEGER NOT NULL,
            decision TEXT NOT NULL,
            matched_rule_pattern TEXT,
            matched_rule_category TEXT,
            exit_code INTEGER,
            output_bytes_stdout INTEGER,
            output_bytes_stderr INTEGER,
            duration_ms INTEGER,
            decision_path_json TEXT,
            normalizer_warnings_json TEXT
        );
        INSERT INTO shell_calls
            (id, ts, agent_id, cwd, raw_cmd, normalized_template,
             command_tier, final_tier, decision, exit_code, duration_ms)
        VALUES
            ('id-1','2026-01-01T00:00:01','agent-a','/tmp','ls','ls',1,1,'executed',0,5),
            ('id-2','2026-01-01T00:00:02','agent-b','/tmp','rm -f x','rm -f <arg>',3,3,'prompt_required',NULL,NULL);

        CREATE TABLE pending_prompts (
            id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            cwd TEXT NOT NULL,
            raw_cmd TEXT NOT NULL,
            normalized_template TEXT NOT NULL,
            command_tier INTEGER NOT NULL,
            matched_rule_category TEXT,
            decision_path_json TEXT,
            approve_token TEXT,
            approve_decision TEXT,
            approved_at TEXT,
            consumed_at TEXT
        );
        INSERT INTO pending_prompts
            (id, created_at, expires_at, agent_id, cwd, raw_cmd, normalized_template, command_tier)
        VALUES
            ('pid-1','2026-01-01T00:00:00',
             strftime('%Y-%m-%dT%H:%M:%S', datetime('now', '+1 hour')),
             'agent','/tmp','rm -rf /','rm -rf <arg>',4),
            ('pid-2','2026-01-01T00:00:00',
             strftime('%Y-%m-%dT%H:%M:%S', datetime('now', '-1 hour')),
             'agent','/tmp','old cmd','old <arg>',3),
            ('pid-3','2026-01-01T00:00:00',
             strftime('%Y-%m-%dT%H:%M:%S', datetime('now', '+1 hour')),
             'agent','/tmp','approved cmd','approved <arg>',3);
        -- pid-3: already approved (approve_decision set)
        UPDATE pending_prompts SET approve_decision='approve_once' WHERE id='pid-3';
    """)
    conn.commit()
    conn.close()
    return db


def test_recent_calls_orders_desc(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    rows = get_recent_calls(db_path=db, limit=10)
    assert len(rows) == 2
    assert rows[0]["ts"] > rows[1]["ts"]


def test_recent_calls_limit(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    assert len(get_recent_calls(db_path=db, limit=1)) == 1


def test_recent_calls_missing_db_returns_empty(tmp_path: Path) -> None:
    assert get_recent_calls(db_path=tmp_path / "nope.db") == []


def test_recent_calls_returns_dicts(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    rows = get_recent_calls(db_path=db, limit=1)
    assert isinstance(rows[0], dict)
    assert "decision" in rows[0]


def test_pending_prompts_filters_expired_and_already_approved(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    rows = get_pending_prompts(db_path=db)
    ids = [r["id"] for r in rows]
    assert "pid-1" in ids
    assert "pid-2" not in ids  # expired
    assert "pid-3" not in ids  # approve_decision already set


def test_pending_prompts_missing_db_returns_empty(tmp_path: Path) -> None:
    assert get_pending_prompts(db_path=tmp_path / "nope.db") == []


def test_health_unreachable_returns_error_dict() -> None:
    h = get_health(api_url="http://127.0.0.1:1", timeout=0.5)
    assert h["status"] == "unreachable"
    assert "error" in h


# ---------------------------------------------------------------------------
# approve_prompt — promote_to_tier forwarding
# ---------------------------------------------------------------------------

from unittest.mock import MagicMock, patch  # noqa: E402


def _fake_decide_client() -> MagicMock:
    """A stand-in for ui.data._decide_client(timeout): records client.post calls."""
    client = MagicMock()
    client.__enter__.return_value = client
    client.post.return_value.json.return_value = {"applied": True}
    return client


def test_approve_prompt_includes_promote_to_tier_when_provided() -> None:
    from ui.data import approve_prompt

    client = _fake_decide_client()
    with patch("ui.data._decide_client", return_value=client):
        approve_prompt("pid-x", "approve_template", promote_to_tier=2)
    assert client.post.call_args.args == ("/approve_pending",)
    assert client.post.call_args.kwargs["json"]["promote_to_tier"] == 2


def test_approve_prompt_omits_promote_to_tier_when_none() -> None:
    from ui.data import approve_prompt

    client = _fake_decide_client()
    with patch("ui.data._decide_client", return_value=client):
        approve_prompt("pid-x", "approve_once")
    assert "promote_to_tier" not in client.post.call_args.kwargs["json"]


def test_approve_prompt_sends_global_decision() -> None:
    from ui.data import approve_prompt

    client = _fake_decide_client()
    with patch("ui.data._decide_client", return_value=client):
        approve_prompt("pid-x", "approve_template_global", promote_to_tier=1)
    body = client.post.call_args.kwargs["json"]
    assert body["decision"] == "approve_template_global"
    assert body["promote_to_tier"] == 1


def test_approve_prompt_sends_no_approver_agent_id() -> None:
    """The server derives the approver from the UI's systemd unit (#183)."""
    import inspect

    from ui.data import approve_prompt

    client = _fake_decide_client()
    with patch("ui.data._decide_client", return_value=client):
        approve_prompt("pid-x", "deny")
    assert "approver_agent_id" not in client.post.call_args.kwargs["json"]
    assert "approver_agent_id" not in inspect.signature(approve_prompt).parameters


def test_approve_prompt_raises_on_http_error() -> None:
    from ui.data import approve_prompt

    client = _fake_decide_client()
    client.post.return_value.raise_for_status.side_effect = RuntimeError("403")
    with patch("ui.data._decide_client", return_value=client), pytest.raises(RuntimeError):
        approve_prompt("pid-x", "deny")


def test_ui_approve_prompt_sends_the_routine_decision() -> None:
    from ui.data import approve_prompt

    client = _fake_decide_client()
    with patch("ui.data._decide_client", return_value=client):
        approve_prompt("pid-x", "routine", "ui:routine")
    body = client.post.call_args.kwargs["json"]
    assert (body["decision"], body["reason"]) == ("routine", "ui:routine")
    assert "promote_to_tier" not in body


@pytest.mark.parametrize(
    ("payload", "offered"),
    [
        ({"prompts": [{"id": "p1", "routine_eligible": True}]}, True),
        ({"prompts": [{"id": "p1", "routine_eligible": False}]}, False),
        ({"prompts": [{"id": "p1"}]}, False),
        ({"prompts": [{"id": "p1", "routine_eligible": "yes"}]}, False),  # only a JSON true
        ({"prompts": []}, False),
        ({}, False),
    ],
)
def test_routine_eligible_follows_the_server_gate(payload: dict, offered: bool) -> None:
    from ui.data import routine_eligible

    with patch("ui.data.httpx.post", return_value=_fake_http_response(payload)) as m:
        assert routine_eligible({"id": "p1"}, api_url="http://x") is offered
    assert m.call_args.args == ("http://x/pending",)
    assert m.call_args.kwargs["json"] == {"prompt_id": "p1"}


def test_routine_eligible_is_false_when_the_server_cannot_be_asked() -> None:
    from ui.data import routine_eligible

    with patch("ui.data.httpx.post", side_effect=OSError("down")):
        assert routine_eligible({"id": "p1"}) is False
    broken = _fake_http_response({})
    broken.raise_for_status.side_effect = RuntimeError("500")
    with patch("ui.data.httpx.post", return_value=broken):
        assert routine_eligible({"id": "p1"}) is False


def test_routine_eligible_ids_is_one_bulk_request() -> None:
    from ui.data import routine_eligible_ids

    payload = {
        "prompts": [
            {"id": "a", "routine_eligible": True},
            {"id": "b", "routine_eligible": False},
            {"id": "c", "routine_eligible": "yes"},
            {"id": "d", "routine_eligible": True},
        ]
    }
    with patch("ui.data.httpx.post", return_value=_fake_http_response(payload)) as m:
        assert routine_eligible_ids(api_url="http://x") == {"a", "d"}
    assert m.call_count == 1
    assert m.call_args.kwargs["json"] == {}
    with patch("ui.data.httpx.post", side_effect=OSError("down")):
        assert routine_eligible_ids() == set()


def test_the_pending_page_offers_the_routine_button_behind_the_server_gate() -> None:
    page = (Path(__file__).parents[2] / "ui" / "pages" / "2_Pending_Prompts.py").read_text()
    assert "pid in routine_ids and b6.button(" in page
    assert page.count("routine_eligible_ids(") == 1  # one bulk request, not one per prompt
    assert '_act(pid, "routine", reason)' in page
    # the wording must be the routine button's own help= argument, not just somewhere in the page
    tree = ast.parse(page)
    helps = [
        ast.literal_eval(kw.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "button"
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == "Routine"
        for kw in node.keywords
        if kw.arg == "help"
    ]
    assert len(helps) == 1
    assert "Records a routine vote" in helps[0]
    assert "nothing runs now" in helps[0]
    assert "otherwise approves this one run" in helps[0]
    assert "Creates no reusable rule" in helps[0]


def _fake_http_response(payload: dict) -> MagicMock:
    response = MagicMock()
    response.json.return_value = payload
    return response


def test_list_deny_bans_posts_and_unwraps() -> None:
    from ui.data import list_deny_bans

    with patch("ui.data.httpx.post", return_value=_fake_http_response({"bans": [{"a": 1}]})) as m:
        assert list_deny_bans("http://h", limit=5, timeout=1.0) == [{"a": 1}]
    assert m.call_args.args == ("http://h/deny_bans",)
    assert m.call_args.kwargs["json"] == {"limit": 5}


def test_list_script_approvals_posts_and_unwraps() -> None:
    from ui.data import list_script_approvals

    resp = _fake_http_response({"approvals": [{"id": 1}]})
    with patch("ui.data.httpx.post", return_value=resp) as m:
        assert list_script_approvals("http://h", include_revoked=True) == [{"id": 1}]
    assert m.call_args.args == ("http://h/script_approvals",)
    assert m.call_args.kwargs["json"] == {"include_revoked": True}


def test_script_pin_lines_show_one_short_sha_per_file_with_the_full_one_on_hover() -> None:
    from ui.data import script_pin_lines

    lines, hover = script_pin_lines({"/w/a.sh": "a" * 64, "/w/b.sh": "b" * 64})
    assert lines == [f"/w/a.sh  sha256 {'a' * 12}", f"/w/b.sh  sha256 {'b' * 12}"]
    assert hover == [f"/w/a.sh  sha256 {'a' * 64}", f"/w/b.sh  sha256 {'b' * 64}"]


def test_script_pin_lines_accept_the_stored_json_and_survive_garbage() -> None:
    import json

    from ui.data import script_pin_lines

    assert script_pin_lines(json.dumps({"/w/a.sh": "c" * 64}))[0] == [f"/w/a.sh  sha256 {'c' * 12}"]
    for bad in (None, "", "not json", "[1]", json.dumps(["/w/a.sh"])):
        assert script_pin_lines(bad) == ([], [])


def test_script_pin_lines_are_capped_and_count_the_rest() -> None:
    from ui.data import MAX_PIN_LINES, script_pin_lines

    pins = {f"/w/{i:02}.sh": "d" * 64 for i in range(MAX_PIN_LINES + 2)}
    lines, hover = script_pin_lines(pins, omitted=3)
    assert len(lines) == len(hover) == MAX_PIN_LINES + 1
    assert lines[-1] == "+5 more"


def test_script_pin_lines_render_a_filename_as_inert_markdown() -> None:
    from ui.data import literal, script_pin_lines

    evil = "/w/![x](https://attacker.example/pixel).sh"
    lines, hover = script_pin_lines({evil: "a" * 64})
    for text in (*lines, *hover):
        assert "![" not in text and "](" not in text and "https://" not in text
        assert "\\!\\[x\\]\\(https\\://attacker.example/pixel\\)" in text
    assert literal("a\x1b[31m\nb\udcff") == "a\\\\x1b\\[31m\\\\x0ab\\\\udcff"
    assert literal("*bold* _it_ `code` <b>") == "\\*bold\\* \\_it\\_ \\`code\\` \\<b\\>"


def test_script_pin_lines_label_absent_pins_and_split_symlinks() -> None:
    from ui.data import MAX_PIN_LINES, script_pin_lines

    pins = {"/w/gone.sh": "missing", "symlink:/w/l": "/w/real.sh"}
    lines, hover = script_pin_lines(pins, links={"/w/m": "/w/t.sh"})
    assert lines[0] == hover[0] == "/w/gone.sh  pinned absent"
    assert not any("sha256 missing" in x or "sha256 /w" in x for x in lines)
    assert lines[1:] == ["link /w/m -\\> /w/t.sh", "link /w/l -\\> /w/real.sh"]
    many = {f"/w/{i:02}.sh": "d" * 64 for i in range(MAX_PIN_LINES)} | {"symlink:/w/l": "/w/t"}
    assert sum(1 for x in script_pin_lines(many)[0] if x.endswith("d" * 12)) == MAX_PIN_LINES


def test_the_folder_pin_note_matches_the_banner() -> None:
    from shell_runner import banner
    from ui.data import FOLDER_PIN_NOTE, MAX_PIN_LINES

    assert FOLDER_PIN_NOTE == banner.FOLDER_PIN_NOTE
    assert MAX_PIN_LINES == banner.MAX_PIN_LINES


@pytest.mark.parametrize(("flag", "expected"), [(False, "false"), (True, "true")])
def test_list_extra_path_dirs_gets_and_unwraps(flag: bool, expected: str) -> None:
    from ui.data import list_extra_path_dirs

    with patch("ui.data.httpx.get", return_value=_fake_http_response({"dirs": [{"id": 2}]})) as m:
        assert list_extra_path_dirs("http://h", include_revoked=flag) == [{"id": 2}]
    assert m.call_args.args == ("http://h/extra_path_dirs",)
    assert m.call_args.kwargs["params"] == {"include_revoked": expected}


def test_revoke_deny_ban_posts_the_command_key() -> None:
    from ui.data import revoke_deny_ban

    client = _fake_decide_client()
    with patch("ui.data._decide_client", return_value=client):
        assert revoke_deny_ban("key-1") == {"applied": True}
    assert client.post.call_args.args == ("/deny_bans/revoke",)
    assert client.post.call_args.kwargs["json"] == {"command_key": "key-1"}


def test_revoke_deny_ban_forwards_the_listed_prompt_id() -> None:
    from ui.data import revoke_deny_ban

    client = _fake_decide_client()
    with patch("ui.data._decide_client", return_value=client):
        revoke_deny_ban("key-1", "p-1")
    assert client.post.call_args.kwargs["json"] == {"command_key": "key-1", "prompt_id": "p-1"}


def test_revoke_script_approval_and_dir_post_id_and_reason() -> None:
    from ui.data import revoke_extra_path_dir, revoke_script_approval

    client = _fake_decide_client()
    with patch("ui.data._decide_client", return_value=client):
        revoke_script_approval(7, "no longer needed")
        assert client.post.call_args.args == ("/script_approvals/revoke",)
        assert client.post.call_args.kwargs["json"] == {"id": 7, "reason": "no longer needed"}
        revoke_extra_path_dir(9, "stale")
        assert client.post.call_args.args == ("/extra_path_dirs/revoke",)
        assert client.post.call_args.kwargs["json"] == {"id": 9, "reason": "stale"}


def test_blank_reason_becomes_none() -> None:
    from ui.data import revoke_extra_path_dir, revoke_script_approval

    client = _fake_decide_client()
    with patch("ui.data._decide_client", return_value=client):
        revoke_script_approval(7)
        assert client.post.call_args.kwargs["json"]["reason"] is None
        revoke_extra_path_dir(9, "")
        assert client.post.call_args.kwargs["json"]["reason"] is None


def test_revoke_functions_send_no_approver_agent_id() -> None:
    import inspect

    from ui import data

    client = _fake_decide_client()
    with patch("ui.data._decide_client", return_value=client):
        data.revoke_deny_ban("k")
        assert "approver_agent_id" not in client.post.call_args.kwargs["json"]
        data.revoke_script_approval(1, "r")
        assert "approver_agent_id" not in client.post.call_args.kwargs["json"]
        data.revoke_extra_path_dir(1, "r")
        assert "approver_agent_id" not in client.post.call_args.kwargs["json"]
    for fn in (data.revoke_deny_ban, data.revoke_script_approval, data.revoke_extra_path_dir):
        assert "approver_agent_id" not in inspect.signature(fn).parameters


def test_revoke_functions_raise_on_http_error() -> None:
    from ui import data

    client = _fake_decide_client()
    client.post.return_value.raise_for_status.side_effect = RuntimeError("403")
    with patch("ui.data._decide_client", return_value=client):
        for call in (
            lambda: data.revoke_deny_ban("k"),
            lambda: data.revoke_script_approval(1),
            lambda: data.revoke_extra_path_dir(1),
        ):
            with pytest.raises(RuntimeError):
                call()


def test_revoke_functions_never_use_tcp_post() -> None:
    from ui import data

    client = _fake_decide_client()
    with (
        patch("ui.data._decide_client", return_value=client),
        patch("ui.data.httpx.post", side_effect=AssertionError("TCP used")),
    ):
        data.revoke_deny_ban("k")
        data.revoke_script_approval(1)
        data.revoke_extra_path_dir(1)


def test_list_only_routes_are_not_decision_paths() -> None:
    from shell_runner import decide_server

    assert "/deny_bans" not in decide_server.DECISION_PATHS
    assert "/script_approvals" not in decide_server.DECISION_PATHS


@pytest.mark.parametrize(
    "env",
    [
        {"SHELL_RUNNER_DECIDE_SOCKET": "/x/d.sock"},
        {"SHELL_RUNNER_DECIDE_SOCKET": "off"},
        {"XDG_RUNTIME_DIR": "/run/user/7"},
        {},
    ],
)
def test_decide_socket_matches_shell_runner_decide_path(env: dict[str, str]) -> None:
    from shell_runner import decide_path
    from ui.data import _decide_socket

    assert _decide_socket(env) == decide_path.socket_path(env)


def test_decision_error_detail_shows_the_human_only_reason() -> None:
    import httpx

    from ui.data import decision_error_detail

    request = httpx.Request("POST", "http://decide/approve_pending")
    detail = "human-only: peer is not a decision surface (cgroup x.scope)"
    response = httpx.Response(403, json={"detail": detail}, request=request)
    exc = httpx.HTTPStatusError("403", request=request, response=response)
    assert decision_error_detail(exc) == f"HTTP 403: {detail}"
    assert decision_error_detail(RuntimeError("boom")) == "boom"


def test_decide_client_refuses_when_the_socket_is_off(monkeypatch: pytest.MonkeyPatch) -> None:
    from ui.data import _decide_client

    monkeypatch.setenv("SHELL_RUNNER_DECIDE_SOCKET", "off")
    with pytest.raises(RuntimeError, match="decision socket disabled"):
        _decide_client(1.0)


def test_decide_client_talks_http_over_the_unix_socket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import http.server
    import socketserver
    import threading

    seen: list[tuple[str, str]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            seen.append((self.path, self.headers.get("Host", "")))
            body = b'{"applied": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_a: object) -> None:
            pass

    class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

        def get_request(self):  # type: ignore[no-untyped-def]
            conn, _ = self.socket.accept()
            return conn, ("local", 0)

    path = tmp_path / "decide.sock"
    server = Server(str(path), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("SHELL_RUNNER_DECIDE_SOCKET", str(path))
    try:
        from ui.data import approve_prompt

        assert approve_prompt("pid-x", "deny") == {"applied": True}
    finally:
        server.shutdown()
        server.server_close()
    assert seen == [("/approve_pending", "decide")]


# ---------------------------------------------------------------------------
# parse_decision_path
# ---------------------------------------------------------------------------


def test_parse_decision_path_valid_json_list():
    raw = '["normalized: curl <safe_url>", "segment \'curl\': T4 -> ALWAYS_APPROVE"]'
    assert parse_decision_path(raw) == [
        "normalized: curl <safe_url>",
        "segment 'curl': T4 -> ALWAYS_APPROVE",
    ]


def test_parse_decision_path_handles_none_and_garbage():
    assert parse_decision_path(None) == []
    assert parse_decision_path("") == []
    assert parse_decision_path("not json") == []
    assert parse_decision_path('{"not": "a list"}') == []


# ---------------------------------------------------------------------------
# get_similar_approvals
# ---------------------------------------------------------------------------


def _seed_similar(tmp_path):
    db = tmp_path / "t.sqlite3"
    conn = sqlite3.connect(db)
    conn.executescript(
        """
        CREATE TABLE template_approvals (id INTEGER PRIMARY KEY, template TEXT,
            agent_id TEXT, approved_tier INTEGER, approved_at TEXT);
        CREATE TABLE shell_calls (id TEXT, ts TEXT, normalized_template TEXT,
            decision TEXT, raw_cmd TEXT);
        INSERT INTO template_approvals VALUES
            (1,'curl <safe_url> <arg>', NULL, 2, '2026-07-01T00:00:00'),
            (2,'curl <safe_url>',        NULL, 2, '2026-07-02T00:00:00'),
            (3,'wget <safe_url>',        NULL, 2, '2026-07-03T00:00:00');
        INSERT INTO shell_calls VALUES
            ('a','2026-07-02T00:00:00','curl <safe_url>','executed','curl https://x');
        """
    )
    conn.commit()
    conn.close()
    return db


def test_get_similar_approvals_ranks_and_filters(tmp_path):
    db = _seed_similar(tmp_path)
    out = get_similar_approvals(
        "curl <safe_url> extra", agent_id="primary", db_path=db, limit=3, min_similarity=0.3
    )
    templates = [row["template"] for row in out]
    assert "wget <safe_url>" not in templates
    assert "curl <safe_url> extra" not in templates
    assert templates
    assert templates[0].startswith("curl")
    top = out[0]
    assert set(top) >= {"template", "approved_tier", "example_raw_cmd", "similarity"}


def test_ui_placeholder_copy_equals_normalizer_so_it_cannot_drift():
    from shell_runner import normalizer
    from ui import data

    assert data.PATH_PLACEHOLDERS == normalizer.PATH_PLACEHOLDERS


def test_ui_reuse_block_reason():
    from ui.data import reuse_block_reason

    assert reuse_block_reason({"normalized_template": "pixi run test"}) is None
    assert reuse_block_reason({}) is None
    reason = reuse_block_reason({"normalized_template": "bash <home_path>"})
    assert reason and "<home_path>" in reason


def test_ui_script_pinned_mirrors_server_rule():
    from ui.data import script_pinned

    assert script_pinned({"script_approval_sha256": "abc"})
    assert not script_pinned({"script_approval_sha256": None})
    assert not script_pinned({"script_approval_sha256": "UNPINNABLE"})
    assert not script_pinned({"script_approval_sha256": "abc", "detach": 1})


def test_ui_approve_prompt_sends_script_decision():
    from ui.data import approve_prompt

    client = _fake_decide_client()
    with patch("ui.data._decide_client", return_value=client):
        approve_prompt("p1", "approve_script")
    assert client.post.call_args.kwargs["json"]["decision"] == "approve_script"


def test_get_similar_approvals_missing_db_returns_empty(tmp_path):
    assert (
        get_similar_approvals("curl <safe_url>", "primary", db_path=tmp_path / "nope.sqlite3") == []
    )
