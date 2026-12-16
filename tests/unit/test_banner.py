"""Tests of the approval banner core (stdlib only, no GUI, no network, no real time)."""

from __future__ import annotations

import ast
import dataclasses
import http.client
import http.server
import json
import os
import socketserver
import subprocess
import sys
import threading
import time
import urllib.error
from pathlib import Path
from typing import Any, ClassVar, Literal

import pytest

from shell_runner import banner, normalizer
from shell_runner.notifier import Snapshot

# --- action gating -----------------------------------------------------------------


def test_placeholder_copy_equals_normalizer_so_it_cannot_drift() -> None:
    assert banner.PATH_PLACEHOLDERS == normalizer.PATH_PLACEHOLDERS


def test_server_scope_warning_blocks_reuse_and_is_the_reason() -> None:
    warning = "Template contains path placeholder(s) <cwd_path>: promoting applies to ANY value"
    assert banner.reuse_block_reason(warning, "ls") == warning


@pytest.mark.parametrize("placeholder", banner.PATH_PLACEHOLDERS)
def test_placeholder_in_template_blocks_reuse_without_a_scope_warning(placeholder: str) -> None:
    assert banner.reuse_block_reason(None, f"cat {placeholder}/x") == banner.PLACEHOLDER_NOTE


def test_server_reuse_block_reason_is_authoritative() -> None:
    assert banner.reuse_block_reason(None, "git status", " server says no ") == "server says no"
    assert banner.reuse_block_reason("warn", "git status", "server says no") == "server says no"


@pytest.mark.parametrize("server_reason", [None, "", "  ", 5])
def test_absent_server_reason_falls_back_to_local_checks(server_reason: object) -> None:
    assert banner.reuse_block_reason(None, "git status", server_reason) is None
    assert banner.reuse_block_reason(None, "cat <home_path>", server_reason) == (
        banner.PLACEHOLDER_NOTE
    )


def test_row_uses_server_reason_and_blocked_flag() -> None:
    raw = {"id": "p1", "normalized_template": "git status", "reuse_blocked": True}
    row = banner._row(raw, resolve=False)
    assert row is not None
    assert not row.can_reuse
    assert row.reuse_block_reason == banner.SCOPE_WARNING_NOTE
    raw["reuse_block_reason"] = "no globs"
    row = banner._row(raw, resolve=False)
    assert row is not None
    assert row.reuse_block_reason == "no globs"


def test_plain_template_allows_reuse() -> None:
    assert banner.reuse_block_reason(None, "git status") is None


def test_empty_scope_warning_is_treated_as_unset() -> None:
    assert banner.reuse_block_reason("", "git status") is None


def test_missing_template_blocks_reuse() -> None:
    assert banner.reuse_block_reason(None, None) == banner.NO_TEMPLATE_NOTE


@pytest.mark.parametrize("template", ["", "  "])
def test_empty_or_blank_template_blocks_reuse(template: str) -> None:
    assert banner.reuse_block_reason(None, template) == banner.NO_TEMPLATE_NOTE


@pytest.mark.parametrize("scope_warning", ["   ", "\t\n"])
def test_whitespace_only_scope_warning_fails_closed_with_a_generic_note(
    scope_warning: str,
) -> None:
    assert banner.reuse_block_reason(scope_warning, "ls") == banner.SCOPE_WARNING_NOTE


def test_scope_warning_is_returned_stripped() -> None:
    assert banner.reuse_block_reason("  widened scope  ", "ls") == "widened scope"


@pytest.mark.parametrize("scope_warning", [5, ["widened"]])
def test_non_string_scope_warning_is_ignored(scope_warning: object) -> None:
    assert banner.reuse_block_reason(scope_warning, "git status") is None


def test_scope_warning_takes_precedence_over_a_missing_template() -> None:
    assert banner.reuse_block_reason("w", None) == "w"


# --- rows: parsing and oldest-first order -------------------------------------------


def prompt(
    prompt_id: str = "p1",
    created: str | None = "2026-11-27T10:00:00+00:00",
    cmd: str = "ls",
    tier: object = 3,
    template: object = "ls",
    warning: str | None = None,
) -> dict[str, Any]:
    return {
        "id": prompt_id,
        "raw_cmd": cmd,
        "command_tier": tier,
        "normalized_template": template,
        "scope_warning": warning,
        "created_at": created,
        "expires_at": "2026-11-27T12:00:00+00:00",
    }


def ids_of(rows: list[banner.BannerRow]) -> list[str]:
    return [row.id for row in rows]


def test_rows_are_oldest_first_by_created_at_not_by_input_order() -> None:
    prompts = [
        prompt("p2", created="2026-11-27T10:05:00+00:00"),
        prompt("p1", created="2026-11-27T10:00:00+00:00"),
        prompt("p3", created="2026-11-27T10:10:00+00:00"),
    ]
    assert ids_of(banner.ordered_rows(prompts)) == ["p1", "p2", "p3"]


def test_missing_none_and_unparseable_created_at_sort_last_in_input_order() -> None:
    missing = prompt("e")
    del missing["created_at"]
    prompts = [
        prompt("a", created=None),
        prompt("b", created="not-a-date"),
        prompt("c", created="2026-11-27T10:10:00+00:00"),
        prompt("d", created="2026-11-27T10:00:00+00:00"),
        missing,
    ]
    assert ids_of(banner.ordered_rows(prompts)) == ["d", "c", "a", "b", "e"]


def test_naive_created_at_is_treated_as_utc_and_never_raises() -> None:
    prompts = [
        prompt("aware", created="2026-11-27T10:30:00+00:00"),
        prompt("naive", created="2026-11-27T10:00:00"),
    ]
    assert ids_of(banner.ordered_rows(prompts)) == ["naive", "aware"]


def test_offsets_and_z_suffix_are_compared_as_instants() -> None:
    prompts = [
        prompt("later", created="2026-11-27T10:30:00+00:00"),
        prompt("earlier", created="2026-11-27T12:00:00+02:00"),  # 10:00 UTC
        prompt("zulu", created="2026-11-27T09:59:00Z"),
    ]
    assert ids_of(banner.ordered_rows(prompts)) == ["zulu", "earlier", "later"]


def test_equal_created_at_keeps_input_order() -> None:
    same = "2026-11-27T10:00:00+00:00"
    prompts = [prompt("y", created=same), prompt("x", created=same)]
    assert ids_of(banner.ordered_rows(prompts)) == ["y", "x"]


def test_row_fields() -> None:
    [row] = banner.ordered_rows([prompt("p9", cmd="git push", tier=4, template="git push <x>")])
    assert row.id == "p9"
    assert row.command == "git push"
    assert row.tier == "T4"
    assert row.template == "git push <x>"
    assert row.can_reuse is True
    assert row.reuse_block_reason is None


UUID = "3f2b8c1e-5d4a-4b7e-9a10-0123456789ab"


@pytest.mark.parametrize(
    ("agent", "cwd", "label"),
    [
        ("primary", "/home/u/proj", "proj · primary"),
        ("primary", "/home/u/proj/", "proj · primary"),  # trailing slash
        (UUID, "/home/u/proj", "proj · 3f2b8c1e"),  # UUID-shaped: first 8 characters
        (UUID.upper(), "/x/y", "y · 3F2B8C1E"),
        ("primary", None, "primary"),
        ("primary", "", "primary"),
        ("  ", "/home/u/proj", "proj"),
        (None, "/home/u/proj", "proj"),
        (None, None, ""),
        (7, ["x"], ""),
        ("primary", "/", "/ · primary"),
        ("a\nb‮", "/p/q\tr", "q r · a b"),  # control and bidi characters dropped
    ],
)
def test_session_label_is_cwd_basename_then_agent(agent: object, cwd: object, label: str) -> None:
    assert banner.session_label(agent, cwd) == label


@pytest.fixture(autouse=True)
def _isolated_session_names(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Never read the real ~/.claude and never share the name cache between tests."""
    monkeypatch.setattr(Path, "home", classmethod(lambda _cls: tmp_path / "nohome"))
    banner._name_cache.clear()
    banner._sessions_index.clear()


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _claude_home(tmp_path: Path) -> Path:
    home = tmp_path / "claude"
    (home / "sessions").mkdir(parents=True)
    return home


def _registry(home: Path, name: str, session_id: str, title: object) -> None:
    (home / "sessions" / f"{name}.json").write_text(
        json.dumps({"sessionId": session_id, "name": title}), encoding="utf-8"
    )


def _sidecar(home: Path, session_id: str, title: object, project: str = "p1") -> None:
    folder = home / "projects" / project / session_id
    folder.mkdir(parents=True)
    (folder / "custom-title.json").write_text(json.dumps({"customTitle": title}), encoding="utf-8")


def test_session_name_from_the_live_registry(tmp_path: Path) -> None:
    home = _claude_home(tmp_path)
    _registry(home, "other", "11111111-1111-1111-1111-111111111111", "nope")
    _registry(home, "123", UUID, "my session")
    assert banner.resolve_session_name(UUID, home) == "my session"


def test_session_name_from_the_title_sidecar_without_a_registry_entry(tmp_path: Path) -> None:
    home = _claude_home(tmp_path)
    _registry(home, "123", UUID, "")  # empty name: fall through
    _sidecar(home, UUID, "sidecar title")
    assert banner.resolve_session_name(UUID, home) == "sidecar title"


def test_the_registry_wins_over_the_sidecar(tmp_path: Path) -> None:
    home = _claude_home(tmp_path)
    _registry(home, "123", UUID, "live")
    _sidecar(home, UUID, "sidecar")
    assert banner.resolve_session_name(UUID, home) == "live"


def test_malformed_files_are_ignored(tmp_path: Path) -> None:
    home = _claude_home(tmp_path)
    (home / "sessions" / "bad.json").write_text("{not json", encoding="utf-8")
    (home / "sessions" / "list.json").write_text("[1, 2]", encoding="utf-8")
    _registry(home, "num", UUID, 7)
    folder = home / "projects" / "p" / UUID
    folder.mkdir(parents=True)
    (folder / "custom-title.json").write_bytes(b"\xff\xfe\x00")
    assert banner.resolve_session_name(UUID, home) is None


def test_deeply_nested_and_oversized_files_give_none_and_never_raise(tmp_path: Path) -> None:
    home = _claude_home(tmp_path)
    depth = banner.MAX_JSON_BYTES - 10
    (home / "sessions" / "deep.json").write_text("[" * depth, encoding="utf-8")
    folder = home / "projects" / "p" / UUID
    folder.mkdir(parents=True)
    padding = " " * banner.MAX_JSON_BYTES
    (folder / "custom-title.json").write_text(
        f'{{"customTitle": "big"{padding}}}', encoding="utf-8"
    )
    assert banner.resolve_session_name(UUID, home) is None
    big = home / "sessions" / "big.json"
    big.write_text(f'{{"sessionId": "{UUID}", "name": "big"{padding}}}', encoding="utf-8")
    banner._name_cache.clear()
    banner._sessions_index.clear()
    assert banner.resolve_session_name(UUID, home) is None


def test_a_symlinked_session_file_is_ignored(tmp_path: Path) -> None:
    home = _claude_home(tmp_path)
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"sessionId": UUID, "name": "escaped"}), encoding="utf-8")
    (home / "sessions" / "link.json").symlink_to(outside)
    assert banner._read_json(home / "sessions" / "link.json") is None
    assert banner.resolve_session_name(UUID, home) is None


def test_a_fifo_is_ignored_and_does_not_block(tmp_path: Path) -> None:
    home = _claude_home(tmp_path)
    os.mkfifo(home / "sessions" / "pipe.json")
    folder = home / "projects" / "p" / UUID
    folder.mkdir(parents=True)
    os.mkfifo(folder / "custom-title.json")
    assert banner._read_json(home / "sessions" / "pipe.json") is None
    assert banner.resolve_session_name(UUID, home) is None


def test_a_regular_file_is_still_read(tmp_path: Path) -> None:
    path = tmp_path / "ok.json"
    path.write_text('{"a": 1}', encoding="utf-8")
    assert banner._read_json(path) == {"a": 1}


def test_the_sessions_index_reads_at_most_the_capped_number_of_files(tmp_path: Path) -> None:
    home = _claude_home(tmp_path)
    for number in range(banner.MAX_SESSION_FILES + 10):
        _registry(home, f"s{number:03}", f"{number:08}-0000-0000-0000-000000000000", f"n{number}")
    assert len(banner._build_sessions_index(home)) == banner.MAX_SESSION_FILES


def test_the_sidecar_scan_stops_after_the_project_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _claude_home(tmp_path)
    for number in range(8):
        (home / "projects" / f"p{number}").mkdir(parents=True)
    monkeypatch.setattr(banner, "MAX_PROJECT_DIRS", 3)
    reads: list[Path] = []
    monkeypatch.setattr(banner, "_read_json", lambda path: reads.append(path))
    assert banner.resolve_session_name(UUID, home) is None
    sidecar_reads = [p for p in reads if p.name == "custom-title.json"]
    assert len(sidecar_reads) == 3


def test_an_unexpected_error_in_the_lookup_gives_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_a: object) -> None:
        raise RuntimeError("unexpected")

    monkeypatch.setattr(banner, "_build_sessions_index", boom)
    assert banner.resolve_session_name(UUID, _claude_home(tmp_path)) is None


def test_the_sessions_index_is_rebuilt_only_after_the_ttl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _claude_home(tmp_path)
    other = "22222222-2222-2222-2222-222222222222"
    _registry(home, "a", UUID, "alpha")
    _registry(home, "b", other, "beta")
    builds: list[Path] = []
    real = banner._build_sessions_index
    monkeypatch.setattr(banner, "_build_sessions_index", lambda h: builds.append(h) or real(h))
    clock = Clock()
    assert banner.resolve_session_name(UUID, home, clock) == "alpha"
    clock.now += 5
    assert banner.resolve_session_name(other, home, clock) == "beta"
    assert banner.resolve_session_name("33333333-3333-3333-3333-333333333333", home, clock) is None
    assert len(builds) == 1
    clock.now += banner.NAME_TTL_S
    assert banner.resolve_session_name(other, home, clock) == "beta"
    assert len(builds) == 2


def test_the_name_cache_drops_expired_entries_and_is_capped(tmp_path: Path) -> None:
    home = _claude_home(tmp_path)
    clock = Clock()
    ids = [f"{n:08x}-0000-0000-0000-000000000000" for n in range(banner.NAME_CACHE_MAX + 10)]
    for agent in ids:
        banner.resolve_session_name(agent, home, clock)
    assert len(banner._name_cache) == banner.NAME_CACHE_MAX
    assert (str(home), ids[0]) not in banner._name_cache  # the oldest went first
    assert (str(home), ids[-1]) in banner._name_cache
    clock.now += banner.NAME_TTL_S + 1
    banner.resolve_session_name(UUID, home, clock)
    assert list(banner._name_cache) == [(str(home), UUID)]  # expired entries pruned


def test_an_update_resolves_names_only_for_the_visible_slots(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[object] = []
    monkeypatch.setattr(
        banner, "resolve_session_name", lambda agent, *_a: calls.append(agent) or f"n-{agent[:2]}"
    )
    agents = [f"{n}{n}111111-1111-1111-1111-111111111111" for n in range(1, 7)]
    prompts = [{**at(n, f"p{n}"), "agent_id": agents[n - 1]} for n in range(1, 7)]
    tracker = banner.SlotTracker()
    view = tracker.update(snap(prompts))
    assert len(calls) == banner.MAX_ROWS
    assert [row.source for row in view.slots if row] == ["n-11", "n-22", "n-33"]
    tracker.update(snap(prompts))
    assert len(calls) == 2 * banner.MAX_ROWS


def test_no_name_when_nothing_exists(tmp_path: Path) -> None:
    assert banner.resolve_session_name(UUID, tmp_path / "missing") is None


def test_a_non_uuid_gets_no_lookup_and_the_old_label(tmp_path: Path) -> None:
    home = _claude_home(tmp_path)
    _registry(home, "x", "primary", "named")
    assert banner.resolve_session_name("primary", home) is None
    assert banner.session_label("primary", "/home/u/proj") == "proj · primary"
    assert banner.session_label(UUID.upper(), "/x/y") == "y · 3F2B8C1E"


@pytest.mark.parametrize("agent", ["../../etc/passwd", "*", UUID + "/../x", UUID.upper(), None])
def test_a_traversal_looking_agent_id_touches_no_file(
    agent: object, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _claude_home(tmp_path)

    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("file access")

    monkeypatch.setattr(Path, "glob", boom)
    monkeypatch.setattr(Path, "read_text", boom)
    assert banner.resolve_session_name(agent, home) is None


def test_duplicate_registry_records_resolve_to_the_newest_file(tmp_path: Path) -> None:
    home = _claude_home(tmp_path)
    _registry(home, "a-new", UUID, "current")
    _registry(home, "b-old", UUID, "stale")
    os.utime(home / "sessions" / "a-new.json", (2000, 2000))
    os.utime(home / "sessions" / "b-old.json", (1000, 1000))
    assert banner.resolve_session_name(UUID, home) == "current"


def test_duplicate_sidecars_resolve_to_the_newest_file(tmp_path: Path) -> None:
    home = _claude_home(tmp_path)
    _sidecar(home, UUID, "stale", project="a")
    _sidecar(home, UUID, "current", project="b")
    os.utime(home / "projects" / "a" / UUID / "custom-title.json", (1000, 1000))
    os.utime(home / "projects" / "b" / UUID / "custom-title.json", (2000, 2000))
    assert banner.resolve_session_name(UUID, home) == "current"


def test_the_name_cache_expires_after_the_ttl_and_caches_misses(tmp_path: Path) -> None:
    home = _claude_home(tmp_path)
    clock = Clock()
    assert banner.resolve_session_name(UUID, home, clock) is None
    _registry(home, "123", UUID, "first")
    clock.now += banner.NAME_TTL_S - 1
    assert banner.resolve_session_name(UUID, home, clock) is None  # cached miss
    clock.now += 2
    assert banner.resolve_session_name(UUID, home, clock) == "first"
    _registry(home, "123", UUID, "renamed")
    assert banner.resolve_session_name(UUID, home, clock) == "first"  # still cached
    clock.now += banner.NAME_TTL_S
    assert banner.resolve_session_name(UUID, home, clock) == "renamed"


def test_the_label_is_the_session_name_and_is_truncated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / ".claude"
    (home / "sessions").mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda _cls: tmp_path))
    _registry(home, "123", UUID, "short name")
    assert banner.session_label(UUID, "/work/proj") == "short name"
    banner._name_cache.clear()
    banner._sessions_index.clear()
    _registry(home, "123", UUID, "n" * 100)
    label = banner.session_label(UUID, "/work/proj")
    assert label == "n" * banner.LABEL_LIMIT + "…"
    [row] = banner.ordered_rows([{**prompt("p1"), "agent_id": UUID, "cwd": "/work/proj"}])
    assert row.source == label
    assert row.source_full == "n" * 100  # the hover text keeps the whole name


def test_notes_linger_for_ten_seconds() -> None:
    assert banner.NOTE_SECONDS == 5.0


def test_session_label_is_bounded_as_a_whole() -> None:
    label = banner.session_label("a" * 100, "/" + "d" * 100)
    assert len(label) == banner.LABEL_LIMIT + 1  # LABEL_LIMIT characters plus the ellipsis
    assert label.endswith("…")
    short = banner.session_label("abc", "/p/" + "d" * banner.LABEL_LIMIT)
    assert len(short) == banner.LABEL_LIMIT + 1


def test_rows_carry_the_session_label_from_agent_id_and_cwd() -> None:
    raw = {**prompt("p1"), "agent_id": UUID, "cwd": "/work/shell-runner"}
    [row] = banner.ordered_rows([raw])
    assert row.source == "shell-runner · 3f2b8c1e"


def test_a_row_without_agent_id_or_cwd_has_an_empty_source() -> None:
    [row] = banner.ordered_rows([prompt("p1")])
    assert row.source == ""


@pytest.mark.parametrize("tier", [None, "3", True, 3.5, -1, 99])
def test_non_integer_or_out_of_range_tier_shows_t_question_mark(tier: object) -> None:
    [row] = banner.ordered_rows([prompt(tier=tier)])
    assert row.tier == "T?"


@pytest.mark.parametrize("tier", [0, 4])
def test_tier_bounds_are_inclusive(tier: int) -> None:
    [row] = banner.ordered_rows([prompt(tier=tier)])
    assert row.tier == f"T{tier}"


def test_scope_warning_gates_reuse_and_is_the_reason() -> None:
    [row] = banner.ordered_rows([prompt(template="cat <home_path>/x", warning="widened scope")])
    assert row.can_reuse is False
    assert row.reuse_block_reason == "widened scope"
    assert row.scope_warning == "widened scope"


def test_placeholder_without_scope_warning_still_gates_reuse() -> None:
    [row] = banner.ordered_rows([prompt(template="cat <cwd_path>/x")])
    assert row.can_reuse is False
    assert row.reuse_block_reason == banner.PLACEHOLDER_NOTE


def test_command_text_is_cleaned_of_control_and_bidi_characters() -> None:
    [row] = banner.ordered_rows([prompt(cmd="echo a\nb‮")])
    assert row.command == "echo a b"


@pytest.mark.parametrize("bad_id", [None, "", 7])
def test_rows_without_a_usable_id_are_skipped(bad_id: object) -> None:
    broken = prompt()
    broken["id"] = bad_id
    assert banner.ordered_rows([broken, prompt("ok")]) == banner.ordered_rows([prompt("ok")])


def test_duplicate_ids_keep_the_first_row() -> None:
    first = prompt("dup", cmd="first")
    second = prompt("dup", cmd="second")
    [row] = banner.ordered_rows([first, second])
    assert row.command == "first"


@pytest.mark.parametrize("blank", ["  ", "\t\n"])
def test_blank_scope_warning_is_not_stored_but_still_fails_closed(blank: str) -> None:
    [row] = banner.ordered_rows([prompt(template="ls", warning=blank)])
    assert row.scope_warning is None
    assert row.can_reuse is False
    assert row.reuse_block_reason == banner.SCOPE_WARNING_NOTE


def test_scope_warning_field_holds_the_stripped_text() -> None:
    [row] = banner.ordered_rows([prompt(template="ls", warning="  widened scope  ")])
    assert row.scope_warning == "widened scope"
    assert row.reuse_block_reason == "widened scope"


# --- SlotTracker: slot stability, +N, unreachable/empty ------------------------------


def snap(
    prompts: list[dict[str, Any]],
    status: Literal["ok", "unreachable"] = "ok",
    total: int | None = None,
) -> Snapshot:
    return Snapshot(prompts=tuple(prompts), status=status, total=total)


def at(minute: int, prompt_id: str, cmd: str = "ls") -> dict[str, Any]:
    return prompt(prompt_id, created=f"2026-11-27T10:{minute:02d}:00+00:00", cmd=cmd)


def slot_ids(view: banner.BannerView) -> list[str | None]:
    return [row.id if row else None for row in view.slots]


def test_first_update_fills_slots_oldest_first_with_overflow_counted() -> None:
    tracker = banner.SlotTracker()
    view = tracker.update(snap([at(10, "p3"), at(0, "p1"), at(5, "p2"), at(20, "p4")]))
    assert slot_ids(view) == ["p1", "p2", "p3"]
    assert view.more == 1


def test_rows_keep_their_slot_when_an_older_prompt_appears_and_one_leaves() -> None:
    tracker = banner.SlotTracker()
    tracker.update(snap([at(1, "p1"), at(2, "p2"), at(3, "p3")]))
    view = tracker.update(snap([at(1, "p1"), at(0, "p0"), at(3, "p3")]))  # p2 left, p0 is older
    assert slot_ids(view) == ["p1", "p0", "p3"]


def test_new_prompts_fill_free_slots_oldest_created_first() -> None:
    tracker = banner.SlotTracker()
    assert slot_ids(tracker.update(snap([at(1, "p1")]))) == ["p1", None, None]
    view = tracker.update(snap([at(30, "p5"), at(1, "p1"), at(20, "p4")]))
    assert slot_ids(view) == ["p1", "p4", "p5"]


def test_a_queued_row_takes_the_slot_that_frees_up() -> None:
    tracker = banner.SlotTracker()
    tracker.update(snap([at(1, "p1"), at(2, "p2"), at(3, "p3"), at(4, "p4")]))
    view = tracker.update(snap([at(2, "p2"), at(3, "p3"), at(4, "p4")]))
    assert slot_ids(view) == ["p4", "p2", "p3"]
    assert view.more == 0


def test_slot_shows_the_latest_data_for_its_row() -> None:
    tracker = banner.SlotTracker()
    tracker.update(snap([at(1, "p1", cmd="old")]))
    view = tracker.update(snap([at(1, "p1", cmd="new")]))
    assert view.slots[0] is not None
    assert view.slots[0].command == "new"


@pytest.mark.parametrize(
    ("row_count", "total", "expected_more"),
    [
        (3, 10, 7),  # server total beyond the 100-row cap
        (5, 2, 2),  # total never below the rows actually received
        (5, None, 2),  # total None falls back to len(rows)
        (2, None, 0),
        (2, 1, 0),
        (3, 3, 0),
        (0, None, 0),
    ],
)
def test_more_counts_from_total_with_len_rows_fallback(
    row_count: int, total: int | None, expected_more: int
) -> None:
    rows = [at(i, f"p{i}") for i in range(row_count)]
    view = banner.SlotTracker().update(snap(rows, total=total))
    assert view.more == expected_more


def test_more_label_only_when_there_is_overflow() -> None:
    tracker = banner.SlotTracker()
    assert tracker.update(snap([at(1, "p1")])).more_label is None
    view = tracker.update(snap([at(i, f"p{i}") for i in range(7)]))
    assert view.more_label == "+4 more"


def test_unreachable_keeps_last_known_rows_and_replaces_the_more_label() -> None:
    tracker = banner.SlotTracker()
    tracker.update(snap([at(1, "p1"), at(2, "p2")], total=2))
    view = tracker.update(snap([at(1, "p1"), at(2, "p2")], status="unreachable"))
    assert view.unreachable is True
    assert view.visible is True
    assert slot_ids(view) == ["p1", "p2", None]
    assert view.more_label == banner.UNREACHABLE_TEXT


def test_unreachable_with_no_rows_stays_hidden() -> None:
    view = banner.SlotTracker().update(snap([], status="unreachable"))
    assert view.visible is False
    assert view.unreachable is True


def test_empty_queue_hides_and_the_next_prompt_starts_from_slot_zero() -> None:
    tracker = banner.SlotTracker()
    tracker.update(snap([at(1, "p1"), at(2, "p2")]))
    empty = tracker.update(snap([]))
    assert empty.visible is False
    assert slot_ids(empty) == [None, None, None]
    assert slot_ids(tracker.update(snap([at(3, "p3")]))) == ["p3", None, None]


# --- ghost slots: a decided row lingers to show its outcome note ---------------------


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


def test_a_settled_row_persists_across_a_poll_that_no_longer_lists_it() -> None:
    clock = FakeClock()
    tracker = banner.SlotTracker(clock=clock)
    tracker.update(snap([at(1, "p1", cmd="first"), at(2, "p2")]))
    tracker.settle("p1")
    view = tracker.update(snap([at(2, "p2")]))  # p1 left /pending
    assert slot_ids(view) == ["p1", "p2", None]
    assert view.ghosts == frozenset({"p1"})
    assert view.slots[0] is not None
    assert view.slots[0].command == "first"  # last-known data


def test_a_ghost_frees_its_slot_after_note_seconds() -> None:
    clock = FakeClock()
    tracker = banner.SlotTracker(clock=clock)
    tracker.update(snap([at(1, "p1"), at(2, "p2")]))
    tracker.settle("p1")
    clock.now = 100.0 + banner.NOTE_SECONDS  # exactly NOTE_SECONDS since settle
    view = tracker.update(snap([at(2, "p2")]))
    assert slot_ids(view) == [None, "p2", None]
    assert view.ghosts == frozenset()


def test_a_ghost_blocks_reuse_of_its_slot_and_new_rows_overflow_to_more() -> None:
    clock = FakeClock()
    tracker = banner.SlotTracker(clock=clock)
    tracker.update(snap([at(1, "p1"), at(2, "p2")]))
    tracker.settle("p1")
    view = tracker.update(snap([at(2, "p2"), at(3, "p3"), at(4, "p4"), at(5, "p5")]))
    assert slot_ids(view) == ["p1", "p2", "p3"]  # p4 may not take the ghost's slot
    assert view.more == 2  # p4 and p5
    clock.now += banner.NOTE_SECONDS
    assert slot_ids(tracker.update(snap([at(2, "p2"), at(3, "p3"), at(4, "p4")]))) == [
        "p4",
        "p2",
        "p3",
    ]


def test_a_settled_row_that_is_still_listed_uses_fresh_data_and_stays_a_ghost() -> None:
    tracker = banner.SlotTracker(clock=FakeClock())
    tracker.update(snap([at(1, "p1", cmd="old"), at(2, "p2")]))
    tracker.settle("p1")
    view = tracker.update(snap([at(1, "p1", cmd="new"), at(2, "p2")]))
    assert view.ghosts == frozenset({"p1"})
    assert view.slots[0] is not None
    assert view.slots[0].command == "new"


def test_the_last_decided_row_hides_the_banner_at_once() -> None:
    tracker = banner.SlotTracker(clock=FakeClock())
    tracker.update(snap([at(1, "p1")]))
    tracker.settle("p1")
    view = tracker.update(snap([]))
    assert view.visible is False
    assert view.ghosts == frozenset()


def test_a_downgraded_last_row_lingers_for_note_seconds() -> None:
    clock = FakeClock()
    tracker = banner.SlotTracker(clock=clock)
    tracker.update(snap([at(1, "p1")]))
    tracker.settle("p1", lingers=True)
    view = tracker.update(snap([]))
    assert view.visible is True
    assert view.ghosts == frozenset({"p1"})
    clock.now += banner.NOTE_SECONDS - 1
    assert tracker.update(snap([])).visible is True
    clock.now += 1
    assert tracker.update(snap([])).visible is False


def test_all_visible_decided_pulls_the_queued_rows_in() -> None:
    tracker = banner.SlotTracker(clock=FakeClock())
    rows = [at(i, f"p{i}") for i in range(1, 6)]
    tracker.update(snap(rows))  # p4, p5 queued
    for pid in ("p1", "p2", "p3"):
        tracker.settle(pid)
    view = tracker.update(snap(rows))
    assert slot_ids(view) == ["p4", "p5", None]
    assert view.ghosts == frozenset()
    assert view.more == 0


def test_a_ghost_lingers_while_another_row_is_pending_then_all_go_at_once() -> None:
    tracker = banner.SlotTracker(clock=FakeClock())
    tracker.update(snap([at(1, "p1"), at(2, "p2"), at(3, "p3")]))
    tracker.settle("p1")
    tracker.settle("p2")
    view = tracker.update(snap([at(3, "p3")]))
    assert view.ghosts == frozenset({"p1", "p2"})
    assert view.visible is True
    tracker.settle("p3")
    view = tracker.update(snap([]))
    assert view.visible is False
    assert view.ghosts == frozenset()


def test_the_pending_row_vanishing_from_a_poll_expires_the_remaining_ghosts() -> None:
    tracker = banner.SlotTracker(clock=FakeClock())
    tracker.update(snap([at(1, "p1"), at(2, "p2")]))
    tracker.settle("p1")
    assert tracker.update(snap([at(2, "p2")])).ghosts == frozenset({"p1"})
    assert tracker.update(snap([])).visible is False


def test_a_downgraded_ghost_expires_with_the_rest_once_its_linger_is_over() -> None:
    clock = FakeClock()
    tracker = banner.SlotTracker(clock=clock)
    tracker.update(snap([at(1, "p1"), at(2, "p2")]))
    tracker.settle("p1", lingers=True)
    tracker.settle("p2")
    assert tracker.update(snap([])).ghosts == frozenset({"p1", "p2"})
    clock.now += banner.NOTE_SECONDS
    assert tracker.update(snap([])).visible is False


def test_an_instantly_expired_ghost_listed_in_a_later_ok_poll_stays_hidden() -> None:
    tracker = banner.SlotTracker(clock=FakeClock())
    stale = snap([at(1, "p1")])
    tracker.update(stale)
    tracker.settle("p1")
    assert tracker.update(stale).visible is False
    assert tracker.update(stale).visible is False  # a stale poll cannot bring it back


def test_settling_after_a_poll_dropped_the_row_still_leaves_a_ghost() -> None:
    tracker = banner.SlotTracker(clock=FakeClock())
    tracker.update(snap([at(1, "p1", cmd="first"), at(2, "p2")]))
    tracker.update(snap([at(2, "p2")]))  # a poll removed p1 before the approve response
    tracker.settle("p1")
    view = tracker.update(snap([at(2, "p2")]))
    assert view.ghosts == frozenset({"p1"})
    assert "p1" in slot_ids(view)
    ghost = next(row for row in view.slots if row is not None and row.id == "p1")
    assert ghost.command == "first"


def test_settling_a_dropped_row_with_no_free_slot_is_ignored() -> None:
    tracker = banner.SlotTracker(clock=FakeClock())
    tracker.update(snap([at(1, "p1"), at(2, "p2"), at(3, "p3")]))
    tracker.update(snap([at(2, "p2"), at(3, "p3"), at(4, "p4")]))  # p4 took p1's slot
    tracker.settle("p1")
    view = tracker.update(snap([at(2, "p2"), at(3, "p3"), at(4, "p4")]))
    assert view.ghosts == frozenset()


def test_settling_an_unknown_id_is_ignored() -> None:
    tracker = banner.SlotTracker(clock=FakeClock())
    tracker.update(snap([at(1, "p1")]))
    tracker.settle("nope")
    assert tracker.update(snap([at(1, "p1")])).ghosts == frozenset()


def test_settling_twice_does_not_extend_the_ghost_deadline() -> None:
    clock = FakeClock()
    tracker = banner.SlotTracker(clock=clock)
    tracker.update(snap([at(1, "p1"), at(2, "p2")]))
    tracker.settle("p1")
    clock.now = 100.0 + banner.NOTE_SECONDS - 1
    tracker.settle("p1")  # must not restart the timer
    clock.now = 100.0 + banner.NOTE_SECONDS
    view = tracker.update(snap([at(2, "p2")]))
    assert slot_ids(view) == [None, "p2", None]
    assert view.ghosts == frozenset()


def test_settling_a_queued_row_that_has_no_slot_is_ignored() -> None:
    tracker = banner.SlotTracker(clock=FakeClock())
    rows = [at(1, "p1"), at(2, "p2"), at(3, "p3"), at(4, "p4")]
    tracker.update(snap(rows))  # p4 is queued under +N
    tracker.settle("p4")
    view = tracker.update(snap(rows))
    assert view.ghosts == frozenset()
    assert slot_ids(view) == ["p1", "p2", "p3"]
    assert view.more == 1  # still queued, not hidden


def test_settling_an_already_hidden_id_is_a_no_op() -> None:
    _clock, tracker = _expired_ghost()
    tracker.update(snap([at(1, "p1"), at(2, "p2")]))  # p1 is hidden now
    tracker.settle("p1")
    view = tracker.update(snap([at(1, "p1"), at(2, "p2")]))
    assert view.ghosts == frozenset()
    assert slot_ids(view) == [None, "p2", None]


def test_more_does_not_count_a_hidden_id_that_is_still_listed() -> None:
    _clock, tracker = _expired_ghost()
    stale = [at(1, "p1"), at(2, "p2"), at(3, "p3"), at(4, "p4"), at(5, "p5")]
    view = tracker.update(snap(stale, total=5))  # p1 is hidden: 4 eligible rows
    assert slot_ids(view) == ["p3", "p2", "p4"]
    assert view.more == 1  # p5 only; without the hidden-id correction this would be 2


def test_an_expired_ghost_listed_in_a_later_ok_poll_stays_hidden() -> None:
    clock, tracker = _expired_ghost()
    tracker.update(snap([at(1, "p1"), at(2, "p2")]))  # expiry is processed here
    clock.now += 60.0
    view = tracker.update(snap([at(1, "p1"), at(2, "p2")]))
    assert slot_ids(view) == [None, "p2", None]
    assert view.ghosts == frozenset()


# --- settled ids: an expired ghost must not come back from a stale poll ---------------


def _expired_ghost() -> tuple[FakeClock, banner.SlotTracker]:
    clock = FakeClock()
    tracker = banner.SlotTracker(clock=clock)
    tracker.update(snap([at(1, "p1"), at(2, "p2")]))
    tracker.settle("p1")
    clock.now = 100.0 + banner.NOTE_SECONDS
    return clock, tracker


def test_after_expiry_a_stale_ok_snapshot_still_listing_the_id_does_not_bring_it_back() -> None:
    _clock, tracker = _expired_ghost()
    stale = snap([at(1, "p1"), at(2, "p2")])
    assert slot_ids(tracker.update(stale)) == [None, "p2", None]
    assert slot_ids(tracker.update(stale)) == [None, "p2", None]  # and it stays hidden


def test_after_expiry_an_unreachable_snapshot_listing_the_id_does_not_bring_it_back() -> None:
    _clock, tracker = _expired_ghost()
    view = tracker.update(snap([at(1, "p1"), at(2, "p2")], status="unreachable"))
    assert slot_ids(view) == [None, "p2", None]


def test_an_ok_snapshot_that_omits_the_id_makes_the_tracker_forget_it() -> None:
    _clock, tracker = _expired_ghost()
    tracker.update(snap([at(1, "p1"), at(2, "p2")], status="unreachable"))  # still hidden
    assert slot_ids(tracker.update(snap([at(2, "p2")]))) == [None, "p2", None]  # forgotten here
    assert slot_ids(tracker.update(snap([at(1, "p1"), at(2, "p2")]))) == ["p1", "p2", None]


# --- request body, transport (the human-only decision socket, #183) -----------------

POST_URL = banner.APPROVE_PATH  # the Send gets the request path; the socket is bound


def test_once_request_has_no_promotion_tier() -> None:
    # no approver_agent_id: the server derives the approver from the peer (#183)
    assert banner.build_request("p1", "approve_once") == {
        "prompt_id": "p1",
        "decision": "approve_once",
        "reason": "banner:once",
    }


@pytest.mark.parametrize(
    ("decision", "reason"),
    [("approve_template", "banner:template"), ("approve_template_global", "banner:global")],
)
def test_template_requests_promote_to_tier_2(decision: str, reason: str) -> None:
    body = banner.build_request("p1", decision)
    assert body["promote_to_tier"] == 2
    assert body["reason"] == reason
    assert "approver_agent_id" not in body


def test_deny_request_has_no_promotion_tier() -> None:
    body = banner.build_request("p1", "deny")
    assert "promote_to_tier" not in body
    assert body["reason"] == "banner:deny"


class _FakeResponse:
    """Serves `body` through read1; `fail` is raised by read1 instead; records close()."""

    def __init__(self, status: int = 200, body: bytes = b"", fail: Exception | None = None) -> None:
        self.status = status
        self._body = body
        self._pos = 0
        self._fail = fail
        self.closed = False

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *exc: object) -> bool:
        self.close()
        return False

    def close(self) -> None:
        self.closed = True

    def read1(self, size: int = -1) -> bytes:
        if self._fail is not None:
            raise self._fail
        end = len(self._body) if size < 0 else self._pos + size
        chunk = self._body[self._pos : end]
        self._pos += len(chunk)
        return chunk


class _DripResponse:
    """Yields one byte per read1 and advances the fake clock by one second each time."""

    def __init__(self, clock: FakeClock) -> None:
        self.status = 200
        self.clock = clock
        self.reads = 0

    def __enter__(self) -> _DripResponse:
        return self

    def __exit__(self, *exc: object) -> bool:
        return False

    def read1(self, size: int = -1) -> bytes:
        self.reads += 1
        self.clock.now += 1.0
        return b"x"

    def close(self) -> None:
        pass


class FakeConnection:
    """Stands in for UnixHTTPConnection: records the request, serves `response`."""

    def __init__(
        self,
        response: Any = None,
        raises: BaseException | None = None,
        raise_on: str = "connect",
    ) -> None:
        self.response = response
        self.raises = raises
        self.raise_on = raise_on
        self.opened: list[tuple[str, float]] = []
        self.requests: list[tuple[str, str, bytes, dict]] = []
        self.closed = False

    def __call__(self, socket_path: str, timeout: float) -> FakeConnection:
        self.opened.append((socket_path, timeout))
        if self.raises is not None and self.raise_on == "connect":
            raise self.raises
        return self

    def request(self, method: str, path: str, body: bytes, headers: dict) -> None:
        self.requests.append((method, path, body, headers))

    def getresponse(self) -> Any:
        if self.raises is not None and self.raise_on == "response":
            raise self.raises
        return self.response

    def close(self) -> None:
        self.closed = True


SOCK = "/run/user/1000/shell-runner/decide.sock"


def _post(conn: FakeConnection, clock: FakeClock | None = None, body: bytes = b"{}") -> Any:
    return banner.post_json_uds(SOCK, POST_URL, body, 5.0, connect=conn, clock=clock or FakeClock())


def test_post_json_uds_posts_json_and_returns_status_and_body() -> None:
    conn = FakeConnection(_FakeResponse(200, b'{"applied": true}'))
    assert _post(conn, body=b'{"a": 1}') == (200, b'{"applied": true}')
    assert conn.opened == [(SOCK, 5.0)]
    [(method, path, body, headers)] = conn.requests
    assert (method, path, body) == ("POST", "/approve_pending", b'{"a": 1}')
    assert headers == {"Content-Type": "application/json"}


def test_post_json_uds_closes_the_response_and_the_connection() -> None:
    response = _FakeResponse(200, b"ok")
    conn = FakeConnection(response)
    _post(conn)
    assert response.closed is True
    assert conn.closed is True


def test_post_json_uds_returns_an_error_status_and_its_body() -> None:
    conn = FakeConnection(_FakeResponse(403, b'{"detail": "human-only: no"}'))
    assert _post(conn) == (403, b'{"detail": "human-only: no"}')


def test_post_json_uds_lets_connection_errors_propagate() -> None:
    conn = FakeConnection(raises=ConnectionRefusedError("refused"))
    with pytest.raises(OSError, match="refused"):
        _post(conn)


@pytest.mark.parametrize(
    "path", ["approve_pending", "http://h/approve_pending", "/a b", "/a\r\nX: y"]
)
def test_post_json_uds_rejects_a_bad_path(path: str) -> None:
    conn = FakeConnection(_FakeResponse(200, b"{}"))
    with pytest.raises(ValueError, match="bad request path"):
        banner.post_json_uds(SOCK, path, b"{}", 5.0, connect=conn, clock=FakeClock())
    assert conn.opened == []


def test_post_json_uds_rejects_an_oversized_request_body_before_connecting() -> None:
    conn = FakeConnection(_FakeResponse(200, b"{}"))
    with pytest.raises(ValueError, match="request too large"):
        _post(conn, body=b"x" * (banner.MAX_BODY_BYTES + 1))
    assert conn.opened == []


def test_success_body_over_the_cap_raises_value_error() -> None:
    oversize = _FakeResponse(200, b"x" * (banner.MAX_BODY_BYTES + 1))
    with pytest.raises(ValueError, match="response too large"):
        _post(FakeConnection(oversize))


def test_success_body_exactly_at_the_cap_is_accepted() -> None:
    exact = _FakeResponse(200, b"x" * banner.MAX_BODY_BYTES)
    status, body = _post(FakeConnection(exact))
    assert status == 200
    assert len(body) == banner.MAX_BODY_BYTES


def test_error_body_over_the_cap_raises_value_error() -> None:
    response = _FakeResponse(500, b"x" * (banner.MAX_BODY_BYTES + 1))
    conn = FakeConnection(response)
    with pytest.raises(ValueError, match="response too large"):
        _post(conn)
    assert response.closed is True
    assert conn.closed is True


def test_read_failure_still_closes_the_response() -> None:
    response = _FakeResponse(200, fail=OSError("connection reset"))
    with pytest.raises(OSError, match="connection reset"):
        _post(FakeConnection(response))
    assert response.closed is True


def test_http_exception_on_response_is_mapped_to_oserror() -> None:
    conn = FakeConnection(raises=http.client.BadStatusLine("garbage"), raise_on="response")
    with pytest.raises(OSError, match="HTTP protocol error") as info:
        _post(conn)
    assert isinstance(info.value.__cause__, http.client.HTTPException)
    assert conn.closed is True


def test_http_exception_while_reading_is_mapped_to_oserror() -> None:
    response = _FakeResponse(200, fail=http.client.IncompleteRead(b"", 10))
    with pytest.raises(OSError, match="HTTP protocol error") as info:
        _post(FakeConnection(response))
    assert isinstance(info.value.__cause__, http.client.HTTPException)


def test_deadline_bounds_a_slow_drip_body() -> None:
    clock = FakeClock()  # starts at 100.0; the 5 s deadline is 105.0
    drip = _DripResponse(clock)
    with pytest.raises(OSError, match="timed out"):
        _post(FakeConnection(drip), clock=clock)
    assert drip.reads == 5


# --- a real http.server on a real unix socket --------------------------------------------


class _Recorder(http.server.BaseHTTPRequestHandler):
    seen: ClassVar[list[tuple[str, str, str | None, bytes]]] = []
    reply: ClassVar[tuple[int, bytes]] = (200, b"{}")

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        _Recorder.seen.append(
            (self.command, self.path, self.headers.get("Host"), self.rfile.read(length))
        )
        status, body = _Recorder.reply
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        pass


class _UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def get_request(self) -> tuple[Any, Any]:
        conn, _ = self.socket.accept()
        return conn, ("local", 0)  # BaseHTTPRequestHandler wants a (host, port) client


@pytest.fixture
def uds_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    # the test server is not the daemon unit: its identity check has its own tests
    monkeypatch.setattr(banner.peer_auth, "verify_server_peer", lambda _sock, **_kw: None)
    path = tmp_path / "decide.sock"
    server = _UnixHTTPServer(str(path), _Recorder)
    _Recorder.seen = []
    _Recorder.reply = (200, b"{}")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield path
    finally:
        server.shutdown()
        server.server_close()


def test_approve_goes_over_the_unix_socket(uds_server: Path) -> None:
    _Recorder.reply = (200, json.dumps({"approve_token": "t", "applied": True}).encode())
    send = banner.uds_sender(str(uds_server))
    result = banner.approve(banner.APPROVE_PATH, "p1", "approve_once", send=send)
    assert result == banner.ApproveResult(O.APPLIED)
    [(method, path, host, body)] = _Recorder.seen
    assert (method, path, host) == ("POST", "/approve_pending", "decide")
    sent = json.loads(body)
    assert sent["prompt_id"] == "p1"
    assert "approver_agent_id" not in sent


def test_a_human_only_403_over_the_socket_is_refused_with_its_detail(uds_server: Path) -> None:
    detail = "human-only: peer is not a decision surface (cgroup x.scope)"
    _Recorder.reply = (403, json.dumps({"detail": detail}).encode())
    result = banner.approve(
        banner.APPROVE_PATH, "p1", "deny", send=banner.uds_sender(str(uds_server))
    )
    assert result == banner.ApproveResult(O.REFUSED, detail)


def test_trust_goes_over_the_unix_socket(uds_server: Path) -> None:
    _Recorder.reply = (200, b'{"added": true}')
    send = banner.uds_sender(str(uds_server))
    result = banner.trust_dirs(banner.EXTRA_PATH_DIRS_PATH, "p1", ["/opt/a"], send=send)
    assert result == banner.ApproveResult(O.APPLIED)
    assert [p for _, p, _, _ in _Recorder.seen] == ["/extra_path_dirs"]


def test_a_missing_socket_is_unreachable(tmp_path: Path) -> None:
    send = banner.uds_sender(str(tmp_path / "nope.sock"))
    result = banner.approve(banner.APPROVE_PATH, "p1", "deny", send=send)
    assert result == banner.ApproveResult(O.ERROR, "unreachable")


# --- approve client outcomes (fake HTTP) ---------------------------------------------

O = banner.Outcome  # noqa: E741,N817  (short alias keeps the parametrize tables readable)


class FakeSend:
    """Stands in for post_json: records calls, replies with a status/body or raises."""

    def __init__(
        self, status: int = 200, payload: Any = None, raises: Exception | None = None
    ) -> None:
        self.status = status
        self.body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.raises = raises
        self.calls: list[tuple[str, bytes, float]] = []

    def __call__(self, url: str, body: bytes, timeout: float) -> tuple[int, bytes]:
        self.calls.append((url, body, timeout))
        if self.raises is not None:
            raise self.raises
        return self.status, self.body


def run(decision: str, send: FakeSend) -> banner.ApproveResult:
    return banner.approve(POST_URL, "p1", decision, send=send)


APPLIED_BODY = {"applied": True, "approve_token": "SECRET", "template_promoted": False}
PROMOTED_BODY = {"applied": True, "approve_token": "SECRET", "template_promoted": True}


@pytest.mark.parametrize("decision", ["approve_once", "deny"])
def test_applied_for_once_and_deny(decision: str) -> None:
    assert run(decision, FakeSend(200, APPLIED_BODY)) == banner.ApproveResult(O.APPLIED)


@pytest.mark.parametrize("decision", ["approve_template", "approve_template_global"])
def test_applied_for_template_decisions_when_promoted(decision: str) -> None:
    assert run(decision, FakeSend(200, PROMOTED_BODY)) == banner.ApproveResult(O.APPLIED)


@pytest.mark.parametrize("decision", ["approve_template", "approve_template_global"])
def test_downgraded_when_the_template_was_not_promoted(decision: str) -> None:
    body = {**APPLIED_BODY, "scope_warning": "template has <abs_path>"}
    result = run(decision, FakeSend(200, body))
    assert result == banner.ApproveResult(O.DOWNGRADED, "template has <abs_path>")


def test_downgraded_without_a_scope_warning_has_no_note() -> None:
    assert run("approve_template", FakeSend(200, APPLIED_BODY)) == banner.ApproveResult(
        O.DOWNGRADED
    )


@pytest.mark.parametrize(
    ("status", "payload"),
    [
        (404, {"detail": "Prompt not found"}),
        (409, {"detail": "already consumed or expired"}),
        (200, {"applied": False, "approve_token": None, "template_promoted": False}),
    ],
)
def test_gone_for_404_409_and_200_applied_false(status: int, payload: Any) -> None:
    assert run("deny", FakeSend(status, payload)).outcome is O.GONE


def test_refused_on_403_carries_the_server_detail() -> None:
    result = run("approve_once", FakeSend(403, {"detail": "approver not allowed"}))
    assert result == banner.ApproveResult(O.REFUSED, "approver not allowed")


def test_refused_without_a_json_body_has_no_detail() -> None:
    assert run("approve_once", FakeSend(403, b"<html>")) == banner.ApproveResult(O.REFUSED)


def test_error_400_carries_the_json_detail() -> None:
    result = run("approve_template", FakeSend(400, {"detail": "promote_to_tier must be 3"}))
    assert result == banner.ApproveResult(O.ERROR, "promote_to_tier must be 3")


@pytest.mark.parametrize(
    ("status", "payload"),
    [
        (422, {"detail": [{"loc": ["body"], "msg": "bad"}]}),  # list detail is not shown
        (500, {"error": "boom"}),
        (503, b"upstream down"),
        (201, {"applied": True}),
        (200, b"<html>not json</html>"),
        (200, ["not", "an", "object"]),
        (200, {"applied": "yes"}),
        (200, {"approve_token": None}),
    ],
)
def test_error_for_everything_else(status: int, payload: Any) -> None:
    result = run("approve_once", FakeSend(status, payload))
    assert result == banner.ApproveResult(O.ERROR)


def test_error_when_a_template_decision_reports_no_template_promoted_flag() -> None:
    assert run("approve_template", FakeSend(200, {"applied": True})).outcome is O.ERROR


def test_error_when_template_promoted_is_not_a_bool() -> None:
    body = {"applied": True, "template_promoted": "yes"}
    assert run("approve_template", FakeSend(200, body)).outcome is O.ERROR


@pytest.mark.parametrize(
    ("failure", "detail"),
    [
        (TimeoutError("secret-host timed out"), "timed out"),
        (OSError("timed out"), "timed out"),
        (urllib.error.URLError("refused by 10.0.0.9"), "unreachable"),
        (OSError("HTTP protocol error: BadStatusLine('x')"), "unreachable"),
        (http.client.IncompleteRead(b""), "unreachable"),
        (ValueError("unsupported URL scheme"), "bad response"),
    ],
)
def test_error_when_the_request_itself_fails_has_a_fixed_detail(
    failure: Exception, detail: str
) -> None:
    result = run("approve_once", FakeSend(raises=failure))
    assert result == banner.ApproveResult(O.ERROR, detail)


def test_transport_failure_log_has_the_exception_type_and_no_body_or_token(
    capsys: pytest.CaptureFixture[str],
) -> None:
    send = FakeSend(200, APPLIED_BODY, raises=urllib.error.URLError("refused"))
    run("approve_once", send)
    err = capsys.readouterr().err
    assert "URLError" in err
    assert "SECRET" not in err
    assert "approve_token" not in err
    assert err.startswith("shell-runner-banner: ")


def test_success_path_logs_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    run("approve_once", FakeSend(200, APPLIED_BODY))
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("raw", [b"\xff\xfe", b"[" * 100000, b"null", b"", b'"str"', b"[1]"])
def test_error_for_undecodable_or_non_object_200_bodies(raw: bytes) -> None:
    assert run("approve_once", FakeSend(200, raw)) == banner.ApproveResult(O.ERROR)


@pytest.mark.parametrize(
    ("status", "outcome"), [(403, O.REFUSED), (404, O.GONE), (409, O.GONE), (400, O.ERROR)]
)
@pytest.mark.parametrize("raw", [b"null", b"[1]", b'"detail"', b"\xff\xfe"])
def test_non_dict_error_bodies_give_the_outcome_without_detail(
    status: int, outcome: banner.Outcome, raw: bytes
) -> None:
    assert run("approve_once", FakeSend(status, raw)) == banner.ApproveResult(outcome)


def test_detail_is_truncated_and_control_characters_are_removed() -> None:
    result = run("approve_once", FakeSend(403, {"detail": "a\x00b\x1b[31m" + "x" * 500}))
    assert result.detail is not None
    assert len(result.detail) <= banner.DETAIL_LIMIT + 1
    assert result.detail.endswith("…")
    assert "\x00" not in result.detail
    assert "\x1b" not in result.detail


def test_approve_result_is_frozen() -> None:
    with pytest.raises(dataclasses.FrozenInstanceError):
        banner.ApproveResult(O.APPLIED).outcome = O.ERROR  # type: ignore[misc]


def test_request_goes_to_the_url_with_the_built_body_and_the_five_second_timeout() -> None:
    send = FakeSend(200, PROMOTED_BODY)
    run("approve_template_global", send)
    [(url, body, timeout)] = send.calls
    assert url == POST_URL
    assert body == json.dumps(banner.build_request("p1", "approve_template_global")).encode()
    assert timeout == 5.0


def test_never_retries() -> None:
    send = FakeSend(500, {"error": "boom"})
    run("approve_once", send)
    assert len(send.calls) == 1


def test_unknown_decision_is_a_programming_error_and_sends_nothing() -> None:
    send = FakeSend(200, APPLIED_BODY)
    with pytest.raises(ValueError, match="unknown decision"):
        banner.approve(POST_URL, "p1", "approve_verb", send=send)
    assert send.calls == []


def test_unexpected_responses_are_logged_without_the_response_body(
    capsys: pytest.CaptureFixture[str],
) -> None:
    run("approve_once", FakeSend(500, {"approve_token": "SECRET"}))
    err = capsys.readouterr().err
    assert err.startswith("shell-runner-banner: ")
    assert "500" in err
    assert "SECRET" not in err


def test_log_escapes_newlines_so_input_cannot_forge_journal_lines(
    capsys: pytest.CaptureFixture[str],
) -> None:
    banner.log("a\nshell-runner-banner: forged")
    assert capsys.readouterr().err.count("\n") == 1


@pytest.mark.parametrize(
    ("result", "text"),
    [
        (banner.ApproveResult(O.APPLIED), "✓"),
        (banner.ApproveResult(O.GONE), "gone"),
        (banner.ApproveResult(O.REFUSED, "approver not allowed"), "approver not allowed"),
        (banner.ApproveResult(O.REFUSED), "refused"),
        (banner.ApproveResult(O.ERROR, "promote_to_tier must be 3"), "promote_to_tier must be 3"),
        (banner.ApproveResult(O.ERROR), "error"),
        (
            banner.ApproveResult(O.DOWNGRADED, "template has <abs_path>"),
            "approved once: template has <abs_path>",
        ),
        (banner.ApproveResult(O.DOWNGRADED), "approved once, template not saved"),
        (banner.ApproveResult(O.DOWNGRADED, ""), "approved once, template not saved"),
    ],
)
def test_result_note_text(result: banner.ApproveResult, text: str) -> None:
    assert banner.result_note(result) == text


@pytest.mark.parametrize(
    "detail",
    [
        "approve_template downgraded to a one-shot approval: has <abs_path>",
        "  APPROVE_TEMPLATE Downgraded To A One-Shot Approval:   has <abs_path>  ",
        "approve_template_global downgraded to a one-shot approval: has <abs_path>",
    ],
)
def test_downgrade_note_strips_the_server_prefix(detail: str) -> None:
    result = banner.ApproveResult(O.DOWNGRADED, detail)
    assert banner.result_note(result) == "approved once: has <abs_path>"


def test_downgrade_note_with_only_the_prefix_has_no_reason() -> None:
    detail = "approve_template downgraded to a one-shot approval:"
    result = banner.ApproveResult(O.DOWNGRADED, detail)
    assert banner.result_note(result) == "approved once, template not saved"


@pytest.mark.parametrize(
    "result",
    [
        banner.ApproveResult(O.REFUSED, "r" * 300),
        banner.ApproveResult(O.ERROR, "e" * 300),
        banner.ApproveResult(O.DOWNGRADED, "d" * 300),
    ],
)
def test_result_note_is_capped_to_the_note_limit(result: banner.ApproveResult) -> None:
    note = banner.result_note(result)
    assert banner.NOTE_LIMIT == 80
    assert len(note) == banner.NOTE_LIMIT
    assert note.endswith("…")


def test_result_note_leaves_short_notes_alone() -> None:
    assert banner.result_note(banner.ApproveResult(O.REFUSED, "r" * 80)) == "r" * 80


def test_only_applied_downgraded_and_gone_settle_a_row() -> None:
    assert frozenset({O.APPLIED, O.DOWNGRADED, O.GONE}) == banner.SETTLING_OUTCOMES
    assert O.REFUSED not in banner.SETTLING_OUTCOMES
    assert O.ERROR not in banner.SETTLING_OUTCOMES


# --- approve_script (issue #153) ---------------------------------------------------------


def test_script_request_has_its_reason_and_no_promotion_tier() -> None:
    body = banner.build_request("p1", banner.APPROVE_SCRIPT)
    assert body["decision"] == "approve_script"
    assert body["reason"] == "banner:script"
    assert "promote_to_tier" not in body


@pytest.mark.parametrize(
    ("extra", "pinned"),
    [
        ({"script_pinned": True}, True),
        ({"script_pinned": False}, False),
        ({}, False),
        ({"script_pinned": "yes"}, False),  # only a JSON true counts
        ({"script_pinned": True, "detach": True}, False),
    ],
)
def test_rows_carry_the_script_pin_flag(extra: dict[str, Any], pinned: bool) -> None:
    [row] = banner.ordered_rows([{**prompt("p1"), **extra}])
    assert row.script_pinned is pinned


def test_an_applied_script_approval_is_applied() -> None:
    raw = json.dumps({"applied": True, "script_approval_id": 3}).encode()
    assert banner.classify(banner.APPROVE_SCRIPT, 200, raw).outcome is O.APPLIED


def test_a_refused_script_approval_keeps_the_row_actionable() -> None:
    raw = json.dumps({"detail": "approve_script refused: script changed"}).encode()
    result = banner.classify(banner.APPROVE_SCRIPT, 400, raw)
    assert result.outcome is O.ERROR
    assert result.outcome not in banner.SETTLING_OUTCOMES
    assert "script changed" in (result.detail or "")


# --- "Should be routine" (issue #219 phase 2) ------------------------------------------------


def test_routine_request_has_its_reason_and_no_promotion_tier() -> None:
    body = banner.build_request("p1", banner.ROUTINE)
    assert body["decision"] == "routine"
    assert body["reason"] == "banner:routine"
    assert "promote_to_tier" not in body


@pytest.mark.parametrize(
    ("extra", "eligible"),
    [
        ({"routine_eligible": True}, True),
        ({"routine_eligible": False}, False),
        ({}, False),
        ({"routine_eligible": "yes"}, False),  # only a JSON true counts
        ({"routine_eligible": True, "detach": True}, False),
    ],
)
def test_rows_carry_the_routine_eligibility_flag(extra: dict[str, Any], eligible: bool) -> None:
    [row] = banner.ordered_rows([{**prompt("p1"), **extra}])
    assert row.routine_eligible is eligible


def test_a_resolved_routine_is_applied_in_both_outcomes() -> None:
    for outcome in ("match", "no_match"):
        raw = json.dumps({"applied": True, "routine_outcome": outcome}).encode()
        assert banner.classify(banner.ROUTINE, 200, raw).outcome is O.APPLIED


def test_an_ineligible_routine_is_refused_and_keeps_the_row_actionable() -> None:
    raw = json.dumps({"detail": "routine refused: this prompt cannot be resolved"}).encode()
    result = banner.classify(banner.ROUTINE, 409, raw)
    assert result.outcome is O.REFUSED
    assert result.outcome not in banner.SETTLING_OUTCOMES
    assert "routine refused" in (result.detail or "")


def test_a_closed_prompt_is_gone_for_routine_as_for_every_decision() -> None:
    raw = json.dumps({"detail": "prompt p1 is expired: it can no longer be approved"}).encode()
    assert banner.classify(banner.ROUTINE, 409, raw).outcome is O.GONE


# --- trusting untrusted PATH dirs (issue #157) ---------------------------------------------


@pytest.mark.parametrize(
    ("value", "dirs"),
    [
        (["/opt/a", "/opt/b"], ["/opt/a", "/opt/b"]),
        (["/opt/a", "/opt/a"], ["/opt/a"]),
        (None, []),
        ("/opt/a", []),
        ([1, None, "relative", "/opt/ok"], ["/opt/ok"]),
        (["/opt/a\x1b[31m"], []),  # an entry cleaning would change is dropped, not edited
        ([f"/d{i}" for i in range(40)], [f"/d{i}" for i in range(banner.MAX_TRUST_DIRS)]),
    ],
)
def test_rows_carry_the_untrusted_path_dirs(value: Any, dirs: list[str]) -> None:
    [row] = banner.ordered_rows([{**prompt("p1"), "untrusted_path_dirs": value}])
    assert row.untrusted_path_dirs == dirs


def test_a_row_without_the_field_has_no_untrusted_dirs() -> None:
    [row] = banner.ordered_rows([prompt("p1")])
    assert row.untrusted_path_dirs == []


def test_the_trust_request_names_the_dir_and_the_prompt() -> None:
    # no approver_agent_id: the server derives the approver from the peer (#183)
    assert banner.build_trust_request("p1", "/opt/a") == {
        "path": "/opt/a",
        "reason": "banner:trust-path-dir",
        "prompt_id": "p1",
    }


def test_trust_dirs_posts_once_per_dir_in_order() -> None:
    send = FakeSend(200, {"added": True})
    result = banner.trust_dirs(banner.EXTRA_PATH_DIRS_PATH, "p1", ["/opt/a", "/opt/b"], send=send)
    assert result == banner.ApproveResult(O.APPLIED)
    assert [json.loads(body)["path"] for _, body, _ in send.calls] == ["/opt/a", "/opt/b"]
    assert {json.loads(body)["prompt_id"] for _, body, _ in send.calls} == {"p1"}


@pytest.mark.parametrize(
    ("status", "outcome"),
    [(400, O.REFUSED), (403, O.REFUSED), (404, O.GONE), (500, O.ERROR)],
)
def test_trust_dirs_stops_at_the_first_failure(status: int, outcome: banner.Outcome) -> None:
    send = FakeSend(status, {"detail": "no"})
    result = banner.trust_dirs("/x", "p1", ["/opt/a", "/opt/b"], send=send)
    assert (result.outcome, result.detail) == (outcome, "no")
    assert len(send.calls) == 1


def test_trust_dirs_reports_a_transport_failure_without_raising() -> None:
    send = FakeSend(raises=ConnectionRefusedError("refused"))
    result = banner.trust_dirs("/x", "p1", ["/opt/a"], send=send)
    assert result == banner.ApproveResult(O.ERROR, "unreachable")


def test_trust_notes_and_dialog_text() -> None:
    assert banner.trust_note(banner.ApproveResult(O.APPLIED)) == banner.TRUST_DONE_NOTE
    assert banner.trust_note(banner.ApproveResult(O.REFUSED, "world-writable")) == "world-writable"
    [row] = banner.ordered_rows([{**prompt("p1"), "untrusted_path_dirs": ["/opt/a", "/opt/b"]}])
    text = "\n".join(banner.trust_dialog_lines(row))
    assert "/opt/a" in text
    assert "/opt/b" in text
    assert "approve_script" in text
    assert "shell_revoke" not in text  # agents cannot revoke (#183)
    assert banner.TRUST_PATH_NOTE == "approve_script unavailable: untrusted PATH dir(s)"


def test_banner_refuses_a_socket_server_that_is_not_the_daemon(
    uds_server: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def impostor(_sock: Any, **_kw: Any) -> None:
        raise OSError("decision socket server is not shell-runner.service")

    monkeypatch.setattr(banner.peer_auth, "verify_server_peer", impostor)
    with pytest.raises(OSError, match="not shell-runner.service"):
        banner.post_json_uds(str(uds_server), "/approve_pending", b"{}", 2.0)
    assert _Recorder.seen == []  # nothing was sent


def test_peer_verification_shares_the_call_deadline_and_sends_nothing_after_it(
    uds_server: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    budgets: list[float] = []

    def slow(_sock: Any, *, timeout: float) -> None:
        budgets.append(timeout)
        time.sleep(0.3)  # verification outlasts the whole 0.2s budget

    monkeypatch.setattr(banner.peer_auth, "verify_server_peer", slow)
    with pytest.raises(OSError, match="timed out"):
        banner.post_json_uds(str(uds_server), "/approve_pending", b"{}", 0.2)
    assert budgets
    assert budgets[0] <= 0.2  # the lookup got the remaining budget, not its own 5 s
    assert _Recorder.seen == []


# --- module guards ---------------------------------------------------------------------


def _banner_tree() -> ast.Module:
    return ast.parse(Path(banner.__file__).read_text(encoding="utf-8"))


def test_banner_module_imports_no_gi_anywhere() -> None:
    for node in ast.walk(_banner_tree()):
        if isinstance(node, ast.Import):
            assert all(alias.name.split(".")[0] != "gi" for alias in node.names), node.lineno
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] != "gi", node.lineno


def test_banner_module_imports_only_stdlib_and_the_notifier() -> None:
    for node in ast.walk(_banner_tree()):
        if isinstance(node, ast.Import):
            names = {alias.name.split(".")[0] for alias in node.names}
            assert names <= sys.stdlib_module_names, node.lineno
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, node.lineno
            assert node.module, node.lineno
            if node.module == "shell_runner":  # the stdlib-only socket path (#183)
                assert {a.name for a in node.names} == {"decide_path", "peer_auth"}, node.lineno
            elif node.module.split(".")[0] == "shell_runner":
                assert node.module == "shell_runner.notifier", node.lineno
            else:
                assert node.module.split(".")[0] in sys.stdlib_module_names, node.lineno


def test_importing_banner_does_not_load_the_normalizer() -> None:
    src = str(Path(banner.__file__).resolve().parents[1])
    code = (
        "import sys; import shell_runner.banner; "
        "assert 'shell_runner.normalizer' not in sys.modules, sorted(sys.modules); "
        "assert 'gi' not in sys.modules, sorted(sys.modules)"
    )
    done = subprocess.run(
        [sys.executable, "-c", code],
        env={**os.environ, "PYTHONPATH": src},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
