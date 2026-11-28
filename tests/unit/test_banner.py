"""Tests of the approval banner core (stdlib only, no GUI, no network, no real time)."""

from __future__ import annotations

from typing import Any

import pytest

from shell_runner import banner, normalizer

# --- action gating -----------------------------------------------------------------


def test_placeholder_copy_equals_normalizer_so_it_cannot_drift() -> None:
    assert banner.PATH_PLACEHOLDERS == normalizer.PATH_PLACEHOLDERS


def test_server_scope_warning_blocks_reuse_and_is_the_reason() -> None:
    warning = "Template contains path placeholder(s) <cwd_path>: promoting applies to ANY value"
    assert banner.reuse_block_reason(warning, "ls") == warning


@pytest.mark.parametrize("placeholder", banner.PATH_PLACEHOLDERS)
def test_placeholder_in_template_blocks_reuse_without_a_scope_warning(placeholder: str) -> None:
    assert banner.reuse_block_reason(None, f"cat {placeholder}/x") == banner.PLACEHOLDER_NOTE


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
