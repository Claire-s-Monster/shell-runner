"""Tests of the approval banner core (stdlib only, no GUI, no network, no real time)."""

from __future__ import annotations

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
