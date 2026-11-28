"""Core of the shell-runner approval banner (view model and approve client).

Standard library only and no GUI: ``shell_runner.banner_ui`` draws it. Unlike the
read-only tray and notifier, the banner can act on a prompt; this module holds the
only approve call. It must not import ``shell_runner.normalizer`` (that pulls in
pydantic/persistence, unavailable to the system python3 the systemd unit runs);
the placeholder copy below is compared with the normalizer's list by a test.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from shell_runner.notifier import clean

MAX_ROWS = 3  # rows on the banner; the view model (Task 4) fills exactly this many slots
MAX_TIER = 4  # highest command tier shown as T<n>; anything outside 0..MAX_TIER renders T?

# Copy of shell_runner.normalizer.PATH_PLACEHOLDERS; tests/unit/test_banner.py
# asserts equality so the two cannot drift.
PATH_PLACEHOLDERS: tuple[str, ...] = (
    "<cwd_path>",
    "<tmp_path>",
    "<etc_path>",
    "<system_path>",
    "<home_path>",
    "<abs_path>",
    "<cred_path>",
    "<scratch_path>",
    "<var_path>",
)
PLACEHOLDER_NOTE = (
    "Template contains a path placeholder: a reusable rule would apply to any matching "
    "path, not just this command. Use Once."
)
NO_TEMPLATE_NOTE = "No template to promote. Use Once."
SCOPE_WARNING_NOTE = "server flagged this template's scope"


def reuse_block_reason(scope_warning: object, template: object) -> str | None:
    """Why Templ./Glob. must be disabled for this prompt, or None when they may be offered.

    Both parameters are typed `object` because they come from untyped /pending JSON.
    The server's scope_warning is authoritative; as defense in depth the banner also
    checks the normalized template against its own copy of the placeholder list.
    """
    if isinstance(scope_warning, str) and scope_warning:
        return scope_warning.strip() or SCOPE_WARNING_NOTE
    if not isinstance(template, str) or not template.strip():
        return NO_TEMPLATE_NOTE
    if any(placeholder in template for placeholder in PATH_PLACEHOLDERS):
        return PLACEHOLDER_NOTE
    return None


@dataclass(frozen=True)
class BannerRow:
    """One prompt as the banner shows it. `id` is the /pending row id (the approve `prompt_id`)."""

    id: str
    command: str
    tier: str
    template: str
    scope_warning: str | None
    can_reuse: bool
    reuse_block_reason: str | None


def _created_key(value: object) -> tuple[int, float]:
    """Sort key: parsed instants first (oldest first); None/unparseable values last."""
    if not isinstance(value, str):
        return (1, 0.0)
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return (0, parsed.timestamp())
    except (ValueError, OverflowError):
        return (1, 0.0)


def _row(raw: Mapping[str, Any]) -> BannerRow | None:
    prompt_id = raw.get("id")
    if not isinstance(prompt_id, str) or not prompt_id:
        return None
    tier = raw.get("command_tier")
    tier_ok = isinstance(tier, int) and not isinstance(tier, bool) and 0 <= tier <= MAX_TIER
    tier_text = f"T{tier}" if tier_ok else "T?"
    command = raw.get("raw_cmd")
    template = raw.get("normalized_template")
    warning = raw.get("scope_warning")
    reason = reuse_block_reason(warning, template)
    stripped_warning = warning.strip() if isinstance(warning, str) else ""
    return BannerRow(
        id=prompt_id,
        command=clean(command) if isinstance(command, str) else "",
        tier=tier_text,
        template=clean(template) if isinstance(template, str) else "",
        scope_warning=stripped_warning or None,
        can_reuse=reason is None,
        reuse_block_reason=clean(reason) if reason else None,
    )


def ordered_rows(prompts: Iterable[Mapping[str, Any]]) -> list[BannerRow]:
    """Rows sorted oldest `created_at` first (stable); rows without a usable id are dropped."""
    keyed: list[tuple[tuple[int, float], BannerRow]] = []
    seen: set[str] = set()
    for raw in prompts:
        row = _row(raw)
        if row is None or row.id in seen:
            continue
        seen.add(row.id)
        keyed.append((_created_key(raw.get("created_at")), row))
    keyed.sort(key=lambda pair: pair[0])
    return [row for _key, row in keyed]
