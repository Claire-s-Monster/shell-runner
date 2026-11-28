"""Core of the shell-runner approval banner (view model and approve client).

Standard library only and no GUI: ``shell_runner.banner_ui`` draws it. Unlike the
read-only tray and notifier, the banner can act on a prompt; this module holds the
only approve call. It must not import ``shell_runner.normalizer`` (that pulls in
pydantic/persistence, unavailable to the system python3 the systemd unit runs);
the placeholder copy below is compared with the normalizer's list by a test.
"""

from __future__ import annotations

MAX_ROWS = 3  # rows on the banner; the view model (Task 4) fills exactly this many slots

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
