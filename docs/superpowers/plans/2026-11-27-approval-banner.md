# Approval Banner Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an always-visible X11 desktop strip that lists up to 3 pending T3/T4 approval prompts and lets the user act on them (Once / Deny / Templ. / Glob.) without leaving the desktop (spec `docs/superpowers/specs/2026-11-27-approval-banner-design.md`).
**Architecture:** New stdlib-only `src/shell_runner/banner.py` holds the view model (`Snapshot` to slot-stable rows) and the approve HTTP client with its five outcomes. New `src/shell_runner/banner_ui.py` is the second `gi` consumer (GTK 3 DOCK window, strut via ctypes on libX11, confirm dialog, worker thread on the existing `Notifier`/`run_loop`). `notifier.py` and `tray.py` stay read-only, enforced by a new guard test. A separate systemd user unit runs it with the system python.
**Tech Stack:** Python 3.11 (pixi `dev` env for tests; system `/usr/bin/python3` 3.11 at runtime), stdlib (`urllib`, `ctypes`, `threading`, `argparse`, `dataclasses`, `configparser` in tests), PyGObject from Debian `python3-gi` + `gir1.2-gtk-3.0` (Gtk 3.0, Gdk 3.0, GdkX11 3.0), libX11, pytest, ruff, mypy, systemd user units.

---

## Constraints (read first, HARD)

- NEVER edit `pyproject.toml` or `pixi.lock`. CI pins pixi 0.49.0 with `--locked`; any `pyproject.toml` edit forces a v7 lock re-solve that breaks CI. No new dependencies, no new pixi tasks, no entry points. (The repo has no `pixi.toml`; pixi config lives in `pyproject.toml` under `[tool.pixi.*]`.)
- `banner.py` is stdlib only plus `shell_runner.notifier` (itself stdlib only). It must NOT import `shell_runner.normalizer` (pulls pydantic/persistence; the system python3 has neither). Only a test imports the normalizer.
- Of the GUI modules (`notifier.py`, `tray.py`, `banner.py`, `banner_ui.py`) only `banner.py` may contain the strings `approve_pending` or `/approve`. `banner_ui.py` calls `banner.approve(...)`. Do not write those two strings in `banner_ui.py` comments or docstrings either.
- `banner_ui.py` imports `gi` only inside functions. The pixi suite must pass without `gi` installed. Unit tests use fake fetch/HTTP: no network, no display.
- `tests/unit/test_tray.py` and `tests/unit/test_notifier.py` (including `test_notifier_module_is_stdlib_only`, `test_notifier_module_is_read_only`, `test_tray_module_is_read_only`) stay green and UNCHANGED.
- The full unit suite (`tests/unit`) is green at the end of every task.
- Work in `/home/memento/ClaudeCode/Servers/shell-runner/worktrees/features` on a NEW branch `feat/approval-banner` created from `docs/approval-banner-spec` (`git switch -c feat/approval-banner docs/approval-banner-spec`), so the spec, this plan and the implementation land in the same PR. Check with `git branch --show-current` before starting; never work on `development`. All paths below are relative to that directory. Do not push.
- Commits stage explicit paths only (never `git add -A` / `git add .`) and use `feat(banner): ...` / `test(banner): ...` / `chore(banner): ...` messages with no issue number (none is filed yet). Agents use `mcp__git__execute_tool` (`git_add` with an explicit `files` list, then `git_commit`); the bash blocks below show the equivalent. Append the harness's usual `Co-Authored-By` trailer to each message.

### How to run commands

The test tasks (`test-unit`, `test`) and `lint`/`format-check`/`type-check` live in `[tool.pixi.feature.quality.tasks]`, and the `dev`, `ci`, `quality-ci` and `quality-extended` environments all include that feature, so a bare `pixi run test` is ambiguous. ALWAYS pass `-e dev`:

- One test file: `pixi run -e dev pytest tests/unit/test_banner.py -q`
- One test: `pixi run -e dev pytest tests/unit/test_banner.py::test_name -q`
- Whole unit suite: `pixi run -e dev pytest tests/unit -q`
- Lint: `pixi run -e dev lint` (= `ruff check src/`)
- Format check: `pixi run -e dev format-check` (= `ruff format --check src/ tests/ ui/ scripts/`)
- Types: `pixi run -e dev type-check` (= `mypy src/`)
- Fix imports/format of only the files you touched: `pixi run -e dev ruff check --fix <files>` then `pixi run -e dev ruff format <files>`.
- Agents (no shell) use the pixi-task MCP `pixi_run_task` with `manifest_path=/home/memento/ClaudeCode/Servers/shell-runner/worktrees/features/pyproject.toml` and `environment="dev"`; e.g. `{"task_name": "test-unit", "args": ["-k", "test_banner", "-q"]}`.

### Per-task quality gate (run before every commit that touches `.py` files)

```bash
pixi run -e dev ruff check --fix <the .py files this task touched>
pixi run -e dev ruff format <the .py files this task touched>
pixi run -e dev lint
pixi run -e dev format-check
pixi run -e dev type-check
pixi run -e dev pytest tests/unit -q
```

Expected: ruff/mypy report no errors and the suite ends with `passed` and no `failed`/`error` (skips are fine). If `ruff --fix` changed a file, re-run the task's tests.

## File Structure

| File | Action | Single responsibility |
|---|---|---|
| `src/shell_runner/banner.py` | Create | Stdlib-only core: placeholder copy + action gating, row parsing and oldest-first ordering, `SlotTracker` view model (slots, `+N`), approve URL derivation, approve client with the five outcomes, note text, `log`. |
| `src/shell_runner/banner_ui.py` | Create | Second `gi` consumer: argparse (`shell-runner-banner`), strut helpers (ctypes/libX11), GTK 3 DOCK window, rows, confirm dialog, worker thread, `main(argv)`. |
| `scripts/shell-runner-banner.service.example` | Create | systemd user unit running `/usr/bin/python3 -m shell_runner.banner_ui`. |
| `tests/unit/test_banner.py` | Create | View model, gating, drift test vs `normalizer.PATH_PLACEHOLDERS`, URL derivation, every client outcome (fake HTTP), banner.py AST guards. |
| `tests/unit/test_banner_ui.py` | Create | argparse, `strut_partial`, X11 property helpers with a fake libX11, `open_ui`, `main()` exit codes with fake/missing `gi`. |
| `tests/unit/test_desktop_gui_guard.py` | Create | Guard over `notifier.py`, `tray.py`, `banner_ui.py` (no approve strings, no `shell=True`), banner.py is the only holder, `banner_ui.py` gi-in-functions AST check. |
| `tests/unit/test_banner_service_unit.py` | Create | Static checks of the unit example, mirroring `tests/unit/test_tray_service_unit.py`. |
| `pyproject.toml`, `pixi.lock`, `notifier.py`, `tray.py`, `test_tray.py`, `test_notifier.py` | NOT touched | - |

Throwaway helpers (never committed) live in the session scratchpad `/tmp/claude-1000/-home-memento-ClaudeCode-Servers-shell-runner-worktrees-features/33741642-edf1-4a17-a199-60b90ddafd34/scratchpad/`.

---

### Task 1: Throwaway spike - does a ctypes strut work on this window manager? (NOT committed)

**Files:**
- Create (scratchpad only, never committed): `/tmp/claude-1000/-home-memento-ClaudeCode-Servers-shell-runner-worktrees-features/33741642-edf1-4a17-a199-60b90ddafd34/scratchpad/strut_spike.py`

This is a go/no-go gate for the whole plan. No repo file changes; nothing to commit.

- [ ] **Step 1: Write the spike script**

```python
"""Throwaway spike: DOCK window at the top edge + _NET_WM_STRUT_PARTIAL via ctypes on libX11.

Run with the SYSTEM python (same one the systemd unit will use):
    DISPLAY=:0 /usr/bin/python3 <this file>
"""

import ctypes
import ctypes.util
import signal

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
gi.require_version("GdkX11", "3.0")
from gi.repository import Gdk, GdkX11, GLib, Gtk  # noqa: F401,E402  (GdkX11 provides get_xid)

ROW_H = 30  # fixed 3-row layout (the strut uses the allocated height, not this)
XA_CARDINAL = 6
PROP_MODE_REPLACE = 0
PROPERTY = b"_NET_WM_STRUT_PARTIAL"


def libx11():
    lib = ctypes.CDLL(ctypes.util.find_library("X11") or "libX11.so.6")
    lib.XOpenDisplay.argtypes = [ctypes.c_char_p]
    lib.XOpenDisplay.restype = ctypes.c_void_p
    lib.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
    lib.XInternAtom.restype = ctypes.c_ulong
    lib.XChangeProperty.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    lib.XChangeProperty.restype = ctypes.c_int
    lib.XDeleteProperty.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
    lib.XDeleteProperty.restype = ctypes.c_int
    lib.XFlush.argtypes = [ctypes.c_void_p]
    lib.XCloseDisplay.argtypes = [ctypes.c_void_p]
    return lib


def write_property(xid, values):
    lib = libx11()
    display = lib.XOpenDisplay(None)
    if not display:
        raise SystemExit("cannot open X display (is DISPLAY set?)")
    try:
        atom = lib.XInternAtom(display, PROPERTY, 0)
        if values is None:
            lib.XDeleteProperty(display, xid, atom)
        else:
            data = (ctypes.c_long * len(values))(*values)
            lib.XChangeProperty(
                display, xid, atom, XA_CARDINAL, 32, PROP_MODE_REPLACE, data, len(values)
            )
        lib.XFlush(display)
    finally:
        lib.XCloseDisplay(display)


def main():
    display = Gdk.Display.get_default()
    monitor = display.get_primary_monitor() or display.get_monitor(0)
    geo = monitor.get_geometry()
    print(f"monitor geometry: x={geo.x} y={geo.y} w={geo.width} h={geo.height}")

    window = Gtk.Window(type=Gtk.WindowType.TOPLEVEL)
    window.set_title("strut spike")
    window.set_type_hint(Gdk.WindowTypeHint.DOCK)
    window.set_decorated(False)
    window.set_keep_above(True)
    window.stick()

    # The real layout: 3 fixed rows, each a command label plus Once/Deny/Templ./Glob.
    # buttons; the third row also carries the "+4 more" link. Real widgets decide the
    # real height, so the strut below uses the ALLOCATED height, never a constant.
    outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
    hide_button = Gtk.Button(label="Hide 5 s")
    for index in range(3):
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        row.set_size_request(-1, ROW_H)
        label = Gtk.Label(label=f"T3  spike row {index + 1}: maximize another window", xalign=0.0)
        row.pack_start(label, True, True, 6)
        for text in ("Once", "Deny", "Templ.", "Glob."):
            row.pack_start(Gtk.Button(label=text), False, False, 0)
        if index == 0:
            row.pack_start(hide_button, False, False, 6)
        if index == 2:
            more = Gtk.Button(label="+4 more")
            more.set_relief(Gtk.ReliefStyle.NONE)
            row.pack_end(more, False, False, 6)
        outer.pack_start(row, False, False, 0)
    window.add(outer)

    state = {"height": 0, "xid": 0}

    def apply_strut(height):
        # _NET_WM_STRUT_PARTIAL: left, right, top, bottom,
        # left_start_y, left_end_y, right_start_y, right_end_y,
        # top_start_x, top_end_x, bottom_start_x, bottom_end_x
        if not state["xid"] or height < ROW_H or height == state["height"]:
            return
        state["height"] = height
        strut = (0, 0, geo.y + height, 0, 0, 0, 0, 0, geo.x, geo.x + geo.width - 1, 0, 0)
        write_property(state["xid"], strut)
        print(f"strut set on xid {state['xid']:#x}, allocated height {height}: {strut}")

    window.connect("size-allocate", lambda _w, allocation: apply_strut(allocation.height))

    def present():
        window.set_size_request(geo.width, 3 * ROW_H)
        window.resize(geo.width, 3 * ROW_H)
        window.move(geo.x, geo.y)
        window.show_all()
        state["xid"] = window.get_window().get_xid()
        state["height"] = 0
        apply_strut(window.get_allocated_height())  # size-allocate corrects it if still unsized

    present()

    def reshow():
        present()
        return False

    def on_click(_button):
        write_property(state["xid"], None)
        window.hide()
        print("hidden, strut deleted; re-showing in 5 s")
        GLib.timeout_add_seconds(5, reshow)

    hide_button.connect("clicked", on_click)
    window.connect("destroy", Gtk.main_quit)
    GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGINT, Gtk.main_quit)
    GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGTERM, Gtk.main_quit)
    Gtk.main()
    print("exited; the strut must be gone now")


main()
```

- [ ] **Step 2: Run it on the real desktop (manual)**

Run: `DISPLAY=:0 /usr/bin/python3 /tmp/claude-1000/-home-memento-ClaudeCode-Servers-shell-runner-worktrees-features/33741642-edf1-4a17-a199-60b90ddafd34/scratchpad/strut_spike.py`
Expected stdout: `monitor geometry: x=... y=... w=... h=...` then `strut set on xid 0x..., allocated height N: (0, 0, N, 0, ...)` where N is the real allocated height of the 3 rows with their buttons (note it; it can exceed 90). A traceback about `gi` / `GdkX11` typelib means `sudo apt install python3-gi gir1.2-gtk-3.0` is missing (that is an environment problem, not a spike failure).

- [ ] **Step 3: Manual pass checklist (all must hold)**

- [ ] The strip is pinned at the very top edge, spans the full monitor width, shows 3 rows (label + Once/Deny/Templ./Glob. buttons, `+4 more` on row 3), and has no title bar or border.
- [ ] Open any normal window and maximize it: it fills the screen BELOW the strip and does NOT overlap it (no button of the strip is covered; the maximized window's top edge is at y = the printed allocated height N, with no overlap and no large gap). Optional cross-check: `xprop -root _NET_WORKAREA` shows a first-desktop y of `N` (or `geo.y + N`) and a reduced height.
- [ ] Un-maximize, move and focus several windows, and click the desktop and panel: the strip stays on top at the same place and is never covered or dragged.
- [ ] Click "Hide 5 s": the strip disappears, a maximized window grows back to the full screen height, and after 5 s the strip returns and the maximized window shrinks below it again.
- [ ] Press Ctrl+C in the terminal: the strip disappears, the process prints `exited; the strut must be gone now`, and maximized windows return to full height.

- [ ] **Step 4: Go / no-go decision**

- GO: every box above is ticked. Continue with Task 2.
- NO-GO: any box fails (strut ignored, strip covered, or the strut sticks after hide/exit). STOP. Do not start Task 2. Report to the orchestrator exactly which box failed, the window manager (`wmctrl -m` or `echo $XDG_CURRENT_DESKTOP`), and the output of `xprop -root _NET_WORKAREA`. The fallback (setting the property with the external `xprop` command instead of ctypes) needs a user decision because it changes the spec ("no external tools", ctypes only).

No commit in this task (the script is deliberately outside the repo).

---

### Task 2: banner.py gating - placeholder copy and `reuse_block_reason`

**Files:**
- Create: `src/shell_runner/banner.py`
- Create: `tests/unit/test_banner.py`

- [ ] **Step 1: Write the failing tests**

Create `tests/unit/test_banner.py`:

```python
"""Tests of the approval banner core (stdlib only, no GUI, no network, no real time)."""

from __future__ import annotations

import pytest

from shell_runner import banner, normalizer

# --- action gating -----------------------------------------------------------------


def test_placeholder_copy_equals_normalizer_so_it_cannot_drift() -> None:
    assert banner.PATH_PLACEHOLDERS == normalizer.PATH_PLACEHOLDERS
    assert len(banner.PATH_PLACEHOLDERS) == 9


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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pixi run -e dev pytest tests/unit/test_banner.py -q`
Expected: collection error `ImportError: cannot import name 'banner' from 'shell_runner'`.

- [ ] **Step 3: Write the minimal implementation**

Create `src/shell_runner/banner.py`:

```python
"""Core of the shell-runner approval banner (view model and approve client).

Standard library only and no GUI: ``shell_runner.banner_ui`` draws it. Unlike the
read-only tray and notifier, the banner can act on a prompt; this module holds the
only approve call. It must not import ``shell_runner.normalizer`` (that pulls in
pydantic/persistence, unavailable to the system python3 the systemd unit runs);
the placeholder copy below is compared with the normalizer's list by a test.
"""

from __future__ import annotations

MAX_ROWS = 3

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


def reuse_block_reason(scope_warning: object, template: object) -> str | None:
    """Why Templ./Glob. must be disabled for this prompt, or None when they may be offered.

    The server's `scope_warning` is authoritative; as defense in depth the banner also
    checks the normalized template against its own copy of the placeholder list.
    """
    if isinstance(scope_warning, str) and scope_warning:
        return scope_warning
    if not isinstance(template, str):
        return NO_TEMPLATE_NOTE
    if any(placeholder in template for placeholder in PATH_PLACEHOLDERS):
        return PLACEHOLDER_NOTE
    return None
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pixi run -e dev pytest tests/unit/test_banner.py -q`
Expected: `14 passed` (6 test functions, one parametrized x9) and no failures.

- [ ] **Step 5: Quality gate and commit**

Run the per-task quality gate with files `src/shell_runner/banner.py tests/unit/test_banner.py`.

```bash
git add src/shell_runner/banner.py tests/unit/test_banner.py
git commit -m "feat(banner): placeholder copy and reuse gating with drift test"
```

---

### Task 3: banner.py rows - parsing and oldest-first ordering

**Files:**
- Modify: `src/shell_runner/banner.py`
- Modify: `tests/unit/test_banner.py`

- [ ] **Step 1: Write the failing tests**

In `tests/unit/test_banner.py` replace the import block with:

```python
from __future__ import annotations

from typing import Any

import pytest

from shell_runner import banner, normalizer
```

Append:

```python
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


def test_offsets_are_compared_as_instants() -> None:
    prompts = [
        prompt("later", created="2026-11-27T10:30:00+00:00"),
        prompt("earlier", created="2026-11-27T12:00:00+02:00"),  # 10:00 UTC
    ]
    assert ids_of(banner.ordered_rows(prompts)) == ["earlier", "later"]


def test_row_fields() -> None:
    [row] = banner.ordered_rows([prompt("p9", cmd="git push", tier=4, template="git push <x>")])
    assert row.id == "p9"
    assert row.command == "git push"
    assert row.tier == "T4"
    assert row.template == "git push <x>"
    assert row.can_reuse is True
    assert row.reuse_block_reason is None


@pytest.mark.parametrize("tier", [None, "3", True, 3.5])
def test_non_integer_tier_shows_t_question_mark(tier: object) -> None:
    [row] = banner.ordered_rows([prompt(tier=tier)])
    assert row.tier == "T?"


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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pixi run -e dev pytest tests/unit/test_banner.py -q`
Expected: new tests FAIL with `AttributeError: module 'shell_runner.banner' has no attribute 'ordered_rows'`.

- [ ] **Step 3: Write the implementation**

In `src/shell_runner/banner.py` replace the imports (`from __future__ import annotations` line only) with:

```python
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from shell_runner.notifier import clean
```

Append to the end of the file:

```python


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
    tier_text = f"T{tier}" if isinstance(tier, int) and not isinstance(tier, bool) else "T?"
    command = raw.get("raw_cmd")
    template = raw.get("normalized_template")
    warning = raw.get("scope_warning")
    reason = reuse_block_reason(warning, template)
    return BannerRow(
        id=prompt_id,
        command=clean(command) if isinstance(command, str) else "",
        tier=tier_text,
        template=clean(template) if isinstance(template, str) else "",
        scope_warning=warning if isinstance(warning, str) and warning else None,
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
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pixi run -e dev pytest tests/unit/test_banner.py -q`
Expected: all pass.

- [ ] **Step 5: Quality gate and commit**

Run the per-task quality gate with files `src/shell_runner/banner.py tests/unit/test_banner.py`.

```bash
git add src/shell_runner/banner.py tests/unit/test_banner.py
git commit -m "feat(banner): row parsing with oldest-first ordering"
```

---

### Task 4: banner.py `SlotTracker` - slot stability, `+N`, unreachable/empty states, ghost slots

**Files:**
- Modify: `src/shell_runner/banner.py`
- Modify: `tests/unit/test_banner.py`

- [ ] **Step 1: Write the failing tests**

In `tests/unit/test_banner.py` replace the import block with:

```python
from __future__ import annotations

from typing import Any

import pytest

from shell_runner import banner, normalizer
from shell_runner.notifier import Snapshot
```

Append:

```python
# --- SlotTracker: slot stability, +N, unreachable/empty ------------------------------


def snap(
    prompts: list[dict[str, Any]], status: str = "ok", total: int | None = None
) -> Snapshot:
    return Snapshot(prompts=tuple(prompts), status=status, total=total)  # type: ignore[arg-type]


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
    tracker.update(snap([at(1, "p1", cmd="old")]))
    tracker.settle("p1")
    view = tracker.update(snap([at(1, "p1", cmd="new")]))
    assert view.ghosts == frozenset({"p1"})
    assert view.slots[0] is not None
    assert view.slots[0].command == "new"


def test_the_last_ghost_keeps_the_banner_visible_until_it_expires() -> None:
    clock = FakeClock()
    tracker = banner.SlotTracker(clock=clock)
    tracker.update(snap([at(1, "p1")]))
    tracker.settle("p1")
    assert tracker.update(snap([])).visible is True
    clock.now += banner.NOTE_SECONDS
    assert tracker.update(snap([])).visible is False


def test_settling_an_unknown_id_is_ignored() -> None:
    tracker = banner.SlotTracker(clock=FakeClock())
    tracker.update(snap([at(1, "p1")]))
    tracker.settle("nope")
    assert tracker.update(snap([at(1, "p1")])).ghosts == frozenset()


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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pixi run -e dev pytest tests/unit/test_banner.py -q`
Expected: new tests FAIL with `AttributeError: module 'shell_runner.banner' has no attribute 'SlotTracker'`.

- [ ] **Step 3: Write the implementation**

In `src/shell_runner/banner.py` replace the import block with:

```python
from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from shell_runner.notifier import Snapshot, clean
```

Append:

```python

UNREACHABLE_TEXT = "shell-runner unreachable — retrying"
UNREACHABLE_NOTE = "shell-runner unreachable"


@dataclass(frozen=True)
class BannerView:
    """What the banner shows: exactly MAX_ROWS slots (None = blank), the overflow, the state."""

    slots: tuple[BannerRow | None, ...]
    more: int
    unreachable: bool
    # Ids of decided rows still lingering in their slot to show their outcome note.
    ghosts: frozenset[str] = frozenset()

    @property
    def visible(self) -> bool:
        return any(slot is not None for slot in self.slots)

    @property
    def more_label(self) -> str | None:
        if self.unreachable:
            return UNREACHABLE_TEXT
        return f"+{self.more} more" if self.more > 0 else None


NOTE_SECONDS = 5.0  # how long a decided row lingers in its slot showing its outcome note


class SlotTracker:
    """Turns Snapshots into BannerViews; a row keeps its slot while it stays pending.

    `settle(prompt_id)` marks a decided row as a "ghost": for NOTE_SECONDS it keeps its
    slot (and its last-known data) even after /pending no longer lists it, so its
    outcome note can be read. Ghost slots count as occupied: new prompts take other
    free slots or go to "+N more". `clock` is injectable for tests.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._ids: list[str | None] = [None] * MAX_ROWS
        self._shown: dict[str, BannerRow] = {}  # rows of the last view, by id
        self._ghosts: dict[str, tuple[BannerRow, float]] = {}  # id -> (last row, deadline)
        # Ids of expired ghosts: hidden until an ok snapshot no longer lists them, so a
        # stale poll that still carries the just-decided prompt cannot bring it back.
        self._hidden: set[str] = set()

    def settle(self, prompt_id: str) -> None:
        row = self._shown.get(prompt_id)
        if row is not None:
            self._ghosts[prompt_id] = (row, self._clock() + NOTE_SECONDS)

    def update(self, snapshot: Snapshot) -> BannerView:
        now = self._clock()
        self._hidden |= {k for k, v in self._ghosts.items() if v[1] <= now}
        self._ghosts = {k: v for k, v in self._ghosts.items() if v[1] > now}
        listed = ordered_rows(snapshot.prompts)
        if snapshot.status == "ok":  # only a reachable poll proves the server dropped the id
            self._hidden &= {row.id for row in listed}
        rows = [row for row in listed if row.id not in self._hidden]
        by_id = {row.id: row for row in rows}
        ids = [i if i in by_id or i in self._ghosts else None for i in self._ids]
        queue = [row for row in rows if row.id not in ids]
        for index, slot_id in enumerate(ids):
            if slot_id is None and queue:
                ids[index] = queue.pop(0).id
        self._ids = ids
        slots = tuple(self._row_for(slot_id, by_id) for slot_id in ids)
        self._shown = {row.id: row for row in slots if row is not None}
        absent = sum(1 for i in ids if i is not None and i not in by_id)  # ghosts gone from /pending
        total = snapshot.total if snapshot.total is not None else len(rows)
        return BannerView(
            slots=slots,
            more=max(0, max(len(rows), total) - (MAX_ROWS - absent)),
            unreachable=snapshot.status == "unreachable",
            ghosts=frozenset(i for i in ids if i is not None and i in self._ghosts),
        )

    def _row_for(self, slot_id: str | None, by_id: dict[str, BannerRow]) -> BannerRow | None:
        if slot_id is None:
            return None
        return by_id[slot_id] if slot_id in by_id else self._ghosts[slot_id][0]
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pixi run -e dev pytest tests/unit/test_banner.py -q`
Expected: all pass.

- [ ] **Step 5: Quality gate and commit**

Run the per-task quality gate with files `src/shell_runner/banner.py tests/unit/test_banner.py`.

```bash
git add src/shell_runner/banner.py tests/unit/test_banner.py
git commit -m "feat(banner): slot-stable view model with +N, unreachable states and ghost slots"
```

---

### Task 5: banner.py approve URL, request body and HTTP transport

**Files:**
- Modify: `src/shell_runner/banner.py`
- Modify: `tests/unit/test_banner.py`

- [ ] **Step 1: Write the failing tests**

In `tests/unit/test_banner.py` replace the import block with:

```python
from __future__ import annotations

import io
import urllib.error
from typing import Any

import pytest

from shell_runner import banner, normalizer
from shell_runner.notifier import Snapshot
```

Append:

```python
# --- approve URL, request body, transport --------------------------------------------

PENDING_URL = "http://127.0.0.1:4111/pending"
POST_URL = "http://127.0.0.1:4111/approve_pending"


@pytest.mark.parametrize(
    ("pending", "expected"),
    [
        (PENDING_URL, POST_URL),
        ("https://host.example:8443/some/path?x=1", "https://host.example:8443/approve_pending"),
        ("http://user:pw@127.0.0.1:4111/pending", POST_URL),
        ("http://[::1]:4111/pending", "http://[::1]:4111/approve_pending"),
        ("http://localhost/pending", "http://localhost/approve_pending"),
    ],
)
def test_approve_url_is_scheme_host_port_plus_the_approve_path(pending: str, expected: str) -> None:
    assert banner.approve_url(pending) == expected


def test_once_request_has_no_promotion_tier() -> None:
    assert banner.build_request("p1", "approve_once") == {
        "prompt_id": "p1",
        "decision": "approve_once",
        "approver_agent_id": "primary",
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
    assert body["approver_agent_id"] == "primary"


def test_deny_request_has_no_promotion_tier() -> None:
    body = banner.build_request("p1", "deny")
    assert "promote_to_tier" not in body
    assert body["reason"] == "banner:deny"


class _FakeResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *exc: object) -> bool:
        return False

    def read(self, size: int = -1) -> bytes:
        return self._body if size < 0 else self._body[:size]


def test_post_json_posts_json_and_returns_status_and_body(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_urlopen(request: Any, timeout: float) -> _FakeResponse:
        seen.update(
            url=request.full_url,
            method=request.get_method(),
            data=request.data,
            ctype=request.get_header("Content-type"),
            timeout=timeout,
        )
        return _FakeResponse(200, b'{"applied": true}')

    monkeypatch.setattr(banner.urllib.request, "urlopen", fake_urlopen)
    assert banner.post_json(POST_URL, b'{"a": 1}', 5.0) == (200, b'{"applied": true}')
    assert seen == {
        "url": POST_URL,
        "method": "POST",
        "data": b'{"a": 1}',
        "ctype": "application/json",
        "timeout": 5.0,
    }


def test_post_json_returns_the_error_status_and_body_of_an_http_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_urlopen(request: Any, timeout: float) -> _FakeResponse:
        raise urllib.error.HTTPError(
            request.full_url, 403, "Forbidden", {}, io.BytesIO(b'{"detail": "no way"}')
        )

    monkeypatch.setattr(banner.urllib.request, "urlopen", fake_urlopen)
    assert banner.post_json(POST_URL, b"{}", 5.0) == (403, b'{"detail": "no way"}')


def test_post_json_lets_connection_errors_propagate(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_urlopen(request: Any, timeout: float) -> _FakeResponse:
        raise urllib.error.URLError("refused")

    monkeypatch.setattr(banner.urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(OSError, match="refused"):
        banner.post_json(POST_URL, b"{}", 5.0)


def test_post_json_rejects_non_http_schemes() -> None:
    with pytest.raises(ValueError, match="unsupported URL scheme"):
        banner.post_json("file:///etc/passwd", b"{}", 5.0)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pixi run -e dev pytest tests/unit/test_banner.py -q`
Expected: new tests FAIL with `AttributeError: module 'shell_runner.banner' has no attribute 'approve_url'`.

- [ ] **Step 3: Write the implementation**

In `src/shell_runner/banner.py` replace the import block with:

```python
from __future__ import annotations

import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from shell_runner.notifier import Snapshot, clean
```

Append:

```python

APPROVE_ONCE = "approve_once"
APPROVE_TEMPLATE = "approve_template"
APPROVE_GLOBAL = "approve_template_global"
DENY = "deny"
TEMPLATE_DECISIONS = frozenset({APPROVE_TEMPLATE, APPROVE_GLOBAL})
REASONS = {
    APPROVE_ONCE: "banner:once",
    APPROVE_TEMPLATE: "banner:template",
    APPROVE_GLOBAL: "banner:global",
    DENY: "banner:deny",
}
APPROVER = "primary"  # self-asserted, issue #29
PROMOTE_TIER = 2
APPROVE_PATH = "/approve_pending"
SEND_TIMEOUT_S = 5.0
MAX_BODY_BYTES = 1_048_576

# send(url, json_body, timeout) -> (http_status, response_body); may raise OSError/ValueError.
Send = Callable[[str, bytes, float], tuple[int, bytes]]


def approve_url(pending_url: str) -> str:
    """Scheme + host + port of the /pending URL (credentials dropped) plus the approve path."""
    parts = urllib.parse.urlsplit(pending_url)
    host = parts.netloc.rpartition("@")[2]
    return f"{parts.scheme}://{host}{APPROVE_PATH}"


def build_request(prompt_id: str, decision: str) -> dict[str, Any]:
    body: dict[str, Any] = {
        "prompt_id": prompt_id,
        "decision": decision,
        "approver_agent_id": APPROVER,
        "reason": REASONS[decision],
    }
    if decision in TEMPLATE_DECISIONS:
        body["promote_to_tier"] = PROMOTE_TIER
    return body


def post_json(url: str, body: bytes, timeout: float) -> tuple[int, bytes]:
    """POST a JSON body; return (status, body) for any HTTP status, 4xx/5xx included.

    Raises OSError (connection error, timeout) or ValueError (non-http(s) URL).
    """
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        raise ValueError("unsupported URL scheme (only http and https are allowed)")
    request = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        # B310 and the Semgrep dynamic-urllib rule are suppressed below: the
        # scheme was restricted to http/https above, so file:// etc. is rejected.
        # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
        with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310
            return response.status, response.read(MAX_BODY_BYTES)
    except urllib.error.HTTPError as exc:  # raised for 4xx/5xx; the JSON body carries the detail
        try:
            return exc.code, exc.read(MAX_BODY_BYTES)
        finally:
            exc.close()
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pixi run -e dev pytest tests/unit/test_banner.py -q`
Expected: all pass.

- [ ] **Step 5: Quality gate and commit**

Run the per-task quality gate with files `src/shell_runner/banner.py tests/unit/test_banner.py`.

```bash
git add src/shell_runner/banner.py tests/unit/test_banner.py
git commit -m "feat(banner): approve URL derivation, request body and transport"
```

---

### Task 6: banner.py approve client - every outcome, `result_note`, `log`

**Files:**
- Modify: `src/shell_runner/banner.py`
- Modify: `tests/unit/test_banner.py`

- [ ] **Step 1: Write the failing tests**

In `tests/unit/test_banner.py` replace the import block with:

```python
from __future__ import annotations

import http.client
import io
import json
import urllib.error
from typing import Any

import pytest

from shell_runner import banner, normalizer
from shell_runner.notifier import Snapshot
```

Append:

```python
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


@pytest.mark.parametrize(
    "failure",
    [
        TimeoutError("timed out"),
        urllib.error.URLError("refused"),
        ValueError("unsupported URL scheme"),
        http.client.IncompleteRead(b""),
    ],
)
def test_error_when_the_request_itself_fails(failure: Exception) -> None:
    assert run("approve_once", FakeSend(raises=failure)) == banner.ApproveResult(O.ERROR)


def test_request_goes_to_the_url_with_the_built_body_and_the_five_second_timeout() -> None:
    send = FakeSend(200, PROMOTED_BODY)
    run("approve_template_global", send)
    [(url, body, timeout)] = send.calls
    assert url == POST_URL
    assert json.loads(body) == banner.build_request("p1", "approve_template_global")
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
            "approved once (template not saved: template has <abs_path>)",
        ),
        (banner.ApproveResult(O.DOWNGRADED), "approved once (template not saved)"),
    ],
)
def test_result_note_text(result: banner.ApproveResult, text: str) -> None:
    assert banner.result_note(result) == text
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pixi run -e dev pytest tests/unit/test_banner.py -q`
Expected: new tests FAIL with `AttributeError: module 'shell_runner.banner' has no attribute 'Outcome'` (the module-level `O = banner.Outcome` fails collection).

- [ ] **Step 3: Write the implementation**

In `src/shell_runner/banner.py` replace the import block with:

```python
from __future__ import annotations

import http.client
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from shell_runner.notifier import Snapshot, clean
```

Append:

```python

DETAIL_LIMIT = 200


def log(message: str) -> None:
    """Journal line with the banner prefix; non-printable characters are escaped."""
    safe = "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in message)
    print(f"shell-runner-banner: {safe}", file=sys.stderr)


class Outcome(Enum):
    APPLIED = "applied"
    DOWNGRADED = "downgraded"
    GONE = "gone"
    REFUSED = "refused"
    ERROR = "error"


@dataclass(frozen=True)
class ApproveResult:
    """`detail` is the server's text (REFUSED/ERROR) or the scope warning (DOWNGRADED)."""

    outcome: Outcome
    detail: str | None = None


def _text(value: object) -> str | None:
    return clean(value, DETAIL_LIMIT) if isinstance(value, str) and value else None


def _decode(raw: bytes) -> Any:
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return None


def _classify_ok(decision: str, data: Any) -> ApproveResult:
    if not isinstance(data, dict) or not isinstance(data.get("applied"), bool):
        return ApproveResult(Outcome.ERROR)
    if not data["applied"]:
        return ApproveResult(Outcome.GONE)  # e.g. deny on an unknown or closed prompt
    if decision not in TEMPLATE_DECISIONS:
        return ApproveResult(Outcome.APPLIED)
    promoted = data.get("template_promoted")
    if promoted is True:
        return ApproveResult(Outcome.APPLIED)
    if promoted is False:
        return ApproveResult(Outcome.DOWNGRADED, _text(data.get("scope_warning")))
    return ApproveResult(Outcome.ERROR)


def classify(decision: str, status: int, raw: bytes) -> ApproveResult:
    data = _decode(raw)
    detail = _text(data.get("detail")) if isinstance(data, dict) else None
    if status in (404, 409):
        return ApproveResult(Outcome.GONE, detail)
    if status == 403:
        return ApproveResult(Outcome.REFUSED, detail)
    if status != 200:
        return ApproveResult(Outcome.ERROR, detail)
    return _classify_ok(decision, data)


def approve(
    url: str,
    prompt_id: str,
    decision: str,
    send: Send = post_json,
    timeout: float = SEND_TIMEOUT_S,
) -> ApproveResult:
    """Send one decision for `prompt_id`; never raises on transport problems, never retries."""
    if decision not in REASONS:
        raise ValueError(f"unknown decision: {decision!r}")
    body = json.dumps(build_request(prompt_id, decision)).encode()
    try:
        status, raw = send(url, body, timeout)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        log(f"approve request failed: {exc}")
        return ApproveResult(Outcome.ERROR)
    result = classify(decision, status, raw)
    if result.outcome is Outcome.ERROR:
        log(f"unexpected approve response: HTTP {status}")  # never the body (may hold a token)
    return result


def result_note(result: ApproveResult) -> str:
    """The short row text for a finished approve call."""
    outcome = result.outcome
    if outcome is Outcome.APPLIED:
        return "✓"
    if outcome is Outcome.GONE:
        return "gone"
    if outcome is Outcome.DOWNGRADED:
        suffix = f": {result.detail}" if result.detail else ""
        return f"approved once (template not saved{suffix})"
    if outcome is Outcome.REFUSED:
        return result.detail or "refused"
    return result.detail or "error"
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pixi run -e dev pytest tests/unit/test_banner.py -q`
Expected: all pass.

- [ ] **Step 5: Quality gate and commit**

Run the per-task quality gate with files `src/shell_runner/banner.py tests/unit/test_banner.py`.

```bash
git add src/shell_runner/banner.py tests/unit/test_banner.py
git commit -m "feat(banner): approve client with applied/downgraded/gone/refused/error outcomes"
```

---

### Task 7: banner.py import guards (no gi, stdlib + notifier only, no normalizer)

**Files:**
- Modify: `tests/unit/test_banner.py`

- [ ] **Step 1: Write the tests**

In `tests/unit/test_banner.py` replace the import block with:

```python
from __future__ import annotations

import ast
import http.client
import io
import json
import subprocess
import sys
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from shell_runner import banner, normalizer
from shell_runner.notifier import Snapshot
```

Append:

```python
# --- module guards ---------------------------------------------------------------------


def _banner_tree() -> ast.Module:
    return ast.parse(Path(banner.__file__).read_text())


def test_banner_module_imports_no_gi_anywhere() -> None:
    for node in ast.walk(_banner_tree()):
        if isinstance(node, ast.Import):
            assert all(alias.name.split(".")[0] != "gi" for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] != "gi"


def test_banner_module_imports_only_stdlib_and_the_notifier() -> None:
    for node in ast.walk(_banner_tree()):
        if isinstance(node, ast.Import):
            assert {alias.name.split(".")[0] for alias in node.names} <= sys.stdlib_module_names
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            assert node.module
            if node.module.split(".")[0] == "shell_runner":
                assert node.module == "shell_runner.notifier"
            else:
                assert node.module.split(".")[0] in sys.stdlib_module_names


def test_importing_banner_does_not_load_the_normalizer() -> None:
    src = str(Path(banner.__file__).resolve().parents[1])
    code = (
        "import sys; import shell_runner.banner; "
        "assert 'shell_runner.normalizer' not in sys.modules, sorted(sys.modules)"
    )
    done = subprocess.run(
        [sys.executable, "-c", code],
        env={"PYTHONPATH": src},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
```

- [ ] **Step 2: Run tests to verify they pass**

Run: `pixi run -e dev pytest tests/unit/test_banner.py -q`
Expected: all pass. (These guard existing behaviour, so there is no red phase. The subprocess deliberately does not use `-I`, which would ignore `PYTHONPATH`.)

- [ ] **Step 3: Mutation check (proves the guards bite)**

Temporarily add `from shell_runner import normalizer` at the top of `src/shell_runner/banner.py`, run `pixi run -e dev pytest tests/unit/test_banner.py -q`, expect the two import guard tests to FAIL, then remove the line again and re-run to confirm green.

- [ ] **Step 4: Quality gate and commit**

Run the per-task quality gate with file `tests/unit/test_banner.py`.

```bash
git add tests/unit/test_banner.py
git commit -m "test(banner): guard banner.py against gi, non-stdlib and normalizer imports"
```

---

### Task 8: banner_ui.py pure helpers - argparse, strut helpers, `open_ui`

**Files:**
- Create: `src/shell_runner/banner_ui.py`
- Create: `tests/unit/test_banner_ui.py`

- [ ] **Step 1: Write the failing tests**

Create `tests/unit/test_banner_ui.py`:

```python
"""Tests of the banner's non-GTK layer: flags, X11 strut helpers, open_ui, main() exit codes."""

from __future__ import annotations

import ctypes
from unittest.mock import MagicMock

import pytest

from shell_runner import banner_ui, notifier

# --- argparse ----------------------------------------------------------------------


def test_defaults_come_from_the_notifier() -> None:
    args = banner_ui.parse_args([])
    assert args.url == notifier.DEFAULT_PENDING_URL
    assert args.ui_url == notifier.DEFAULT_UI_URL
    assert args.interval == notifier.DEFAULT_INTERVAL_S


def test_flags_are_parsed() -> None:
    args = banner_ui.parse_args(
        ["--url", "http://h:1/pending", "--ui-url", "http://h:2/x", "--interval", "7"]
    )
    assert (args.url, args.ui_url, args.interval) == ("http://h:1/pending", "http://h:2/x", 7.0)


def test_tray_only_flags_are_not_accepted() -> None:
    with pytest.raises(SystemExit) as exc:
        banner_ui.parse_args(["--max-items", "3"])
    assert exc.value.code == 2


@pytest.mark.parametrize("flag", [["--url", "ftp://h/x"], ["--interval", "0"], ["--interval", "x"]])
def test_bad_flag_values_exit_2(flag: list[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        banner_ui.parse_args(flag)
    assert exc.value.code == 2


def test_prog_name_is_shell_runner_banner(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        banner_ui.parse_args(["--help"])
    assert "shell-runner-banner" in capsys.readouterr().out


# --- strut ---------------------------------------------------------------------------


def test_strut_partial_reserves_the_top_edge_over_the_monitor_width() -> None:
    assert banner_ui.strut_partial(0, 1920, 94) == (0, 0, 94, 0, 0, 0, 0, 0, 0, 1919, 0, 0)


def test_strut_partial_on_a_second_monitor_offsets_the_x_range() -> None:
    values = banner_ui.strut_partial(1920, 1280, 94)
    assert values[2] == 94
    assert values[8:10] == (1920, 3199)


def _fake_lib(display: int | None = 1) -> MagicMock:
    lib = MagicMock()
    lib.XOpenDisplay.return_value = display
    lib.XInternAtom.return_value = 77
    return lib


def test_set_strut_writes_twelve_cardinals_and_closes_the_display(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lib = _fake_lib()
    monkeypatch.setattr(banner_ui, "_libx11", lambda: lib)
    values = banner_ui.strut_partial(0, 1920, 94)
    assert banner_ui.set_strut(42, values) is True
    lib.XInternAtom.assert_called_once_with(1, b"_NET_WM_STRUT_PARTIAL", 0)
    args = lib.XChangeProperty.call_args.args
    assert args[:3] == (1, 42, 77)  # display, window, atom
    assert args[3:6] == (6, 32, 0)  # XA_CARDINAL, format 32, PropModeReplace
    assert list(args[6]) == list(values)
    assert args[7] == 12
    lib.XFlush.assert_called_once_with(1)
    lib.XCloseDisplay.assert_called_once_with(1)


def test_clear_strut_deletes_the_property(monkeypatch: pytest.MonkeyPatch) -> None:
    lib = _fake_lib()
    monkeypatch.setattr(banner_ui, "_libx11", lambda: lib)
    assert banner_ui.clear_strut(42) is True
    lib.XDeleteProperty.assert_called_once_with(1, 42, 77)
    lib.XChangeProperty.assert_not_called()
    lib.XCloseDisplay.assert_called_once_with(1)


def test_no_display_means_no_strut_and_a_log_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    lib = _fake_lib(display=None)
    monkeypatch.setattr(banner_ui, "_libx11", lambda: lib)
    assert banner_ui.set_strut(42, banner_ui.strut_partial(0, 100, 10)) is False
    lib.XChangeProperty.assert_not_called()
    lib.XCloseDisplay.assert_not_called()
    assert "shell-runner-banner: cannot open X display" in capsys.readouterr().err


def test_missing_libx11_means_no_strut_and_a_log_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def missing() -> ctypes.CDLL:
        raise OSError("libX11.so.6: cannot open shared object file")

    monkeypatch.setattr(banner_ui, "_libx11", missing)
    assert banner_ui.set_strut(42, banner_ui.strut_partial(0, 100, 10)) is False
    assert "libX11 unavailable" in capsys.readouterr().err


def test_the_display_is_closed_even_when_the_property_call_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lib = _fake_lib()
    lib.XChangeProperty.side_effect = RuntimeError("boom")
    monkeypatch.setattr(banner_ui, "_libx11", lambda: lib)
    with pytest.raises(RuntimeError, match="boom"):
        banner_ui.set_strut(42, banner_ui.strut_partial(0, 100, 10))
    lib.XCloseDisplay.assert_called_once_with(1)


# --- open_ui -------------------------------------------------------------------------


def test_open_ui_runs_xdg_open_with_an_argv_list(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(banner_ui, "open_detached", calls.append)
    banner_ui.open_ui("http://127.0.0.1:8511/Pending_Prompts")
    assert calls == [["xdg-open", "http://127.0.0.1:8511/Pending_Prompts"]]


def test_open_ui_failure_is_logged_not_raised(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def failing(argv: list[str]) -> None:
        raise FileNotFoundError("xdg-open")

    monkeypatch.setattr(banner_ui, "open_detached", failing)
    banner_ui.open_ui("http://x/y")
    assert "shell-runner-banner: xdg-open failed" in capsys.readouterr().err
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pixi run -e dev pytest tests/unit/test_banner_ui.py -q`
Expected: collection error `ImportError: cannot import name 'banner_ui' from 'shell_runner'`.

- [ ] **Step 3: Write the implementation**

Create `src/shell_runner/banner_ui.py`:

```python
"""Desktop approval banner (GTK 3 + X11): the acting counterpart of the read-only tray.

The pure layer (flags, strut helpers, open_ui) needs no gi. This module is the
second gi consumer next to tray.py and, like it, imports gi only inside functions,
so importing it never needs gi. Every decision goes through shell_runner.banner.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
from typing import Any

from shell_runner import banner
from shell_runner.notifier import (
    DEFAULT_INTERVAL_S,
    DEFAULT_PENDING_URL,
    DEFAULT_UI_URL,
    _http_url,
    _positive_interval,
    open_detached,
)

ROW_H = 30
BANNER_H = banner.MAX_ROWS * ROW_H
XA_CARDINAL = 6
PROP_MODE_REPLACE = 0
STRUT_PROPERTY = b"_NET_WM_STRUT_PARTIAL"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="shell-runner-banner",
        description="Desktop banner to act on pending shell-runner approval prompts.",
    )
    parser.add_argument("--url", type=_http_url, default=DEFAULT_PENDING_URL, help="/pending URL")
    parser.add_argument(
        "--ui-url", type=_http_url, default=DEFAULT_UI_URL, help="opened by '+N more'"
    )
    parser.add_argument(
        "--interval", type=_positive_interval, default=DEFAULT_INTERVAL_S, help="poll seconds"
    )
    return parser.parse_args(argv)


def strut_partial(x: int, width: int, height: int) -> tuple[int, ...]:
    """The 12 cardinals of _NET_WM_STRUT_PARTIAL for a top-edge strip of `height` px.

    Order: left, right, top, bottom, left_start_y, left_end_y, right_start_y,
    right_end_y, top_start_x, top_end_x, bottom_start_x, bottom_end_x.
    """
    return (0, 0, height, 0, 0, 0, 0, 0, x, x + width - 1, 0, 0)


def _libx11() -> Any:
    lib = ctypes.CDLL(ctypes.util.find_library("X11") or "libX11.so.6")
    lib.XOpenDisplay.argtypes = [ctypes.c_char_p]
    lib.XOpenDisplay.restype = ctypes.c_void_p
    lib.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
    lib.XInternAtom.restype = ctypes.c_ulong
    lib.XChangeProperty.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    lib.XChangeProperty.restype = ctypes.c_int
    lib.XDeleteProperty.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
    lib.XDeleteProperty.restype = ctypes.c_int
    lib.XFlush.argtypes = [ctypes.c_void_p]
    lib.XCloseDisplay.argtypes = [ctypes.c_void_p]
    return lib


def _write_strut(xid: int, values: tuple[int, ...] | None) -> bool:
    """Set (`values`) or delete (None) the strut property of window `xid`.

    Uses a short-lived X connection of its own; the property outlives it because
    the window belongs to the GTK connection. Returns False if X is unreachable.
    """
    try:
        lib = _libx11()
    except OSError as exc:
        banner.log(f"libX11 unavailable, no strut: {exc}")
        return False
    display = lib.XOpenDisplay(None)
    if not display:
        banner.log("cannot open X display, no strut")
        return False
    try:
        atom = lib.XInternAtom(display, STRUT_PROPERTY, 0)
        if values is None:
            lib.XDeleteProperty(display, xid, atom)
        else:
            data = (ctypes.c_long * len(values))(*values)
            lib.XChangeProperty(
                display, xid, atom, XA_CARDINAL, 32, PROP_MODE_REPLACE, data, len(values)
            )
        lib.XFlush(display)
    finally:
        lib.XCloseDisplay(display)
    return True


def set_strut(xid: int, values: tuple[int, ...]) -> bool:
    return _write_strut(xid, values)


def clear_strut(xid: int) -> bool:
    return _write_strut(xid, None)


def open_ui(ui_url: str) -> None:
    """Open the Pending Prompts page; argv list, no shell. Failures are logged."""
    try:
        open_detached(["xdg-open", ui_url])
    except OSError as exc:
        banner.log(f"xdg-open failed: {exc}")
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pixi run -e dev pytest tests/unit/test_banner_ui.py -q`
Expected: all pass.

- [ ] **Step 5: Quality gate and commit**

Run the per-task quality gate with files `src/shell_runner/banner_ui.py tests/unit/test_banner_ui.py`.

```bash
git add src/shell_runner/banner_ui.py tests/unit/test_banner_ui.py
git commit -m "feat(banner): banner_ui flags, ctypes strut helpers and open_ui"
```

---

### Task 9: banner_ui.py window, worker, `main()`, and the GUI guard test file

**Files:**
- Modify: `src/shell_runner/banner_ui.py`
- Modify: `tests/unit/test_banner_ui.py`
- Create: `tests/unit/test_desktop_gui_guard.py`
- Create (scratchpad, not committed): `.../scratchpad/fake_server.py`

- [ ] **Step 1: Write the failing tests**

Create `tests/unit/test_desktop_gui_guard.py`:

```python
"""Guards over the desktop GUI modules (notifier, tray, banner_ui) and banner.py.

The tray and notifier stay read-only; the banner may act, but only through
banner.py, the one module that holds the approve call. banner_ui.py is a gi
consumer and imports gi only inside functions, like tray.py.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from shell_runner import banner

SRC = Path(banner.__file__).resolve().parent
GUI_MODULES = ("notifier.py", "tray.py", "banner_ui.py")


@pytest.mark.parametrize("name", GUI_MODULES)
def test_gui_module_never_calls_the_approve_endpoint(name: str) -> None:
    source = (SRC / name).read_text()
    assert "approve_pending" not in source
    assert "/approve" not in source
    assert "shell=True" not in source


def test_banner_is_the_module_that_holds_the_approve_call() -> None:
    source = (SRC / "banner.py").read_text()
    assert "approve_pending" in source
    assert "shell=True" not in source


def _imports_gi(node: ast.AST) -> bool:
    if isinstance(node, ast.Import):
        return any(alias.name.split(".")[0] == "gi" for alias in node.names)
    if isinstance(node, ast.ImportFrom):
        return (node.module or "").split(".")[0] == "gi"
    return False


def test_banner_ui_imports_gi_only_inside_functions() -> None:
    tree = ast.parse((SRC / "banner_ui.py").read_text())
    in_functions = {
        id(child)
        for fn in ast.walk(tree)
        if isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef)
        for child in ast.walk(fn)
    }
    gi_imports = [node for node in ast.walk(tree) if _imports_gi(node)]
    assert gi_imports, "main() must import gi"
    assert all(id(node) in in_functions for node in gi_imports)
```

In `tests/unit/test_banner_ui.py` replace the import block with:

```python
from __future__ import annotations

import ctypes
import sys
import types
from typing import Any
from unittest.mock import MagicMock

import pytest

from shell_runner import banner_ui, notifier
```

and append:

```python
# --- main() exit codes with fake/missing gi ----------------------------------------------


def test_main_returns_2_without_gi(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setitem(sys.modules, "gi", None)  # makes `import gi` raise ImportError
    assert banner_ui.main([]) == 2
    err = capsys.readouterr().err
    assert err.startswith("shell-runner-banner: ")
    assert "python3-gi" in err
    assert "gir1.2-gtk-3.0" in err
    assert err.count("\n") == 1


def _install_fake_gi(
    monkeypatch: pytest.MonkeyPatch, *, display: bool = True, typelib: bool = True
) -> MagicMock:
    def require_version(name: str, version: str) -> None:
        if not typelib:
            raise ValueError(f"Namespace {name} not available")

    gtk = MagicMock()
    gtk.init_check.return_value = (display, [])
    gi = types.ModuleType("gi")
    gi.require_version = require_version  # type: ignore[attr-defined]
    repository = types.ModuleType("gi.repository")
    for name, obj in {
        "GLib": MagicMock(),
        "Gtk": gtk,
        "Gdk": MagicMock(),
        "GdkX11": MagicMock(),
        "Pango": MagicMock(),
    }.items():
        setattr(repository, name, obj)
    gi.repository = repository  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "gi", gi)
    monkeypatch.setitem(sys.modules, "gi.repository", repository)
    return gtk


def test_main_returns_2_when_a_typelib_is_missing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _install_fake_gi(monkeypatch, typelib=False)
    assert banner_ui.main([]) == 2
    assert "gir1.2-gtk-3.0" in capsys.readouterr().err


def test_main_returns_3_without_a_display(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _install_fake_gi(monkeypatch, display=False)
    assert banner_ui.main([]) == 3
    assert "no display" in capsys.readouterr().err


def test_main_runs_the_banner_with_the_parsed_args(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_gi(monkeypatch)
    seen: dict[str, Any] = {}

    class StubBanner:
        def __init__(self, glib: Any, gtk: Any, gdk: Any, pango: Any, args: Any) -> None:
            seen["args"] = args

        def run(self) -> int:
            return 0

    monkeypatch.setattr(banner_ui, "_Banner", StubBanner)
    assert banner_ui.main(["--interval", "9"]) == 0
    assert seen["args"].interval == 9.0
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pixi run -e dev pytest tests/unit/test_banner_ui.py tests/unit/test_desktop_gui_guard.py -q`
Expected: `test_main_*` FAIL with `AttributeError: module 'shell_runner.banner_ui' has no attribute 'main'`; `test_banner_ui_imports_gi_only_inside_functions` FAILS with `main() must import gi`; the approve-string guards for the three modules already pass.

- [ ] **Step 3: Write the implementation**

In `src/shell_runner/banner_ui.py` replace the import block (from `import argparse` through the closing `)` of the notifier import) with:

```python
import argparse
import ctypes
import ctypes.util
import signal
import threading
from typing import Any

from shell_runner import banner
from shell_runner.notifier import (
    DEFAULT_INTERVAL_S,
    DEFAULT_PENDING_URL,
    DEFAULT_UI_URL,
    Notifier,
    Snapshot,
    _http_url,
    _positive_interval,
    http_fetch,
    open_detached,
    run_loop,
)
```

Append to the end of the file:

```python


# --- GTK 3 / X11 layer ----------------------------------------------------------------
# A thin shim over banner.SlotTracker and banner.approve. CI (no gi) covers it only
# through main()'s exit codes with fake gi and the AST guards; real GTK behaviour is
# covered by the manual desktop checklist. Every GLib.idle_add / timeout callback
# takes positional arguments and returns False.


class _Banner:
    """Owns the dock window, the GLib loop and the poll worker."""

    def __init__(self, glib: Any, gtk: Any, gdk: Any, pango: Any, args: argparse.Namespace) -> None:
        self.glib = glib
        self.gtk = gtk
        self.gdk = gdk
        self.pango = pango
        self.args = args
        self.post_url = banner.approve_url(args.url)
        self.stop = threading.Event()
        self.code = 0
        # Main-thread-only state.
        self.tracker = banner.SlotTracker()
        self.snapshot: Snapshot | None = None  # last poll, re-fed to the tracker on ghost expiry
        self.view: banner.BannerView | None = None
        self.shown = False
        self.xid = 0
        self.strut_height = 0  # allocated window height the strut currently reserves
        self.geo = (0, 0, 0)  # x, width, y of the monitor the banner is shown on
        self.busy: set[str] = set()  # prompt ids with an approve call in flight
        self.dialog_timer: int | None = None  # GLib source id of the "resolved elsewhere" close timer
        self.notes: dict[str, tuple[str, bool]] = {}  # prompt id -> (text, is_error)
        self.slots: list[Any] = []
        self.dialog: Any = None
        self.dialog_id = ""
        self.dialog_confirm: Any = None
        self.dialog_note: Any = None
        self.loop = glib.MainLoop()
        self._build_window()

    def _build_window(self) -> None:
        gtk, gdk = self.gtk, self.gdk
        css = gtk.CssProvider()
        css.load_from_data(b".banner-error { color: #c00000; }")
        gtk.StyleContext.add_provider_for_screen(
            gdk.Screen.get_default(), css, gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )
        window = gtk.Window(type=gtk.WindowType.TOPLEVEL)
        window.set_title("shell-runner approvals")
        window.set_type_hint(gdk.WindowTypeHint.DOCK)
        window.set_decorated(False)
        window.set_keep_above(True)
        window.stick()
        window.connect("size-allocate", self._on_allocate)
        box = gtk.Box(orientation=gtk.Orientation.VERTICAL, spacing=0)
        window.add(box)
        self.window = window
        self.box = box

    def run(self) -> int:
        for signum in (signal.SIGTERM, signal.SIGINT):
            self.glib.unix_signal_add(self.glib.PRIORITY_DEFAULT, signum, self._on_signal)
        worker = threading.Thread(target=self._work, daemon=True)
        worker.start()
        self.loop.run()
        self.stop.set()
        worker.join(timeout=self.args.interval + 6)
        if self.shown:
            clear_strut(self.xid)
        return self.code

    # Worker thread: http_fetch can block for about 5 s, so it never runs on GTK.
    def _work(self) -> None:
        try:
            core = Notifier(
                fetch=lambda: http_fetch(self.args.url),
                on_update=self._post,
                interval_s=self.args.interval,
            )
            run_loop(core, self.stop, self.args.interval)
        except Exception as exc:  # any worker crash ends the process with exit 1
            banner.log(f"worker crashed: {exc!r}")
            self.glib.idle_add(self._quit, 1)

    def _post(self, snapshot: Snapshot) -> None:
        self.glib.idle_add(self._apply, snapshot)  # only the Snapshot crosses threads

    # GTK thread from here on.
    def _apply(self, snapshot: Snapshot) -> bool:
        self.snapshot = snapshot
        self.view = self.tracker.update(snapshot)
        self._render()
        return False

    def _render(self) -> None:
        view = self.view
        if view is None:
            return
        if view.visible and not self.shown:
            self._show()
        elif not view.visible and self.shown:
            self._hide()

    def _show(self) -> None:
        display = self.gdk.Display.get_default()
        monitor = display.get_primary_monitor() or display.get_monitor(0)
        geo = monitor.get_geometry()
        self.geo = (geo.x, geo.width, geo.y)
        self.strut_height = 0
        self.window.set_size_request(geo.width, BANNER_H)  # fixed 3-row layout, a minimum
        self.window.resize(geo.width, BANNER_H)
        self.window.move(geo.x, geo.y)
        self.window.show_all()
        self.xid = self.window.get_window().get_xid()
        self.shown = True
        # The strut follows the ALLOCATED height (buttons may make rows taller than ROW_H);
        # _on_allocate corrects it whenever the size settles or changes.
        self._apply_strut(self.window.get_allocated_height())

    def _apply_strut(self, height: int) -> None:
        if not self.shown or not self.xid or height < ROW_H or height == self.strut_height:
            return
        x, width, y = self.geo
        self.strut_height = height
        set_strut(self.xid, strut_partial(x, width, y + height))

    def _on_allocate(self, _window: Any, allocation: Any) -> None:
        self._apply_strut(allocation.height)

    def _hide(self) -> None:
        clear_strut(self.xid)
        self.window.hide()
        self.shown = False
        self.strut_height = 0

    def _on_signal(self) -> bool:
        self.stop.set()
        self.loop.quit()
        return bool(self.glib.SOURCE_REMOVE)

    def _quit(self, code: int) -> bool:
        self.code = code
        self.loop.quit()
        return False


def main(argv: list[str] | None = None) -> int:
    """Exit codes: 2 = gi/typelib missing or bad flags, 3 = no display, 1 = worker crash."""
    try:
        import gi

        gi.require_version("Gtk", "3.0")
        gi.require_version("Gdk", "3.0")
        gi.require_version("GdkX11", "3.0")
        gi.require_version("Pango", "1.0")
        from gi.repository import Gdk, GdkX11, GLib, Gtk, Pango  # noqa: F401  (GdkX11 gives windows get_xid)
    except (ImportError, ValueError) as exc:
        banner.log(
            "python3-gi or the GTK 3 typelibs are missing; install them with "
            f"`sudo apt install python3-gi gir1.2-gtk-3.0` ({exc})"
        )
        return 2
    args = parse_args(argv)
    if not Gtk.init_check()[0]:  # PyGObject GTK3: init_check() returns (ok, argv)
        banner.log("no display available; cannot show the banner")
        return 3
    return _Banner(GLib, Gtk, Gdk, Pango, args).run()


if __name__ == "__main__":
    raise SystemExit(main())
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pixi run -e dev pytest tests/unit/test_banner_ui.py tests/unit/test_desktop_gui_guard.py tests/unit/test_tray.py tests/unit/test_notifier.py -q`
Expected: all pass (the tray and notifier suites unchanged and green).

- [ ] **Step 5: Write the manual-test fake server (scratchpad, not committed)**

Create `/tmp/claude-1000/-home-memento-ClaudeCode-Servers-shell-runner-worktrees-features/33741642-edf1-4a17-a199-60b90ddafd34/scratchpad/fake_server.py`:

```python
"""Fake shell-runner for the banner's manual desktop checks. Stdlib only; port 4199.

p1 plain, p2 very long command, p3 placeholder template (Templ./Glob. must be disabled),
p4 tier 4, p5 always 403, p6 always 400, p7 template decisions are downgraded.
Restart the script to reset the queue.
"""

import json
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NOW = datetime.now(UTC)
TEMPLATE_DECISIONS = {"approve_template", "approve_template_global"}


def make(i, cmd, template, tier=3, warning=None):
    return {
        "id": f"p{i}",
        "agent_id": "agent",
        "cwd": "/tmp",
        "raw_cmd": cmd,
        "normalized_template": template,
        "command_tier": tier,
        "created_at": (NOW + timedelta(seconds=i)).isoformat(),
        "expires_at": (NOW + timedelta(hours=1)).isoformat(),
        "approve_decision": None,
        "scope_warning": warning,
    }


PROMPTS = {
    p["id"]: p
    for p in (
        make(1, "ls -la", "ls -la"),
        make(2, "python3 -c '" + "x" * 240 + "'", "python3 -c <str>"),
        make(
            3,
            "cat /home/u/notes.txt",
            "cat <home_path>/notes.txt",
            warning="Template contains path placeholder(s) <home_path>: applies to ANY value",
        ),
        make(4, "git push origin main", "git push origin main", tier=4),
        make(5, "echo refuse-me", "echo refuse-me"),
        make(6, "echo error-me", "echo error-me"),
        make(7, "echo downgrade-me", "echo downgrade-me"),
    )
}


class Handler(BaseHTTPRequestHandler):
    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        request = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/pending":
            rows = list(PROMPTS.values())
            t4 = sum(1 for r in rows if r["command_tier"] == 4)
            return self._send(200, {"prompts": rows, "total": len(rows), "total_t4": t4})
        if self.path != "/approve_pending":
            return self._send(404, {"detail": "not found"})
        print("APPROVE", request, flush=True)
        pid, decision = request["prompt_id"], request["decision"]
        base = {"approve_token": None, "template_promoted": False, "catalog_entry_id": None}
        if pid not in PROMPTS:
            return self._send(200, {"applied": False, **base})
        if pid == "p5":
            return self._send(403, {"detail": "approver rejected"})
        if pid == "p6":
            return self._send(400, {"detail": "promotion tier check failed"})
        del PROMPTS[pid]
        template = decision in TEMPLATE_DECISIONS
        downgraded = template and pid == "p7"
        return self._send(
            200,
            {
                "applied": True,
                **base,
                "template_promoted": template and not downgraded,
                "scope_warning": "template has <abs_path>" if downgraded else None,
            },
        )

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("127.0.0.1", 4199), Handler).serve_forever()
```

- [ ] **Step 6: Smoke-run the window skeleton (manual)**

Terminal A: `/usr/bin/python3 /tmp/claude-1000/-home-memento-ClaudeCode-Servers-shell-runner-worktrees-features/33741642-edf1-4a17-a199-60b90ddafd34/scratchpad/fake_server.py`
Terminal B (from the worktree): `DISPLAY=:0 PYTHONPATH=src /usr/bin/python3 -m shell_runner.banner_ui --url http://127.0.0.1:4199/pending`
Expected: within about 3 s an EMPTY dock strip appears at the top edge and maximized windows sit below it (rows are drawn in Task 10). Stop terminal A: the strip stays (it only reacts to rows). Ctrl+C terminal B: the strip disappears and the strut is released. If it never appears, check stderr for `shell-runner-banner:` lines.

- [ ] **Step 7: Quality gate and commit**

Run the per-task quality gate with files `src/shell_runner/banner_ui.py tests/unit/test_banner_ui.py tests/unit/test_desktop_gui_guard.py`. If `ruff` reorders the `from gi.repository import ...` line, accept it.

```bash
git add src/shell_runner/banner_ui.py tests/unit/test_banner_ui.py tests/unit/test_desktop_gui_guard.py
git commit -m "feat(banner): dock window, worker, main() and GUI guard tests"
```

---

### Task 10: banner_ui.py rows - slots, buttons, `+N more`, hover pan, hide when empty, unreachable

**Files:**
- Modify: `src/shell_runner/banner_ui.py`

No new unit tests: this is the CI-uncovered GTK layer. Existing tests (`test_banner_ui.py`, `test_desktop_gui_guard.py`) must stay green; behaviour is verified with the fake server.

- [ ] **Step 1: Add the imports and constants**

In `src/shell_runner/banner_ui.py` replace

```python
import signal
import threading
from typing import Any
```

with

```python
import signal
import threading
from dataclasses import dataclass
from typing import Any
```

and replace

```python
STRUT_PROPERTY = b"_NET_WM_STRUT_PARTIAL"
```

with

```python
STRUT_PROPERTY = b"_NET_WM_STRUT_PARTIAL"
ACTIONS = (
    (banner.APPROVE_ONCE, "Once"),
    (banner.DENY, "Deny"),
    (banner.APPROVE_TEMPLATE, "Templ."),
    (banner.APPROVE_GLOBAL, "Glob."),
)
BUTTON_LABELS = dict(ACTIONS)
PAN_STEP_PX = 3
PAN_INTERVAL_MS = 40
```

- [ ] **Step 2: Add the `_Slot` dataclass**

Insert directly above `class _Banner:`:

```python
@dataclass
class _Slot:
    """The widgets of one banner line."""

    box: Any
    content: Any
    events: Any
    scroller: Any
    tier: Any
    command: Any
    note: Any
    buttons: dict[str, Any]
    more: Any  # only the last slot has the "+N more" / unreachable button
    pan_timer: int | None = None


```

- [ ] **Step 3: Build the slots in `_build_window`**

Replace

```python
        self.window = window
        self.box = box
```

with

```python
        for index in range(banner.MAX_ROWS):
            slot = self._build_slot(index)
            self.slots.append(slot)
            box.pack_start(slot.box, False, False, 0)
        self.window = window
        self.box = box
```

- [ ] **Step 4: Add the slot builder, pan handlers and `+N more` handler**

Insert directly after `_build_window` (before `def run`):

```python
    def _build_slot(self, index: int) -> _Slot:
        gtk = self.gtk
        box = gtk.Box(orientation=gtk.Orientation.HORIZONTAL, spacing=6)
        box.set_size_request(-1, ROW_H)
        content = gtk.Box(orientation=gtk.Orientation.HORIZONTAL, spacing=6)
        tier = gtk.Label(label="")
        command = gtk.Label(label="", xalign=0.0)
        scroller = gtk.ScrolledWindow()
        scroller.set_policy(gtk.PolicyType.EXTERNAL, gtk.PolicyType.NEVER)  # clipped, no bar
        scroller.add(command)
        events = gtk.EventBox()
        events.add_events(
            self.gdk.EventMask.ENTER_NOTIFY_MASK | self.gdk.EventMask.LEAVE_NOTIFY_MASK
        )
        events.add(scroller)
        note = gtk.Label(label="")
        content.pack_start(tier, False, False, 6)
        content.pack_start(events, True, True, 0)
        content.pack_start(note, False, False, 0)
        buttons: dict[str, Any] = {}
        for decision, label in ACTIONS:
            button = gtk.Button(label=label)
            content.pack_start(button, False, False, 0)
            buttons[decision] = button
        more = None
        if index == banner.MAX_ROWS - 1:
            more = gtk.Button(label="")
            more.set_relief(gtk.ReliefStyle.NONE)
            more.connect("clicked", self._on_more)
            box.pack_end(more, False, False, 6)
        box.pack_start(content, True, True, 0)
        slot = _Slot(box, content, events, scroller, tier, command, note, buttons, more)
        events.connect("enter-notify-event", self._pan_start, slot)
        events.connect("leave-notify-event", self._pan_stop, slot)
        return slot

    # Hover pans a clipped long command; the tooltip and the confirm dialog show it in full.
    def _pan_start(self, _widget: Any, _event: Any, slot: _Slot) -> bool:
        if slot.pan_timer is None:
            slot.pan_timer = self.glib.timeout_add(PAN_INTERVAL_MS, self._pan_step, slot)
        return False

    def _pan_step(self, slot: _Slot) -> bool:
        adjustment = slot.scroller.get_hadjustment()
        limit = adjustment.get_upper() - adjustment.get_page_size()
        value = min(adjustment.get_value() + PAN_STEP_PX, limit)
        adjustment.set_value(value)
        if value >= limit:
            slot.pan_timer = None  # the source removes itself by returning False
            return False
        return True

    def _pan_stop(self, _widget: Any, _event: Any, slot: _Slot) -> bool:
        if slot.pan_timer is not None:
            self.glib.source_remove(slot.pan_timer)
            slot.pan_timer = None
        slot.scroller.get_hadjustment().set_value(0)
        return False

    def _on_more(self, _button: Any) -> None:
        open_ui(self.args.ui_url)
```

- [ ] **Step 5: Replace `_render` and add the slot renderers**

Replace the whole `_render` method (the version that only shows/hides) with:

```python
    def _render(self) -> None:
        view = self.view
        if view is None:
            return
        ids = {row.id for row in view.slots if row is not None}
        self.notes = {key: note for key, note in self.notes.items() if key in ids}
        if view.visible and not self.shown:
            self._show()
        elif not view.visible and self.shown:
            self._hide()
        if not view.visible:
            return
        for slot, row in zip(self.slots, view.slots, strict=True):
            self._render_slot(slot, row, view)
        self._render_more(view)

    def _render_slot(
        self, slot: _Slot, row: banner.BannerRow | None, view: banner.BannerView
    ) -> None:
        slot.content.set_visible(row is not None)  # a blank slot keeps its height
        if row is None:
            return
        busy = row.id in self.busy
        locked = view.unreachable or busy or row.id in view.ghosts  # ghosts only show a note
        slot.tier.set_text(row.tier)
        slot.command.set_text(row.command)
        slot.events.set_tooltip_text(row.command)
        text, is_error = self.notes.get(row.id, ("", False))
        slot.note.set_text(text)
        context = slot.note.get_style_context()
        if is_error:
            context.add_class("banner-error")
        else:
            context.remove_class("banner-error")
        for decision, button in slot.buttons.items():
            blocked = decision in banner.TEMPLATE_DECISIONS and not row.can_reuse
            button.set_sensitive(not locked and not blocked)
            button.set_label("…" if busy else BUTTON_LABELS[decision])
            button.set_tooltip_text(row.reuse_block_reason if blocked else None)
        slot.box.set_opacity(0.5 if view.unreachable else 1.0)

    def _render_more(self, view: banner.BannerView) -> None:
        more = self.slots[-1].more
        label = view.more_label
        more.set_visible(label is not None)
        if label is not None:
            more.set_label(label)
            more.set_sensitive(not view.unreachable)
```

- [ ] **Step 6: Run the automated tests**

Run: `pixi run -e dev pytest tests/unit/test_banner_ui.py tests/unit/test_desktop_gui_guard.py -q`
Expected: all pass.

- [ ] **Step 7: Manual check against the fake server**

Restart the fake server (terminal A), then run (terminal B): `DISPLAY=:0 PYTHONPATH=src /usr/bin/python3 -m shell_runner.banner_ui --url http://127.0.0.1:4199/pending`
Expected: three rows p1, p2, p3 (oldest first) with `T3 T3 T3`, clipped commands, buttons `Once Deny Templ. Glob.`; `+4 more` at the right end of the third row; on p3 the Templ. and Glob. buttons are greyed and hovering shows the placeholder explanation; hovering row 2 pans the long command and the tooltip shows it in full; clicking `+4 more` opens `http://127.0.0.1:8511/Pending_Prompts` in the browser. Stop the fake server (terminal A): within about 3 to 60 s the rows grey out, all buttons disable and the `+4 more` button reads `shell-runner unreachable — retrying`; restart the server: rows re-enable. (Clicking buttons does nothing yet; Task 11 wires them.) If hover-panning does not move the text, note it for Task 14; the tooltip fallback still satisfies the spec.

- [ ] **Step 8: Quality gate and commit**

Run the per-task quality gate with file `src/shell_runner/banner_ui.py`.

```bash
git add src/shell_runner/banner_ui.py
git commit -m "feat(banner): banner rows with +N more, gating tooltips and unreachable state"
```

---

### Task 11: banner_ui.py actions - Once/Deny, confirm dialog, outcomes, resolved-elsewhere

**Files:**
- Modify: `src/shell_runner/banner_ui.py`

- [ ] **Step 1: Connect the action buttons**

In `_build_slot` replace

```python
        for decision, label in ACTIONS:
            button = gtk.Button(label=label)
            content.pack_start(button, False, False, 0)
            buttons[decision] = button
```

with

```python
        for decision, label in ACTIONS:
            button = gtk.Button(label=label)
            button.connect("clicked", self._on_clicked, index, decision)
            content.pack_start(button, False, False, 0)
            buttons[decision] = button
```

- [ ] **Step 2: Add the action, send, outcome and dialog methods**

Insert directly after `_on_more`:

```python
    # --- actions ------------------------------------------------------------------------

    def _row_at(self, index: int) -> banner.BannerRow | None:
        """The row in slot `index` if it can be acted on right now."""
        view = self.view
        if view is None or view.unreachable:
            return None
        row = view.slots[index]
        if row is None or row.id in self.busy or row.id in view.ghosts:
            return None
        return row

    def _on_clicked(self, _button: Any, index: int, decision: str) -> None:
        row = self._row_at(index)
        if row is None:
            return
        if decision in banner.TEMPLATE_DECISIONS:
            if row.can_reuse:
                self._open_dialog(row, decision)
            return
        self._start(row.id, decision)

    def _start(self, prompt_id: str, decision: str) -> None:
        self.busy.add(prompt_id)
        self.notes.pop(prompt_id, None)
        self._render()
        threading.Thread(target=self._send, args=(prompt_id, decision), daemon=True).start()

    # Worker thread: the approve call can block for up to 5 s, so it never runs on GTK.
    def _send(self, prompt_id: str, decision: str) -> None:
        try:
            result = banner.approve(self.post_url, prompt_id, decision)
        except Exception as exc:  # never leave a row stuck on "…"
            banner.log(f"approve call crashed: {exc!r}")
            result = banner.ApproveResult(banner.Outcome.ERROR)
        self.glib.idle_add(self._done, prompt_id, result)

    def _done(self, prompt_id: str, result: banner.ApproveResult) -> bool:
        self.busy.discard(prompt_id)
        outcome = result.outcome
        is_error = outcome in (banner.Outcome.REFUSED, banner.Outcome.ERROR)
        self.notes[prompt_id] = (banner.result_note(result), is_error)
        if not is_error and self.snapshot is not None:
            # A decided row becomes a ghost: it keeps its slot and shows its note (even
            # after /pending drops the prompt) for NOTE_SECONDS, with its buttons off.
            self.tracker.settle(prompt_id)
            self.view = self.tracker.update(self.snapshot)
            self.glib.timeout_add(int(banner.NOTE_SECONDS * 1000) + 100, self._expire)
        self._render()
        return False

    def _expire(self) -> bool:
        """Re-feed the last poll so the tracker drops ghosts whose note time is over."""
        if self.snapshot is not None:
            self.view = self.tracker.update(self.snapshot)
            self._render()
        return False

    # --- confirm dialog for the reusable grants -------------------------------------------

    def _open_dialog(self, row: banner.BannerRow, decision: str) -> None:
        if self.dialog is not None:
            return
        self._cancel_dialog_timer()  # never inherit a timer from an earlier dialog
        gtk = self.gtk
        dialog = gtk.Dialog(title="Confirm reusable approval", transient_for=self.window, modal=True)
        dialog.add_button("Cancel", gtk.ResponseType.CANCEL)
        confirm = dialog.add_button("Confirm", gtk.ResponseType.OK)
        lines = [f"Command: {row.command}", f"Template: {row.template}", "→ T2"]
        if decision == banner.APPROVE_GLOBAL:
            lines.append("Applies in every project")
        area = dialog.get_content_area()
        for text in lines:
            label = gtk.Label(label=text, xalign=0.0)
            label.set_line_wrap(True)
            label.set_line_wrap_mode(self.pango.WrapMode.WORD_CHAR)
            label.set_max_width_chars(90)
            label.set_selectable(True)
            area.pack_start(label, False, False, 6)
        note = gtk.Label(label="", xalign=0.0)
        note.get_style_context().add_class("banner-error")
        area.pack_start(note, False, False, 6)
        dialog.connect("response", self._on_response, row.id, decision)
        self.dialog, self.dialog_id = dialog, row.id
        self.dialog_confirm, self.dialog_note = confirm, note
        dialog.show_all()

    def _on_response(self, dialog: Any, response: Any, prompt_id: str, decision: str) -> None:
        confirmed = response == self.gtk.ResponseType.OK
        self._cancel_dialog_timer()
        dialog.destroy()
        self.dialog = None
        self.dialog_id = ""
        self.dialog_confirm = self.dialog_note = None
        view = self.view
        if confirmed and view is not None and not view.unreachable:
            if prompt_id in self.busy or prompt_id in view.ghosts:
                return
            if any(row is not None and row.id == prompt_id for row in view.slots):
                self._start(prompt_id, decision)

    def _sync_dialog(self, ids: set[str], view: banner.BannerView) -> None:
        """Called on every render: close the dialog when its prompt resolved elsewhere."""
        if self.dialog is None:
            return
        if self.dialog_id not in ids:
            self.dialog_note.set_text("resolved elsewhere")
            self.dialog_confirm.set_sensitive(False)
            if self.dialog_timer is None:  # schedule the close once, however many polls pass
                self.dialog_timer = self.glib.timeout_add(
                    RESOLVED_CLOSE_MS, self._close_dialog, self.dialog
                )
            return
        self.dialog_confirm.set_sensitive(not view.unreachable)
        self.dialog_note.set_text(banner.UNREACHABLE_NOTE if view.unreachable else "")

    def _cancel_dialog_timer(self) -> None:
        if self.dialog_timer is not None:
            self.glib.source_remove(self.dialog_timer)
            self.dialog_timer = None

    def _close_dialog(self, dialog: Any) -> bool:
        """Timer callback bound to ONE dialog: a stale timer can never close a newer one."""
        if dialog is not None and self.dialog is dialog:
            self.dialog_timer = None  # this source ends by returning False below
            dialog.response(self.gtk.ResponseType.CANCEL)
        return False
```

- [ ] **Step 3: Call `_sync_dialog` from `_render` and add the constants**

In `_render` replace

```python
        if view.visible and not self.shown:
            self._show()
        elif not view.visible and self.shown:
            self._hide()
        if not view.visible:
            return
```

with

```python
        self._sync_dialog(ids, view)
        if view.visible and not self.shown:
            self._show()
        elif not view.visible and self.shown:
            self._hide()
        if not view.visible:
            return
```

and replace

```python
PAN_INTERVAL_MS = 40
```

with

```python
PAN_INTERVAL_MS = 40
RESOLVED_CLOSE_MS = 1500  # how long "resolved elsewhere" shows before the dialog closes
```

- [ ] **Step 4: Run the automated tests**

Run: `pixi run -e dev pytest tests/unit/test_banner_ui.py tests/unit/test_desktop_gui_guard.py tests/unit/test_banner.py -q`
Expected: all pass. In particular `test_gui_module_never_calls_the_approve_endpoint[banner_ui.py]` still passes (the module calls `banner.approve(...)`, never the endpoint path).

- [ ] **Step 5: Manual check against the fake server (watch terminal A for `APPROVE {...}` lines)**

Restart the fake server and the banner. Expected:
- `Once` on p1: buttons show `…`, then `✓` with all four buttons disabled. The row stays in its slot showing `✓` for about 5 s even though the next poll (3 s) no longer lists p1; no other prompt takes that slot meanwhile; after about 5 s the slot frees and p4 fills it (the other rows never move). The `APPROVE` line shows `approve_once`, `reason` `banner:once`, `approver_agent_id` `primary`, and no `promote_to_tier`.
- `Deny` on any row: same, with `banner:deny`.
- `Templ.` on p2: a dialog (transient for the banner) shows the full command, `Template: ...`, `→ T2`; Cancel sends nothing; Confirm sends `approve_template` with `promote_to_tier: 2` and `banner:template`. `Glob.` on another row shows the extra line `Applies in every project` and sends `approve_template_global`.
- p7 `Templ.` then Confirm: the row stays in its slot showing `approved once (template not saved: template has <abs_path>)` for about 5 s (through at least one poll that no longer lists it), then the slot frees. An unknown/already-closed prompt shows `gone` the same way.
- p5 any button: red `approver rejected`, buttons re-enabled. p6: red `promotion tier check failed`.
- Open a Templ. dialog on a row, then restart the fake server (the prompt vanishes): the dialog shows `resolved elsewhere`, Confirm is disabled and it closes after about 1.5 s. Open a dialog and stop the server instead: Confirm disables with `shell-runner unreachable`; Cancel still works; Confirm re-enables when the server returns.

- [ ] **Step 6: Quality gate and commit**

Run the per-task quality gate with file `src/shell_runner/banner_ui.py`.

```bash
git add src/shell_runner/banner_ui.py
git commit -m "feat(banner): Once/Deny actions, confirm dialog and outcome notes"
```

---

### Task 12: systemd unit example and its static test

**Files:**
- Create: `scripts/shell-runner-banner.service.example`
- Create: `tests/unit/test_banner_service_unit.py`

- [ ] **Step 1: Write the failing tests**

Create `tests/unit/test_banner_service_unit.py`:

```python
"""Static checks of the banner's systemd user unit example."""

from __future__ import annotations

import configparser
from pathlib import Path

import pytest

UNIT_FILE = Path(__file__).resolve().parents[2] / "scripts" / "shell-runner-banner.service.example"


def _unit() -> configparser.ConfigParser:
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str  # type: ignore[assignment,method-assign]  # keep CamelCase keys
    parser.read_string(UNIT_FILE.read_text())
    return parser


def test_execstart_runs_the_banner_with_system_python() -> None:
    assert _unit()["Service"]["ExecStart"] == "/usr/bin/python3 -m shell_runner.banner_ui"


@pytest.mark.parametrize("word", ["notify-send", "pixi"])
def test_no_notify_send_or_pixi_wording_anywhere(word: str) -> None:
    assert word not in UNIT_FILE.read_text().lower()


def test_description() -> None:
    assert (
        _unit()["Unit"]["Description"]
        == "shell-runner desktop approval banner for pending approval prompts"
    )


def test_start_limits_are_in_the_unit_section() -> None:
    unit = _unit()
    assert unit["Unit"]["StartLimitIntervalSec"] == "300"
    assert unit["Unit"]["StartLimitBurst"] == "10"
    assert "StartLimitIntervalSec" not in unit["Service"]
    assert "StartLimitBurst" not in unit["Service"]


def test_restart_policy_is_in_the_service_section() -> None:
    service = _unit()["Service"]
    assert service["Restart"] == "on-failure"
    assert service["RestartSec"] == "10"
    assert service["RestartPreventExitStatus"] == "2"


def test_bound_to_the_graphical_session() -> None:
    unit = _unit()
    assert unit["Unit"]["PartOf"] == "graphical-session.target"
    assert unit["Unit"]["After"] == "graphical-session.target"
    assert unit["Install"]["WantedBy"] == "graphical-session.target"


def test_paths_are_absolute_with_percent_h() -> None:
    service = _unit()["Service"]
    assert service["WorkingDirectory"] == "%h/ClaudeCode/Servers/shell-runner/development"
    assert service["Environment"] == "PYTHONPATH=%h/ClaudeCode/Servers/shell-runner/development/src"


def test_install_note_and_troubleshooting_are_documented() -> None:
    text = UNIT_FILE.read_text()
    assert "sudo apt install python3-gi gir1.2-gtk-3.0" in text
    assert "X11" in text
    assert "xdg-open" in text
    assert "can approve" in text
    assert "systemctl --user is-active graphical-session.target" in text
    assert "WantedBy=default.target" in text
    assert "import-environment DISPLAY" in text
    assert "StartLimitIntervalSec=0" in text
    assert "journalctl --user -u shell-runner-banner -f" in text
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pixi run -e dev pytest tests/unit/test_banner_service_unit.py -q`
Expected: FAIL with `FileNotFoundError: ... shell-runner-banner.service.example`.

- [ ] **Step 3: Write the unit file**

Create `scripts/shell-runner-banner.service.example`:

```ini
# shell-runner desktop approval banner: an always-visible strip at the top edge of the
# X11 desktop listing pending approval prompts with Once / Deny / Templ. / Glob. buttons.
# Unlike the tray (shell-runner-notify), this surface can approve: it is a separate
# process, crash-isolated from the tray, and the only desktop module that can approve.
# Self-asserted approver "primary" (issue #29); Templ./Glob. need a confirm dialog.
#
# Install note (Debian 12 / Cinnamon; runs with the system /usr/bin/python3):
#   sudo apt install python3-gi gir1.2-gtk-3.0
#   xdg-open must be installed too (Debian package xdg-utils); "+N more" uses it.
#   X11 session only (no Wayland); DISPLAY must be in the systemd user environment.
#
# Installation (systemd USER unit):
#   cp scripts/shell-runner-banner.service.example ~/.config/systemd/user/shell-runner-banner.service
#   # Edit paths as needed
#   systemctl --user daemon-reload
#   systemctl --user enable --now shell-runner-banner
#
# Add flags (--url, --ui-url, --interval) after the module name in ExecStart.
#
# Exit codes: 2 = python3-gi or a GTK typelib is missing, or a bad flag (never
# restarted: install the packages, then systemctl --user restart shell-runner-banner);
# 3 = no display yet (restarted); 1 = the poll worker crashed (restarted).
#
# After login, check that the session target is active:
#   systemctl --user is-active graphical-session.target
#
# If the banner does not appear and that prints "inactive" (some Debian 12
# Cinnamon 5.6 sessions never activate graphical-session.target), use this variant:
#   1. Change the [Install] line below to WantedBy=default.target, then run
#        systemctl --user daemon-reload
#        systemctl --user reenable shell-runner-banner
#   2. Export the desktop session variables to the user manager (e.g. from a
#      Cinnamon startup application):
#        systemctl --user import-environment DISPLAY XAUTHORITY DBUS_SESSION_BUS_ADDRESS
#        systemctl --user restart shell-runner-banner
# With the limits below the unit does NOT wait forever for a display: after about
# 100s of failed starts (exit 3) systemd gives up. To retry forever, add a drop-in:
#   systemctl --user edit shell-runner-banner
# and enter these two lines:
#   [Unit]
#   StartLimitIntervalSec=0
#
# Logs: journalctl --user -u shell-runner-banner -f

[Unit]
Description=shell-runner desktop approval banner for pending approval prompts
Documentation=https://github.com/Claire-s-Monster/shell-runner
PartOf=graphical-session.target
After=graphical-session.target
StartLimitIntervalSec=300
StartLimitBurst=10

[Service]
Type=simple
WorkingDirectory=%h/ClaudeCode/Servers/shell-runner/development
Environment=PYTHONPATH=%h/ClaudeCode/Servers/shell-runner/development/src
ExecStart=/usr/bin/python3 -m shell_runner.banner_ui
Restart=on-failure
RestartSec=10
RestartPreventExitStatus=2
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=graphical-session.target
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pixi run -e dev pytest tests/unit/test_banner_service_unit.py -q`
Expected: all pass (the comment lines containing `[Unit]` text start with `#`, so `configparser` treats them as comments exactly as in the tray unit).

- [ ] **Step 5: Quality gate and commit**

Run the per-task quality gate with file `tests/unit/test_banner_service_unit.py`.

```bash
git add scripts/shell-runner-banner.service.example tests/unit/test_banner_service_unit.py
git commit -m "feat(banner): systemd user unit example with static test"
```

---

### Task 13: Final quality task - ruff lint/format, types, full suite, scope check

**Files:**
- Modify (only if a tool reports something): any file created by Tasks 2-12

- [ ] **Step 1: Fix imports and formatting of every file this plan created**

```bash
pixi run -e dev ruff check --fix src/shell_runner/banner.py src/shell_runner/banner_ui.py tests/unit/test_banner.py tests/unit/test_banner_ui.py tests/unit/test_desktop_gui_guard.py tests/unit/test_banner_service_unit.py
pixi run -e dev ruff format src/shell_runner/banner.py src/shell_runner/banner_ui.py tests/unit/test_banner.py tests/unit/test_banner_ui.py tests/unit/test_desktop_gui_guard.py tests/unit/test_banner_service_unit.py
```

Expected: `All checks passed!` (or fixes listed) and `N files left unchanged` / reformatted.

- [ ] **Step 2: Repo-wide lint, format check and types**

```bash
pixi run -e dev lint
pixi run -e dev format-check
pixi run -e dev type-check
```

Expected: `All checks passed!`, `... files already formatted`, and `Success: no issues found` (fix real mypy findings in `banner.py` / `banner_ui.py`; do not add blanket ignores).

- [ ] **Step 3: Full unit suite**

Run: `pixi run -e dev pytest tests/unit -q`
Expected: ends with `passed`, no `failed`/`error` (skips such as the tray gi smoke test are fine). Confirm explicitly that `tests/unit/test_tray.py`, `tests/unit/test_notifier.py` and `tests/unit/test_tray_service_unit.py` pass unchanged.

- [ ] **Step 4: Scope check**

Run `git status` and `git diff --name-only development...HEAD` (via `mcp__git__execute_tool` `git_status` / `git_diff`). Expected changed paths are ONLY: `docs/superpowers/specs/2026-11-27-approval-banner-design.md`, `docs/superpowers/plans/2026-11-27-approval-banner.md`, `src/shell_runner/banner.py`, `src/shell_runner/banner_ui.py`, `scripts/shell-runner-banner.service.example`, `tests/unit/test_banner.py`, `tests/unit/test_banner_ui.py`, `tests/unit/test_desktop_gui_guard.py`, `tests/unit/test_banner_service_unit.py`. `pyproject.toml`, `pixi.lock`, `notifier.py`, `tray.py`, `test_tray.py`, `test_notifier.py` must NOT appear.

- [ ] **Step 5: Commit (only if Steps 1-2 changed files)**

```bash
git add src/shell_runner/banner.py src/shell_runner/banner_ui.py tests/unit/test_banner.py tests/unit/test_banner_ui.py tests/unit/test_desktop_gui_guard.py tests/unit/test_banner_service_unit.py
git commit -m "chore(banner): ruff and mypy cleanups"
```

If nothing changed, skip the commit.

---

### Task 14: Manual desktop checklist (MANUAL - run by the user on the real Cinnamon/X11 desktop)

**Files:** none. This task is explicitly manual: no automated step can verify a window manager. Do not mark it done on the strength of passing unit tests. Record the result (pass / fail per box) in the PR description.

Setup (real server or fake): for the fake queue start `/usr/bin/python3 <scratchpad>/fake_server.py` and run `DISPLAY=:0 PYTHONPATH=src /usr/bin/python3 -m shell_runner.banner_ui --url http://127.0.0.1:4199/pending` from the worktree. Then repeat the "service" boxes once with the real unit: copy `scripts/shell-runner-banner.service.example` to `~/.config/systemd/user/shell-runner-banner.service`, `systemctl --user daemon-reload`, `systemctl --user enable --now shell-runner-banner`, and watch `journalctl --user -u shell-runner-banner -f` (lines carry the `shell-runner-banner:` prefix; the unit points at `development/`, so the code must be merged there first, or edit the paths to this worktree for the test).

- [ ] **Placement:** the banner is a borderless strip pinned at the top edge, full monitor width, three rows tall, above all other windows, including after focus changes and when clicking the panel or desktop.
- [ ] **Strut honoured:** a maximized window sits entirely below the banner; `xprop -root _NET_WORKAREA` reflects the reserved height.
- [ ] **Reflow only on appear/hide:** with 1 or 2 pending prompts the unused slots stay blank and the strut height does not change; maximized windows reflow only when the banner appears or hides.
- [ ] **Hide when empty:** after the last prompt is acted on, the banner hides about 5 s later, once its ghost note has expired (not before); maximized windows then regain the full height, and the banner (and strut) return on the first new prompt.
- [ ] **Slot stability and order:** rows are oldest `created_at` first; a row keeps its slot while pending and the buttons never shift under the cursor when other rows come and go.
- [ ] **Once / Deny:** one click, buttons show `…`, then `✓` with buttons disabled; the row lingers in its slot for about 5 s (past at least one poll that no longer lists it), no new prompt takes that slot meanwhile (new prompts use other free slots or go to `+N more`), and only then does the slot free; the server records the decision with reason `banner:once` / `banner:deny`.
- [ ] **Confirm dialog:** Templ. and Glob. open a dialog transient for the banner showing the full command, the normalized template, `→ T2` and, for Glob., `Applies in every project`; Cancel sends nothing; Confirm sends the decision.
- [ ] **Gating:** a prompt whose template contains a path placeholder (fake p3) has Templ./Glob. disabled with an explanatory tooltip; Once and Deny still work.
- [ ] **Downgrade note:** a template approval the server downgrades shows `approved once (template not saved: <note>)` for about 5 s in the same slot, even after the prompt has left /pending; `gone` and `✓` linger the same way.
- [ ] **Strut equals the allocated height:** with the real rows and buttons, maximized windows do not overlap any part of the banner, and there is no large gap below it.
- [ ] **Errors:** a 403 shows the server's detail in red with buttons re-enabled; a 400 shows its detail in red; an already-resolved prompt shows `gone`.
- [ ] **Resolved elsewhere:** resolving a prompt in the Streamlit UI while its confirm dialog is open makes the next poll show `resolved elsewhere` and close the dialog.
- [ ] **Overflow:** with more than 3 prompts, `+N more` appears at the right end of the third row and opens the Pending_Prompts page; it is absent when N is 0.
- [ ] **Long commands:** a long command is clipped at the row width, hovering pans the text, the tooltip shows it in full, the dialog shows it in full.
- [ ] **Unreachable:** stopping the server greys the last-known rows, disables every action button and replaces `+N more` with `shell-runner unreachable — retrying`; the strut is unchanged; an open confirm dialog gets Confirm disabled with `shell-runner unreachable` (Cancel works); everything re-enables on the next good poll. If the banner was hidden (no rows), it stays hidden when the server goes down.
- [ ] **Service:** `systemctl --user restart shell-runner-banner` brings it back; `systemctl --user stop` removes the banner and the strut; it starts again at the next login.
- [ ] **Tray unaffected:** the tray icon and its menu keep working and stay read-only while the banner runs.
