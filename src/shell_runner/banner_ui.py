"""Desktop approval banner (GTK 3 + X11): the acting counterpart of the read-only tray.

The pure layer (flags, strut helpers, open_ui) needs no gi. This module is the
second gi consumer next to tray.py and, like it, imports gi only inside functions,
so importing it never needs gi. Every decision goes through shell_runner.banner.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import functools
import os
import signal
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from shell_runner import banner, banner_glow, decide_path, glow
from shell_runner.notifier import (
    DEFAULT_INTERVAL_S,
    DEFAULT_PENDING_URL,
    DEFAULT_UI_URL,
    Notifier,
    Snapshot,
    _http_url,
    _positive_interval,
    clean,
    http_fetch,
    open_detached,
    run_loop,
)

ROW_H = 30  # the window's minimum size request (one row); it grows per pending prompt
# Dark theme (Catppuccin Mocha); the one place to tweak colours.
BG = "#1e1e2e"
ROW_ALT_BG = "#24273a"
FG = "#cdd6f4"
SOURCE_FG = "#cba6f7"
COMMAND_FG = "#89b4fa"
TIER_FG = "#fab387"
BUTTON_BG = "#313244"
BUTTON_BORDER = "#45475a"
BUTTON_HOVER_BG = "#45475a"
ONCE_FG = "#a6e3a1"
DENY_FG = "#f38ba8"
REUSE_FG = "#f9e2af"
NOTE_FG = "#94e2d5"
ERROR_FG = "#f38ba8"
MORE_FG = "#89dceb"
MUTED_FG = "#6c7086"
BUTTON_CLASSES = {
    banner.APPROVE_ONCE: "banner-once",
    banner.DENY: "banner-deny",
    banner.APPROVE_TEMPLATE: "banner-templ",
    banner.APPROVE_GLOBAL: "banner-glob",
    banner.APPROVE_SCRIPT: "banner-script",
    banner.ROUTINE: "banner-routine",
    banner.TRUST_PATH: "banner-trust",
}
CSS = f"""
.banner-root {{ background-color: {BG}; color: {FG}; }}
.banner-root box {{ background-color: transparent; }}
.banner-root box.banner-alt {{ background-color: {ROW_ALT_BG}; }}
.banner-source {{ color: {SOURCE_FG}; font-weight: bold; }}
.banner-cmd {{ color: {COMMAND_FG}; font-weight: 600; }}
.banner-tier {{ color: {TIER_FG}; font-weight: bold; }}
.banner-note {{ color: {NOTE_FG}; }}
.banner-error {{ color: #c00000; }}
.banner-root .banner-error {{ color: {ERROR_FG}; font-weight: bold; }}
.banner-root .banner-unreachable label {{ color: {MUTED_FG}; }}
.banner-root label.banner-status {{ color: {MUTED_FG}; }}
.banner-root button {{
  background-image: none; background-color: {BUTTON_BG}; border: 1px solid {BUTTON_BORDER};
  border-radius: 4px; font-weight: bold; box-shadow: none; text-shadow: none;
}}
.banner-root button:hover {{ background-color: {BUTTON_HOVER_BG}; }}
.banner-root button:disabled {{ color: {MUTED_FG}; }}
.banner-once {{ color: {ONCE_FG}; }}
.banner-deny {{ color: {DENY_FG}; }}
.banner-templ, .banner-glob, .banner-script, .banner-trust {{ color: {REUSE_FG}; }}
.banner-routine {{ color: {NOTE_FG}; }}
.banner-root button.banner-more {{ color: {MORE_FG}; background-color: transparent; border: none; }}
.banner-root button.banner-more:disabled {{ color: {MUTED_FG}; }}
"""
XA_CARDINAL = 6
PROP_MODE_REPLACE = 0
STRUT_PROPERTY = b"_NET_WM_STRUT_PARTIAL"
ACTIONS = (
    (banner.APPROVE_ONCE, "Once"),
    (banner.DENY, "Deny"),
    (banner.APPROVE_TEMPLATE, "Templ."),
    (banner.APPROVE_GLOBAL, "Glob."),
    (banner.APPROVE_SCRIPT, "Script"),  # shown only for rows with a script pin (#153)
    (banner.ROUTINE, "Routine"),  # shown only when the server says it is eligible (#219)
    (banner.TRUST_PATH, "Trust PATH dir"),  # only for rows with untrusted PATH dirs (#157)
)
BUTTON_LABELS = dict(ACTIONS)
ROUTINE_TOOLTIP = (
    "Records a routine vote. If a standard form exists, asks the agent to use it and "
    "nothing runs now; otherwise approves this one run. Creates no reusable rule"
)
# Persistent grants: each asks for confirmation in a dialog first.
CONFIRMED_DECISIONS = banner.TEMPLATE_DECISIONS | {banner.APPROVE_SCRIPT, banner.TRUST_PATH}
PAN_STEP_PX = 3
PAN_INTERVAL_MS = 40
APPROVE_JOIN_S = 2.0  # total shutdown wait for in-flight approve calls
NOTE_MAX_CHARS = (
    banner.NOTE_MAX_CHARS
)  # natural width cap of the outcome note; the full text is in its tooltip
RESOLVED_CLOSE_MS = 1500  # how long "resolved elsewhere" shows before the dialog closes


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="shell-runner-banner",
        description="Desktop banner to act on pending shell-runner approval prompts.",
    )
    parser.add_argument("--url", type=_http_url, default=DEFAULT_PENDING_URL, help="/pending URL")
    parser.add_argument(
        "--decide-socket",
        type=_decide_socket_arg,
        default=None,
        metavar="PATH",
        help=(
            f"human-only decision socket (default ${decide_path.SOCKET_ENV} or "
            "$XDG_RUNTIME_DIR/shell-runner/decide.sock)"
        ),
    )
    parser.add_argument(
        "--ui-url", type=_http_url, default=DEFAULT_UI_URL, help="opened by '+N more'"
    )
    parser.add_argument(
        "--interval", type=_positive_interval, default=DEFAULT_INTERVAL_S, help="poll seconds"
    )
    parser.add_argument(
        "--no-glow",
        action="store_true",
        help=f"no screen-edge glow while prompts are pending (or {glow.ENV_ENABLED}=0)",
    )
    parser.add_argument(
        "--glow-width",
        type=glow.width_arg,
        default=glow.THICKNESS_PX,
        metavar="PX",
        help=(
            f"glow strip width, 1..{glow.MAX_WIDTH_PX} (default {glow.THICKNESS_PX}); "
            f"without a compositor {glow.PLAIN_RATIO:.0%} of it".replace("%", "%%")
        ),
    )
    parser.add_argument(
        "--glow-color",
        type=glow.color_arg,
        default=None,
        metavar="#RRGGBB",
        help=f"glow colour (default {glow.DEFAULT_COLOR}, or {glow.ENV_COLOR})",
    )
    parser.add_argument(
        "--glow-pulse-hz",
        type=glow.pulse_hz_arg,
        default=glow.DEFAULT_PULSE_HZ,
        metavar="HZ",
        help=f"glow pulses per second, 0..{glow.MAX_PULSE_HZ:g}; 0 = steady "
        f"(default {glow.DEFAULT_PULSE_HZ:g})",
    )
    args = parser.parse_args(argv)
    if args.decide_socket is None:
        try:
            default = decide_path.socket_path()
        except ValueError as exc:
            parser.error(str(exc))
        if default is None:
            parser.error(f"{decide_path.SOCKET_ENV}=off: the banner cannot decide")
        args.decide_socket = str(default)
    return args


def _decide_socket_arg(value: str) -> str:
    """argparse type of --decide-socket: an absolute path."""
    if not os.path.isabs(value):
        raise argparse.ArgumentTypeError("the decision socket path must be absolute")
    return value


def strut_partial(x: int, width: int, height: int) -> tuple[int, ...]:
    """The 12 cardinals of _NET_WM_STRUT_PARTIAL for a top-edge strip of `height` px.

    `height` must be the window's allocated height. Order: left, right, top, bottom,
    left_start_y, left_end_y, right_start_y, right_end_y, top_start_x, top_end_x,
    bottom_start_x, bottom_end_x.
    """
    return (0, 0, height, 0, 0, 0, 0, 0, x, x + width - 1, 0, 0)


@functools.cache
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
    """Open the Pending Prompts page; argv list, no shell. Failures are logged.

    Raises ValueError unless the URL scheme is http or https.
    """
    if urlsplit(ui_url).scheme not in ("http", "https"):
        raise ValueError(f"refusing to open a non-http(s) URL: {ui_url!r}")
    try:
        open_detached(["xdg-open", ui_url])
    except OSError as exc:
        banner.log(f"xdg-open failed: {exc}")


def trust_safely(
    path: str,
    prompt_id: str,
    dirs: tuple[str, ...],
    *,
    send: banner.Send | None = None,
) -> banner.ApproveResult:
    """Run trust_dirs for a worker thread; any exception becomes a logged ERROR."""
    try:
        return banner.trust_dirs(path, prompt_id, dirs, send=send)
    except Exception as exc:  # a worker must never die with its row marked busy
        banner.log(f"trust crashed: {type(exc).__name__}: {exc}")
        return banner.ApproveResult(banner.Outcome.ERROR, "internal error")


def approve_safely(
    path: str,
    prompt_id: str,
    decision: str,
    approve: Callable[[str, str, str], banner.ApproveResult] | None = None,
    *,
    send: banner.Send | None = None,
) -> banner.ApproveResult:
    """Run an approve call for a worker thread; any exception becomes a logged ERROR.

    ERROR is not in banner.SETTLING_OUTCOMES, so a crash leaves the row actionable
    instead of stuck busy. `send` is the decision-socket sender (#183).
    """
    try:
        if approve is not None:
            return approve(path, prompt_id, decision)
        return banner.approve(path, prompt_id, decision, send=send)
    except Exception as exc:  # a worker must never die with its row marked busy
        banner.log(f"approve crashed: {type(exc).__name__}: {exc}")
        return banner.ApproveResult(banner.Outcome.ERROR, "internal error")


# --- GTK 3 / X11 layer ----------------------------------------------------------------
# A thin shim over banner.SlotTracker. CI (no gi) covers it only through main()'s exit
# codes with fake gi and the AST guards; real GTK behaviour is covered by the manual
# desktop checklist. Every GLib.idle_add / timeout callback takes positional arguments
# and returns False.


@dataclass
class _Slot:
    """The widgets of one banner line."""

    box: Any
    content: Any
    events: Any
    scroller: Any
    tier: Any
    source: Any  # session label: "<cwd basename> · <agent_id>"
    command: Any
    note: Any
    buttons: dict[str, Any]
    more: Any  # only the last slot has the "+N more" button
    status: Any  # "unreachable" message; shown on the last visible slot only
    pan_timer: int | None = None
    row_id: str | None = None  # the prompt this slot last rendered


class _Banner:
    """Owns the dock window, the GLib loop and the poll worker."""

    def __init__(self, glib: Any, gtk: Any, gdk: Any, pango: Any, args: argparse.Namespace) -> None:
        self.glib = glib
        self.gtk = gtk
        self.gdk = gdk
        self.pango = pango
        self.args = args
        # Decisions go over the human-only decision socket (#183); --url stays the
        # read-only /pending poll.
        self.post_url = banner.APPROVE_PATH
        self.trust_url = banner.EXTRA_PATH_DIRS_PATH
        self.send = banner.uds_sender(args.decide_socket)
        self.stop = threading.Event()
        self.code = 0
        # Main-thread-only state.
        self.tracker = banner.SlotTracker()
        self.snapshot: Snapshot | None = None  # last poll, re-fed to the tracker on ghost expiry
        self.view: banner.BannerView | None = None
        self.shown = False
        self.xid = 0
        self.no_xid_logged = False
        self.strut_height = 0  # allocated window height the strut currently reserves
        self.shown_slots: int | None = None  # slot boxes visible at the last render
        self.geo = (0, 0, 0)  # x, width, y of the monitor the banner is shown on
        self.busy: set[str] = set()  # prompt ids with an approve call in flight
        # GLib source id of the "resolved elsewhere" close timer
        self.dialog_timer: int | None = None
        self.approvals: list[threading.Thread] = []  # approve workers, joined briefly at exit
        self.viewer_threads: list[threading.Thread] = []  # file readers of open viewers
        self.notes: dict[str, tuple[str, bool]] = {}  # prompt id -> (text, is_error)
        self.slots: list[_Slot] = []
        self.dialog: Any = None
        self.dialog_id = ""
        self.dialog_confirm: Any = None
        self.dialog_note: Any = None
        self.glow: banner_glow.EdgeGlow | None = None
        if glow.glow_enabled(os.environ, args.no_glow):
            self.glow = banner_glow.EdgeGlow(
                glib,
                gtk,
                gdk,
                glow.glow_color(os.environ, args.glow_color),
                args.glow_width,
                args.glow_pulse_hz,
                banner_xid=self._banner_xid,
            )
        self.loop = glib.MainLoop()
        self._build_window()

    def _build_window(self) -> None:
        gtk, gdk = self.gtk, self.gdk
        css = gtk.CssProvider()
        try:
            css.load_from_data(CSS.encode())
            gtk.StyleContext.add_provider_for_screen(
                gdk.Screen.get_default(), css, gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
            )
        except Exception as exc:  # GLib.Error on bad CSS: run unstyled rather than not at all
            banner.log(f"banner CSS not applied, running unstyled: {exc!r}")
        try:
            gdk.Screen.get_default().connect("monitors-changed", self._on_monitors_changed)
        except Exception as exc:  # cosmetic: without it the banner keeps its first placement
            banner.log(f"monitor changes will not be followed: {exc!r}")
        try:
            # a compositor starting or stopping changes the glow's visual, thickness and timer
            gdk.Screen.get_default().connect("composited-changed", self._on_composited_changed)
        except Exception as exc:  # cosmetic: the glow keeps the mode it was built with
            banner.log(f"compositor changes will not be followed: {exc!r}")
        window = gtk.Window(type=gtk.WindowType.TOPLEVEL)
        window.set_title("shell-runner approvals")
        window.set_type_hint(gdk.WindowTypeHint.DOCK)
        window.set_decorated(False)
        window.set_keep_above(True)
        window.stick()
        window.connect("size-allocate", self._on_allocate)
        window.connect("map-event", self._on_map)
        window.get_style_context().add_class("banner-root")
        box = gtk.Box(orientation=gtk.Orientation.VERTICAL, spacing=0)
        box.get_style_context().add_class("banner-root")
        window.add(box)
        for index in range(banner.MAX_ROWS):
            slot = self._build_slot(index)
            self.slots.append(slot)
            box.pack_start(slot.box, False, False, 0)
        self.window = window
        self.box = box

    def _build_slot(self, index: int) -> _Slot:
        gtk = self.gtk
        box = gtk.Box(orientation=gtk.Orientation.HORIZONTAL, spacing=6)
        box.set_size_request(-1, ROW_H)
        if index % 2:
            box.get_style_context().add_class("banner-alt")
        content = gtk.Box(orientation=gtk.Orientation.HORIZONTAL, spacing=6)
        tier = gtk.Label(label="")
        tier.get_style_context().add_class("banner-tier")
        source = gtk.Label(label="", xalign=0.0)
        source.get_style_context().add_class("banner-source")
        source.set_max_width_chars(banner.LABEL_LIMIT + 1)
        source.set_ellipsize(self.pango.EllipsizeMode.END)
        command = gtk.Label(label="", xalign=0.0)
        command.get_style_context().add_class("banner-cmd")
        scroller = gtk.ScrolledWindow()
        scroller.set_policy(gtk.PolicyType.EXTERNAL, gtk.PolicyType.NEVER)  # clipped, no bar
        scroller.add(command)
        events = gtk.EventBox()
        events.add_events(
            self.gdk.EventMask.ENTER_NOTIFY_MASK
            | self.gdk.EventMask.LEAVE_NOTIFY_MASK
            | self.gdk.EventMask.BUTTON_PRESS_MASK
        )
        events.add(scroller)
        note = gtk.Label(
            label=""
        )  # capped at NOTE_MAX_CHARS wide: ellipsized, full text in tooltip
        note.get_style_context().add_class("banner-note")
        note.set_max_width_chars(NOTE_MAX_CHARS)
        note.set_ellipsize(self.pango.EllipsizeMode.END)
        content.pack_start(source, False, False, 6)
        content.pack_start(tier, False, False, 0)
        content.pack_start(events, True, True, 0)
        content.pack_start(note, False, False, 0)
        buttons: dict[str, Any] = {}
        for decision, label in ACTIONS:
            button = gtk.Button(label=label)
            button.get_style_context().add_class(BUTTON_CLASSES[decision])
            button.connect("clicked", self._on_clicked, index, decision)
            content.pack_start(button, False, False, 0)
            buttons[decision] = button
        more = None
        if index == banner.MAX_ROWS - 1:
            more = gtk.Button(label="")
            more.get_style_context().add_class("banner-more")
            more.set_relief(gtk.ReliefStyle.NONE)
            more.connect("clicked", self._on_more)
            box.pack_end(more, False, False, 6)
        status = gtk.Label(label=banner.UNREACHABLE_TEXT)
        status.get_style_context().add_class("banner-status")
        box.pack_end(status, False, False, 6)
        box.pack_start(content, True, True, 0)
        # The window's show_all() must not map every row: _render decides which slots show.
        # Show the row's own children now; the box, "+N more" and status are set per render.
        content.show_all()
        box.set_no_show_all(True)
        slot = _Slot(
            box, content, events, scroller, tier, source, command, note, buttons, more, status
        )
        events.connect("enter-notify-event", self._pan_start, slot)
        events.connect("leave-notify-event", self._pan_stop, slot)
        events.connect("button-press-event", self._on_command_click, slot)
        return slot

    # Clicking the command opens a read-only viewer: the full command and the pinned scripts.
    # Nothing is spawned; files are read by banner.read_for_viewer.
    def _on_command_click(self, _widget: Any, event: Any, slot: _Slot) -> bool:
        if getattr(event, "button", None) != 1 or slot.row_id is None:
            return False
        row = self._current_row(slot.row_id)
        if row is not None:
            self._open_viewer(row)
        return True

    def _open_viewer(self, row: banner.BannerRow) -> Any:
        gtk = self.gtk
        viewer = gtk.Window(type=gtk.WindowType.TOPLEVEL)
        viewer.set_title("Read-only view")
        viewer.set_transient_for(self.window)
        viewer.set_default_size(900, 600)
        notebook = gtk.Notebook()
        notebook.append_page(self._viewer_page(row.command)[0], gtk.Label(label="command"))
        jobs: list[tuple[str, str, Any, Any]] = []
        for path, pinned in row.script_pins.items():
            page, status_label, buffer = self._viewer_page("reading…", path, "reading…")
            notebook.append_page(page, gtk.Label(label=path.rstrip("/").rsplit("/", 1)[-1] or path))
            jobs.append((path, pinned, status_label, buffer))
        if row.script_pins_omitted:
            note = f"{row.script_pins_omitted} more pinned file(s) are not shown here."
            notebook.append_page(self._viewer_page(note)[0], gtk.Label(label="more"))
        viewer.add(notebook)
        viewer.connect("delete-event", self._close_viewer)
        viewer.show_all()
        if jobs:
            thread = threading.Thread(target=self._read_viewer_files, args=(jobs,), daemon=True)
            self.viewer_threads = [t for t in self.viewer_threads if t.is_alive()]
            self.viewer_threads.append(thread)
            thread.start()
        return viewer

    # Worker thread: a pinned file on a slow or stalled filesystem must not freeze GTK, so the
    # reads happen here. It touches no widget; each result crosses back through idle_add.
    def _read_viewer_files(self, jobs: list[tuple[str, str, Any, Any]]) -> None:
        for path, pinned, status_label, buffer in jobs:
            text, _sha, status = banner.read_for_viewer(path, pinned)
            self.glib.idle_add(self._fill_viewer_page, status_label, buffer, text, status)

    def _fill_viewer_page(self, status_label: Any, buffer: Any, text: str, status: str) -> bool:
        status_label.set_text(status)
        buffer.set_text(text)
        return False

    def _close_viewer(self, viewer: Any, _event: Any) -> bool:
        viewer.destroy()
        return True

    def _viewer_page(
        self, text: str, path: str | None = None, status: str | None = None
    ) -> tuple[Any, Any, Any]:
        """(page, status label or None, text buffer)."""
        gtk = self.gtk
        page = gtk.Box(orientation=gtk.Orientation.VERTICAL, spacing=4)
        status_label = None
        for line in (path, status):
            if line is not None:
                label = gtk.Label(label=line, xalign=0.0)
                label.set_selectable(True)
                label.set_line_wrap(True)
                page.pack_start(label, False, False, 4)
                status_label = label
        view = gtk.TextView()
        view.set_editable(False)
        view.set_cursor_visible(False)
        view.set_monospace(True)
        view.set_wrap_mode(gtk.WrapMode.WORD_CHAR if path is None else gtk.WrapMode.NONE)
        buffer = view.get_buffer()
        buffer.set_text(text)
        scroller = gtk.ScrolledWindow()
        scroller.add(view)
        page.pack_start(scroller, True, True, 0)
        return page, status_label, buffer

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

    @staticmethod
    def _reusable(row: banner.BannerRow) -> bool:
        return row.can_reuse and row.reuse_block_reason is None

    @classmethod
    def _allowed(cls, row: banner.BannerRow, decision: str) -> bool:
        """Whether a confirmed (persistent) grant may be offered for `row`."""
        if decision == banner.APPROVE_SCRIPT:
            return row.script_pinned
        if decision == banner.TRUST_PATH:
            return bool(row.untrusted_path_dirs)
        return cls._reusable(row)

    def _on_clicked(self, _button: Any, index: int, decision: str) -> None:
        row = self._row_at(index)
        if row is None:
            return
        if decision in CONFIRMED_DECISIONS:
            if self._allowed(row, decision):  # also gated here: sensitivity alone is not a guard
                self._open_dialog(row, decision)
            return
        if decision == banner.ROUTINE and not row.routine_eligible:
            return  # hidden unless the server offers it; a stray signal is ignored (#219)
        self._start(row.id, decision)

    def _start(self, prompt_id: str, decision: str) -> None:
        self.busy.add(prompt_id)
        self.notes.pop(prompt_id, None)
        row = self._current_row(prompt_id)
        dirs = tuple(row.untrusted_path_dirs) if row is not None else ()
        try:
            self._render()
            thread = threading.Thread(
                target=self._send, args=(prompt_id, decision, dirs), daemon=True
            )
            thread.start()
        except Exception as exc:  # no worker will ever post _done, so unlock the row here
            banner.log(f"could not start the approve call: {type(exc).__name__}: {exc}")
            self.busy.discard(prompt_id)
            self.notes[prompt_id] = ("could not send", True)
            self._render()
            return
        self.approvals = [t for t in self.approvals if t.is_alive()]
        self.approvals.append(thread)

    # Worker thread: the approve call can block for up to 5 s, so it never runs on GTK.
    # It touches no widget or UI state; only the result crosses back through idle_add.
    def _send(self, prompt_id: str, decision: str, dirs: tuple[str, ...] = ()) -> None:
        if decision == banner.TRUST_PATH:
            result = trust_safely(self.trust_url, prompt_id, dirs, send=self.send)
            self.glib.idle_add(self._done_trust, prompt_id, result)
            return
        result = approve_safely(self.post_url, prompt_id, decision, send=self.send)
        self.glib.idle_add(self._done, prompt_id, result)

    def _done_trust(self, prompt_id: str, result: banner.ApproveResult) -> bool:
        """Trusting PATH dirs is not a decision: the row stays; the next poll shows the
        server's refreshed prompt (Script offered, untrusted dirs gone)."""
        self.busy.discard(prompt_id)
        self.notes[prompt_id] = (
            banner.trust_note(result),
            result.outcome is not banner.Outcome.APPLIED,
        )
        self._render()
        return False

    def _done(self, prompt_id: str, result: banner.ApproveResult) -> bool:
        self.busy.discard(prompt_id)
        settles = result.outcome in banner.SETTLING_OUTCOMES
        self.notes[prompt_id] = (banner.result_note(result), not settles)
        if settles and self.snapshot is not None:
            # A decided row becomes a ghost: it keeps its slot and shows its note (even
            # after /pending drops the prompt) for NOTE_SECONDS, with its buttons off.
            self.tracker.settle(prompt_id, lingers=result.outcome is banner.Outcome.DOWNGRADED)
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
        title = (
            "Confirm trusting PATH dir(s)"
            if decision == banner.TRUST_PATH
            else "Confirm reusable approval"
        )
        dialog = gtk.Dialog(title=title, transient_for=self.window, modal=True)
        dialog.add_button("Cancel", gtk.ResponseType.CANCEL)
        confirm = dialog.add_button("Confirm", gtk.ResponseType.OK)
        lines = [f"Command: {row.command}", f"Template: {row.template}", "→ T2"]
        agent_id = row.label_args[0]
        if decision == banner.TRUST_PATH:
            lines = banner.trust_dialog_lines(row)
        elif decision == banner.APPROVE_SCRIPT:
            lines.append(
                "Runs now, and auto-runs for every agent while the template, the script's "
                "path(s) and content stay the same (no expiry; only a human can revoke "
                "it, see README: Human-only decisions)"
            )
            lines.append(
                "Bound: script path(s) + content + argument template. NOT bound: values the "
                "template collapses (numbers, paths -> placeholders) and files the script "
                "sources. Commands with env assignments or env/exec wrappers are refused. "
                "Denying or re-deciding this prompt later revokes the rule."
            )
        elif decision == banner.APPROVE_GLOBAL:
            lines.append("Applies in every project and to every agent")
        elif isinstance(agent_id, str) and agent_id:
            lines.append(f"Agent: {clean(agent_id, banner.DETAIL_LIMIT)}")
        area = dialog.get_content_area()
        for text in lines:
            label = gtk.Label(label=text, xalign=0.0)
            label.set_line_wrap(True)
            label.set_line_wrap_mode(self.pango.WrapMode.WORD_CHAR)
            label.set_max_width_chars(90)
            label.set_selectable(True)
            area.pack_start(label, False, False, 6)
        if decision == banner.APPROVE_SCRIPT and row.script_pins:
            pin_lines, pin_hover = banner.script_pin_lines(
                row.script_pins, row.script_pins_omitted, row.script_links
            )
            digest = (
                [f"Folder pin digest: {row.script_pin_sha256[: banner.PIN_SHA_CHARS]}"]
                if row.script_pin_sha256
                else []
            )
            pins = gtk.Label(
                label="\n".join(["Pinned files:", *pin_lines, *digest, banner.FOLDER_PIN_NOTE]),
                xalign=0.0,
            )
            pins.set_selectable(True)
            if row.script_pin_sha256:
                pin_hover = [*pin_hover, f"Folder pin digest: {row.script_pin_sha256}"]
            pins.set_tooltip_text("\n".join(pin_hover))  # the full digests
            area.pack_start(pins, False, False, 6)
        note = gtk.Label(label="", xalign=0.0)
        note.get_style_context().add_class("banner-error")
        area.pack_start(note, False, False, 6)
        dialog.connect("response", self._on_response, row.id, decision)
        self.dialog, self.dialog_id = dialog, row.id
        self.dialog_confirm, self.dialog_note = confirm, note
        dialog.show_all()

    def _current_row(self, prompt_id: str) -> banner.BannerRow | None:
        view = self.view
        if view is None or view.unreachable or prompt_id in view.ghosts:
            return None
        return next((r for r in view.slots if r is not None and r.id == prompt_id), None)

    def _on_response(self, dialog: Any, response: Any, prompt_id: str, decision: str) -> None:
        if dialog is not self.dialog:
            return
        confirmed = response == self.gtk.ResponseType.OK
        self._cancel_dialog_timer()
        dialog.destroy()
        self.dialog = None
        self.dialog_id = ""
        self.dialog_confirm = self.dialog_note = None
        row = self._current_row(prompt_id)
        if (
            confirmed
            and row is not None
            and row.id not in self.busy
            and self._allowed(row, decision)
        ):
            self._start(prompt_id, decision)

    def _sync_dialog(self, ids: set[str], view: banner.BannerView) -> None:
        """Called on every render: close the dialog when its prompt resolved elsewhere."""
        if self.dialog is None:
            return
        if self.dialog_id not in ids:
            self.dialog_confirm.set_sensitive(False)
            if self._page_is_capped():
                # /pending omits rows past its cap: absent is not proof that it resolved
                self._cancel_dialog_timer()
                self.dialog_note.set_text("not in the latest list; it may still be pending")
                return
            self.dialog_note.set_text("resolved elsewhere")
            if self.dialog_timer is None:  # schedule the close once, however many polls pass
                self.dialog_timer = self.glib.timeout_add(
                    RESOLVED_CLOSE_MS, self._close_dialog, self.dialog
                )
            return
        self._cancel_dialog_timer()  # the prompt is listed again: keep the dialog open
        self.dialog_confirm.set_sensitive(not view.unreachable)
        self.dialog_note.set_text(banner.UNREACHABLE_NOTE if view.unreachable else "")

    def _page_is_capped(self) -> bool:
        """True when the last good poll listed fewer prompts than the server holds."""
        snapshot = self.snapshot
        return (
            snapshot is not None
            and snapshot.status == "ok"
            and snapshot.total is not None
            and snapshot.total > len(snapshot.prompts)
        )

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

    def run(self) -> int:
        for signum in (signal.SIGTERM, signal.SIGINT):
            self.glib.unix_signal_add(self.glib.PRIORITY_DEFAULT, signum, self._on_signal)
        worker = threading.Thread(target=self._work, daemon=True)
        worker.start()
        try:
            self.loop.run()
        finally:
            self.stop.set()
            self._sync_glow(None)
            if self.shown and self.xid:  # release the reserved space before the slow join
                try:
                    clear_strut(self.xid)
                except Exception as exc:  # best effort; must not mask the original error
                    banner.log(f"clearing the strut failed: {exc!r}")
            self._join_approvals()
            worker.join(timeout=self.args.interval + 6)
        return self.code

    def _join_approvals(self) -> None:
        """Give in-flight approve calls a short, total-bounded chance to finish."""
        deadline = time.monotonic() + APPROVE_JOIN_S
        for thread in self.approvals:
            thread.join(timeout=max(0.0, deadline - time.monotonic()))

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
        self._sync_glow(view)
        ids = {row.id for row in view.slots if row is not None}
        self.notes = {key: note for key, note in self.notes.items() if key in ids}
        self._sync_dialog(ids, view)
        # Only occupied slots show, but slot 0 always (the window hides itself when empty),
        # and the last one whenever "+N more" must be shown (it carries that button).
        flags = [row is not None or index == 0 for index, row in enumerate(view.slots)]
        if view.more > 0:
            flags[-1] = True
        if view.visible:  # right before the window maps, so a 1-row banner never shows 3
            for slot, flag in zip(self.slots, flags, strict=True):
                slot.box.set_visible(flag)
        if view.visible and not self.shown:
            self._show()
        elif not view.visible and self.shown:
            self._hide()
        if not view.visible:
            return
        shown = sum(flags)
        last_visible = max(index for index, flag in enumerate(flags) if flag)
        for index, (slot, row) in enumerate(zip(self.slots, view.slots, strict=True)):
            slot.box.set_visible(flags[index])
            self._render_slot(slot, row, view)
            # The unreachable message sits on the last visible slot: the banner never grows.
            slot.status.set_visible(view.unreachable and index == last_visible)
        self._render_more(view)
        if self.shown_slots is not None and shown != self.shown_slots:
            # Shrink as well as grow: drop the size left from the taller content.
            self.window.resize(self.geo[1], 1)
        self.shown_slots = shown
        self._restack_glow()  # idempotent; catches a WM frame that appeared after the show

    def _on_map(self, *_args: Any) -> bool:
        """The banner (re)mapped: stack the glow below it."""
        self._restack_glow()
        return False

    def _restack_glow(self) -> None:
        """Keep the glow strips just below the banner's frame (retried while the glow is on)."""
        if self.glow is None:
            return
        try:
            self.glow.restack()
        except Exception as exc:  # cosmetic: never let the glow break a render
            banner.log(f"edge glow restack failed: {type(exc).__name__}: {exc}")

    def _banner_xid(self) -> int | None:
        """X id of the shown banner, so the glow can stack its strips below the banner's frame."""
        gdk_window = self.window.get_window() if self.shown else None
        return int(gdk_window.get_xid()) if gdk_window is not None else None

    def _sync_glow(self, view: banner.BannerView | None) -> None:
        """Glow along the screen edges while a prompt is pending (issue #176)."""
        if self.glow is None:
            return
        try:
            self.glow.set_active(glow.glow_visible(view))
        except Exception as exc:  # cosmetic: never let the glow break a render
            banner.log(f"edge glow failed: {type(exc).__name__}: {exc}")

    def _render_slot(
        self, slot: _Slot, row: banner.BannerRow | None, view: banner.BannerView
    ) -> None:
        slot.content.set_visible(row is not None)
        # The last slot's box also holds the "+N more" button, so dim it even when blank.
        slot.box.set_opacity(0.5 if view.unreachable else 1.0)
        context = slot.box.get_style_context()
        if view.unreachable:
            context.add_class("banner-unreachable")
        else:
            context.remove_class("banner-unreachable")
        if row is None or row.id != slot.row_id:
            # a blank or reused slot starts clean: no stale pan timer or scroll offset
            self._pan_stop(None, None, slot)
            slot.row_id = row.id if row is not None else None
        if row is None:
            slot.source.set_text("")
            slot.source.set_tooltip_text(None)
            slot.note.set_tooltip_text(None)
            return
        busy = row.id in self.busy
        locked = view.unreachable or busy or row.id in view.ghosts  # ghosts only show a note
        slot.source.set_text(row.source)  # plain text, never markup
        slot.source.set_tooltip_text(row.source_full or row.source or None)
        slot.tier.set_text(row.tier)
        slot.command.set_text(row.display_command or row.command)
        slot.events.set_tooltip_text(row.command)
        text, is_error = self.notes.get(row.id, ("", False))
        if not text:
            parts = []
            if row.untrusted_path_dirs:
                parts.append(banner.TRUST_PATH_NOTE)
            if not row.script_pinned and row.script_unpinnable_reason:
                parts.append(f"Approve script unavailable: {row.script_unpinnable_reason}")
            text = banner.LABEL_SEPARATOR.join(parts)
        tooltip = text if len(text) > NOTE_MAX_CHARS else None
        if row.script_change:
            short, full = banner.describe_script_change(row.script_change)
            tooltip = f"{full}\n\n{text}" if text else full
            text = f"{short}{banner.LABEL_SEPARATOR}{text}" if text else short
        slot.note.set_text(text)
        slot.note.set_tooltip_text(tooltip)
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
            if decision == banner.APPROVE_SCRIPT:  # only offered for a pinned script (#153)
                button.set_visible(row.script_pinned)
            elif decision == banner.ROUTINE:  # only when the server says eligible (#219)
                button.set_visible(row.routine_eligible)
                button.set_tooltip_text(ROUTINE_TOOLTIP)
            elif decision == banner.TRUST_PATH:  # only for untrusted spawn PATH dirs (#157)
                button.set_visible(bool(row.untrusted_path_dirs))

    def _render_more(self, view: banner.BannerView) -> None:
        # "+N more" lives on the last slot, which _render keeps visible whenever N > 0
        # (even if filtering left fewer rows). While unreachable the status label replaces it.
        more = self.slots[-1].more
        label = None if view.unreachable else view.more_label
        more.set_visible(label is not None)
        if label is not None:
            more.set_label(label)

    def _place(self) -> None:
        """Size and position the window on the primary monitor (half its width, centred)."""
        display = self.gdk.Display.get_default()
        monitor = display.get_primary_monitor() or display.get_monitor(0)
        geo = monitor.get_geometry()
        width = geo.width // 2
        x = geo.x + (geo.width - width) // 2
        self.geo = (x, width, geo.y)
        self.window.set_size_request(width, ROW_H)  # a minimum only: one row
        self.window.resize(width, 1)  # shrinks to the content, never below the request
        self.window.move(x, geo.y)

    def _on_composited_changed(self, *_args: Any) -> None:
        """Rebuild the glow so it picks up the new compositing mode."""
        if self.glow is not None:
            self.glow.rebuild()  # the glow catches and logs its own failures

    def _on_monitors_changed(self, *_args: Any) -> None:
        """Re-place the banner and rewrite its strut when the monitor layout changes."""
        if self.glow is not None:
            self.glow.rebuild()  # the glow catches and logs its own failures
        if not self.shown:
            return
        try:
            self._place()
        except Exception as exc:  # e.g. no monitor during a hot-unplug: keep the old place
            banner.log(f"could not re-place the banner: {exc!r}")
            return
        self.strut_height = 0  # the x range changed, so the old strut is stale
        self.shown_slots = None
        self._apply_strut(self.window.get_allocated_height())

    def _show(self) -> None:
        self.strut_height = 0
        self.shown_slots = None  # the first render after show_all sets it without a resize
        self._place()
        self.window.show_all()
        self.xid = self._fetch_xid()
        self.shown = True
        self._restack_glow()  # the glow was built before the banner existed on screen
        # The strut follows the ALLOCATED height (rows may be taller than ROW_H);
        # _on_allocate corrects it whenever the size settles or changes.
        self._apply_strut(self.window.get_allocated_height())

    def _fetch_xid(self) -> int:
        """The X11 window id, or 0 when the session is not X11 (no strut then)."""
        try:
            return int(self.window.get_window().get_xid())
        except Exception as exc:  # e.g. AttributeError on a Wayland GdkWindow
            if not self.no_xid_logged:
                self.no_xid_logged = True
                banner.log(f"no X11 window id, running without a strut: {exc!r}")
            return 0

    def _apply_strut(self, height: int) -> None:
        if not self.shown or not self.xid or height < ROW_H or height == self.strut_height:
            return
        x, width, y = self.geo
        try:
            written = set_strut(self.xid, strut_partial(x, width, y + height))
        except Exception as exc:  # a GTK callback must not die; the next allocation retries
            banner.log(f"writing the strut failed: {exc!r}")
            return
        if written:  # cache only a write that landed, so a failed one is retried
            self.strut_height = height

    def _on_allocate(self, _window: Any, allocation: Any) -> None:
        self._apply_strut(allocation.height)

    def _hide(self) -> None:
        if self.xid:
            try:
                cleared = clear_strut(self.xid)
            except Exception as exc:  # the banner must still hide
                banner.log(f"clearing the strut failed: {exc!r}")
            else:
                if cleared is False:
                    banner.log("could not clear the strut")
        self.window.hide()
        for slot in self.slots:
            self._pan_stop(None, None, slot)  # a hidden window must not keep pan timers
        self.shown = False
        if self.glow is not None:
            self.glow.forget_frame()  # unmapped: the cached frame and wrapper are stale
        self.strut_height = 0
        self.shown_slots = None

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
    args = parse_args(argv)  # --help and bad flags must work without gi
    try:
        import gi

        gi.require_version("Gtk", "3.0")
        gi.require_version("Gdk", "3.0")
        gi.require_version("GdkX11", "3.0")
        gi.require_version("Pango", "1.0")
        from gi.repository import (  # noqa: F401  (GdkX11 gives windows get_xid)
            Gdk,
            GdkX11,
            GLib,
            Gtk,
            Pango,
        )
    except (ImportError, ValueError) as exc:
        banner.log(
            "python3-gi or the GTK 3 typelibs are missing; install them with "
            f"`sudo apt install python3-gi gir1.2-gtk-3.0` ({exc})"
        )
        return 2
    if not Gtk.init_check()[0]:  # PyGObject GTK3: init_check() returns (ok, argv)
        banner.log("no display available; cannot show the banner")
        return 3
    return _Banner(GLib, Gtk, Gdk, Pango, args).run()


if __name__ == "__main__":
    raise SystemExit(main())
