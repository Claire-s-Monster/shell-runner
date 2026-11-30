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
import signal
import threading
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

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

ROW_H = 30
BANNER_H = banner.MAX_ROWS * ROW_H  # only the window's minimum size request, never the strut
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


def approve_safely(
    url: str,
    prompt_id: str,
    decision: str,
    approve: Callable[[str, str, str], banner.ApproveResult] | None = None,
) -> banner.ApproveResult:
    """Run an approve call for a worker thread; any exception becomes a logged ERROR.

    ERROR is not in banner.SETTLING_OUTCOMES, so a crash leaves the row actionable
    instead of stuck busy.
    """
    call = approve or banner.approve
    try:
        return call(url, prompt_id, decision)
    except Exception as exc:  # a worker must never die with its row marked busy
        banner.log(f"approve crashed: {type(exc).__name__}: {exc}")
        return banner.ApproveResult(banner.Outcome.ERROR, "internal error")


# --- GTK 3 / X11 layer ----------------------------------------------------------------
# A thin shim over banner.SlotTracker. CI (no gi) covers it only through main()'s exit
# codes with fake gi and the AST guards; real GTK behaviour is covered by the manual
# desktop checklist. Every GLib.idle_add / timeout callback takes positional arguments
# and returns False.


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
        self.no_xid_logged = False
        self.strut_height = 0  # allocated window height the strut currently reserves
        self.geo = (0, 0, 0)  # x, width, y of the monitor the banner is shown on
        self.busy: set[str] = set()  # prompt ids with an approve call in flight
        # GLib source id of the "resolved elsewhere" close timer
        self.dialog_timer: int | None = None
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
        try:
            self.loop.run()
        finally:
            self.stop.set()
            if self.shown and self.xid:  # release the reserved space before the slow join
                try:
                    clear_strut(self.xid)
                except Exception as exc:  # best effort; must not mask the original error
                    banner.log(f"clearing the strut failed: {exc!r}")
            worker.join(timeout=self.args.interval + 6)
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
        self.window.set_size_request(geo.width, BANNER_H)  # a minimum only
        self.window.resize(geo.width, 1)  # shrinks to the content, never below the request
        self.window.move(geo.x, geo.y)
        self.window.show_all()
        self.xid = self._fetch_xid()
        self.shown = True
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
        self.strut_height = height
        set_strut(self.xid, strut_partial(x, width, y + height))

    def _on_allocate(self, _window: Any, allocation: Any) -> None:
        self._apply_strut(allocation.height)

    def _hide(self) -> None:
        if self.xid:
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
