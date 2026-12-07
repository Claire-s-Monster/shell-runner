"""Screen-edge glow of the approval banner (GTK 3 + cairo, issue #176).

While a prompt is pending, four strips pulse along the edges of every monitor.
Each strip is its own override-redirect (Gtk POPUP) window that no window manager
manages, so tiling WMs cannot float or resize it; it is click-through (an empty input
shape), never takes focus and reserves no space. Without a compositor it is a solid
FALLBACK_THICKNESS_PX strip. Like banner_ui, gi and cairo are imported only inside
functions; the decisions live in shell_runner.glow.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import logging
import time
from collections.abc import Callable
from typing import Any

from shell_runner import banner, glow

_log = logging.getLogger(__name__)

_CW_SIBLING = 0x20
_CW_STACK_MODE = 0x40
_BELOW = 1


def _x11() -> Any:
    lib = ctypes.CDLL(ctypes.util.find_library("X11") or "libX11.so.6")
    ulong, void_p, int_p = ctypes.c_ulong, ctypes.c_void_p, ctypes.c_int
    lib.XQueryTree.restype = int_p
    lib.XOpenDisplay.argtypes = [ctypes.c_char_p]
    lib.XOpenDisplay.restype = void_p
    lib.XCloseDisplay.argtypes = [void_p]
    lib.XFlush.argtypes = [void_p]
    lib.XFree.argtypes = [void_p]
    lib.XQueryTree.argtypes = [
        void_p,
        ulong,
        ctypes.POINTER(ulong),
        ctypes.POINTER(ulong),
        ctypes.POINTER(void_p),
        ctypes.POINTER(ctypes.c_uint),
    ]
    lib.XConfigureWindow.argtypes = [void_p, ulong, ctypes.c_uint, void_p]
    lib.XConfigureWindow.restype = int_p
    return lib


class _XWindowChanges(ctypes.Structure):
    _fields_ = [
        ("x", ctypes.c_int),
        ("y", ctypes.c_int),
        ("width", ctypes.c_int),
        ("height", ctypes.c_int),
        ("border_width", ctypes.c_int),
        ("sibling", ctypes.c_ulong),
        ("stack_mode", ctypes.c_int),
    ]


def restack_below_frame(banner_xid: int, strip_xids: list[int]) -> None:
    """Stack each strip directly below the banner's top-level window (a root child).

    Walks XQueryTree parents from `banner_xid` up to the root: the last window before the
    root is the WM frame on a reparenting WM, or the banner itself otherwise. The strips
    are override-redirect, so XConfigureWindow reaches them without the WM. Raises on any
    failure; the caller leaves the strips on top.
    """
    lib = _x11()
    display = lib.XOpenDisplay(None)
    if not display:
        raise RuntimeError("cannot open the X display")
    try:
        frame = banner_xid
        for _ in range(64):  # a window tree is shallow; the bound guards a bad answer
            root, parent = ctypes.c_ulong(), ctypes.c_ulong()
            children, count = ctypes.c_void_p(), ctypes.c_uint()
            if not lib.XQueryTree(
                display,
                frame,
                ctypes.byref(root),
                ctypes.byref(parent),
                ctypes.byref(children),
                ctypes.byref(count),
            ):
                raise RuntimeError(f"XQueryTree failed for window {frame:#x}")
            if children:
                lib.XFree(children)
            if parent.value in (0, root.value):
                break
            frame = parent.value
        else:
            raise RuntimeError("banner window tree too deep")
        changes = _XWindowChanges(sibling=frame, stack_mode=_BELOW)
        for xid in strip_xids:
            lib.XConfigureWindow(display, xid, _CW_SIBLING | _CW_STACK_MODE, ctypes.byref(changes))
        lib.XFlush(display)
    finally:
        lib.XCloseDisplay(display)


class EdgeGlow:
    """Owns the strip windows and the pulse timer. GTK main thread only."""

    def __init__(
        self,
        glib: Any,
        gtk: Any,
        gdk: Any,
        color: glow.RGB,
        width: int = glow.THICKNESS_PX,
        pulse_hz: float = glow.DEFAULT_PULSE_HZ,
        clock: Callable[[], float] = time.monotonic,
        banner_xid: Callable[[], int | None] | None = None,
        x_restack: Callable[[int, list[int]], None] | None = None,
    ) -> None:
        self.banner_xid = banner_xid  # X id of the shown banner, or None
        self.x_restack = x_restack or restack_below_frame
        self.glib = glib
        self.gtk = gtk
        self.gdk = gdk
        self.color = color
        self.width = width
        self.pulse_hz = pulse_hz
        self.clock = clock
        self.active = False
        self.windows: list[Any] = []
        self.timer: int | None = None
        self.warned_no_shapes = False
        self.warned_not_x11 = False
        self.composited = False
        self.started = 0.0
        self.opacity = glow.PULSE_MAX

    def set_active(self, active: bool) -> None:
        """Show (build) or hide (destroy) the strips; a no-op when nothing changes."""
        if active == self.active:
            return
        self.active = active
        if active:
            self._build()
        else:
            self._teardown()

    def rebuild(self) -> None:
        """Follow a monitor change: re-create the strips for the new layout."""
        if self.active:
            self._teardown()
            self._build()

    def _build(self) -> None:
        try:
            self._create_windows()
        except Exception as exc:  # cosmetic: the banner must run without its glow
            banner.log(f"edge glow unavailable: {type(exc).__name__}: {exc}")
            self._teardown()
            return
        self.started = self.clock()
        self.opacity = glow.PULSE_MAX
        if (
            self.windows and self.pulse_hz > 0
        ):  # opacity pulse when composited, colour lerp otherwise
            self.timer = self.glib.timeout_add(glow.PULSE_INTERVAL_MS, self._tick)

    def _create_windows(self) -> None:
        import cairo  # pycairo; an empty Region is the click-through input shape

        display = self.gdk.Display.get_default()
        if "X11" not in type(display).__name__:
            # Wayland ignores move() on toplevels: strips would land inside the desktop.
            if not self.warned_not_x11:
                self.warned_not_x11 = True
                banner.log("edge glow disabled: only shown on X11 displays")
            return
        if not display.supports_input_shapes():
            # Without input shapes the strips would swallow edge clicks: no glow.
            if not self.warned_no_shapes:
                self.warned_no_shapes = True
                banner.log("edge glow disabled: display does not support input shapes")
            return
        screen = self.gdk.Screen.get_default()
        visual = screen.get_rgba_visual() if screen.is_composited() else None
        self.composited = visual is not None
        thickness = self.width if self.composited else glow.plain_width(self.width)
        monitors = [display.get_monitor(i) for i in range(display.get_n_monitors())]
        for monitor in monitors:
            geo = monitor.get_geometry()
            rects = glow.edge_rects(geo.x, geo.y, geo.width, geo.height, thickness)
            for edge, rect in rects.items():
                self._strip(cairo, edge, rect, visual)  # registers itself in self.windows
        for window in self.windows:
            window.show()
        if self.windows:
            self._restack()

    def _restack(self) -> None:
        """Stack the strips just below the banner's top-level frame (failure: they stay on top).

        Newly mapped override-redirect strips sit above everything, hiding the banner's
        controls at narrow widths. The banner is a child of a WM frame on a reparenting WM
        (i3), so only the frame, a direct child of the root, can be a sibling.
        """
        if self.banner_xid is None:
            return
        try:
            banner_xid = self.banner_xid()
            if banner_xid is None:  # hidden or not realized: nothing to stack under
                return
            strip_xids = [w.get_window().get_xid() for w in self.windows]
            self.x_restack(banner_xid, strip_xids)
        except Exception as exc:  # cosmetic: the strips simply stay on top
            _log.debug("could not restack the glow below the banner: %r", exc)

    def _strip(self, cairo: Any, edge: str, rect: glow.Rect, visual: Any) -> Any:
        gtk = self.gtk
        x, y, width, height = rect
        # POPUP = override-redirect on X11: no window manager manages the strip, so a
        # tiling WM (i3, ...) cannot float, tile or enforce a minimum size on it, and it
        # reserves no space. It maps on top and is placed exactly by move().
        window = gtk.Window(type=gtk.WindowType.POPUP)
        self.windows.append(window)  # teardown owns it even if configuration raises below
        window.set_title("shell-runner glow")
        window.set_resizable(False)
        window.set_accept_focus(False)
        window.set_focus_on_map(False)
        window.set_app_paintable(True)
        if visual is not None:
            window.set_visual(visual)
        window.set_size_request(width, height)
        window.move(x, y)
        # Empty input shape: every click goes to the window underneath. GTK keeps the
        # region and applies it again on every realize.
        window.input_shape_combine_region(cairo.Region())
        window.connect("draw", self._on_draw, cairo, edge)
        return window

    def _on_draw(self, widget: Any, cr: Any, cairo: Any, edge: str) -> bool:
        red, green, blue = self.color
        cr.set_operator(cairo.OPERATOR_SOURCE)
        if not self.composited:
            cr.set_source_rgb(*glow.pulse_color(self.color, self.opacity))
            cr.paint()
            return False
        vector = glow.gradient_vector(
            edge, widget.get_allocated_width(), widget.get_allocated_height()
        )
        gradient = cairo.LinearGradient(*vector)
        gradient.add_color_stop_rgba(0.0, red, green, blue, self.opacity)
        gradient.add_color_stop_rgba(1.0, red, green, blue, 0.0)
        cr.set_source(gradient)
        cr.paint()
        return False

    def _tick(self) -> bool:
        if not self.active or not self.windows:
            self.timer = None  # the source ends by returning False
            return False
        self.opacity = glow.pulse_opacity(self.clock() - self.started, 1.0 / self.pulse_hz)
        for window in self.windows:
            window.queue_draw()
        return True

    def _teardown(self) -> None:
        if self.timer is not None:
            self.glib.source_remove(self.timer)
            self.timer = None
        windows, self.windows = self.windows, []
        for window in windows:
            try:
                window.destroy()
            except Exception as exc:  # keep destroying the others
                banner.log(f"could not destroy a glow strip: {exc!r}")
