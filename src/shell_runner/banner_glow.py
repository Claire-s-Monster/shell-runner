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

_ERROR_HANDLER_TYPE = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)


def _ignore_x_error(_display: Any, _event: Any) -> int:
    return 0  # the default handler would exit the process on BadWindow/BadMatch


# Module level: the CFUNCTYPE object must outlive every call that installed it.
_ERROR_HANDLER = _ERROR_HANDLER_TYPE(_ignore_x_error)


_X11_CACHE: list[Any] = []  # [bound library] or [the failure message (a str)]
_X11_SONAME = "libX11.so.6"


def _x11() -> Any:
    """libX11 with its bindings, loaded once per process (a failure is cached too).

    find_library can spawn ldconfig, which must not happen on the GTK thread per render.
    Only the failure MESSAGE is cached: a fresh exception is raised on every call, so no
    traceback (and the frame locals it keeps alive) accumulates on a shared object.
    """
    if not _X11_CACHE:
        try:
            _X11_CACHE.append(_load_x11())
        except Exception as exc:
            _X11_CACHE.append(f"libX11 unavailable: {type(exc).__name__}: {exc}")
    cached = _X11_CACHE[0]
    if isinstance(cached, str):
        raise OSError(cached)
    return cached


def _load_x11() -> Any:
    try:
        found = ctypes.util.find_library("X11")
    except Exception:  # find_library shells out (ldconfig/gcc) and can fail in odd ways
        found = None
    # the soname is the fallback when the lookup fails or finds nothing
    lib = ctypes.CDLL(found or _X11_SONAME)
    ulong, void_p = ctypes.c_ulong, ctypes.c_void_p
    lib.XOpenDisplay.argtypes = [ctypes.c_char_p]
    lib.XOpenDisplay.restype = void_p
    lib.XCloseDisplay.argtypes = [void_p]
    lib.XSync.argtypes = [void_p, ctypes.c_int]
    lib.XFree.argtypes = [void_p]
    lib.XSetErrorHandler.argtypes = [void_p]
    lib.XSetErrorHandler.restype = void_p
    lib.XQueryTree.restype = ctypes.c_int
    lib.XQueryTree.argtypes = [
        void_p,
        ulong,
        ctypes.POINTER(ulong),
        ctypes.POINTER(ulong),
        ctypes.POINTER(void_p),
        ctypes.POINTER(ctypes.c_uint),
    ]
    return lib


def find_frame(banner_xid: int) -> int:
    """The root's child that contains `banner_xid`: the WM frame, or the banner itself.

    Walks XQueryTree parents from the banner up to the root. This is the only use of a
    separate X connection (read-only; the restack itself goes through GTK's own). A
    non-fatal error handler is installed for the duration and the previous one restored,
    so no X error can end the process. Raises on failure.
    """
    lib = _x11()
    display = lib.XOpenDisplay(None)
    if not display:
        raise RuntimeError("cannot open the X display")
    previous = lib.XSetErrorHandler(ctypes.cast(_ERROR_HANDLER, ctypes.c_void_p))
    try:
        lib.XSync(display, 0)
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
                return frame
            frame = parent.value
        raise RuntimeError("banner window tree too deep")
    finally:
        try:
            lib.XCloseDisplay(display)  # may still sync and send: keep our handler installed
        finally:
            lib.XSetErrorHandler(previous)


def foreign_window(gdk_display: Any, xid: int) -> Any:
    """Wrap a foreign X window (the WM frame) as a GdkWindow on GTK's own display."""
    import gi

    gi.require_version("GdkX11", "3.0")
    from gi.repository import GdkX11

    return GdkX11.X11Window.foreign_new_for_display(gdk_display, xid)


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
        find_frame_fn: Callable[[int], int] | None = None,
        foreign_window_fn: Callable[[Any, int], Any] | None = None,
    ) -> None:
        self.banner_xid = banner_xid  # X id of the shown banner, or None
        self.find_frame = find_frame_fn or find_frame
        self.foreign_window = foreign_window_fn or foreign_window
        self._frame_wrapper: tuple[int, Any] | None = None  # (frame xid, GdkWindow)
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
        self.restack()

    def restack(self) -> None:
        """Stack the strips just below the banner's top-level frame (failure: they stay on top).

        Newly mapped override-redirect strips sit above everything, hiding the banner's
        controls at narrow widths. The banner is a child of a WM frame on a reparenting WM
        (i3), so only the frame, a direct child of the root, can be a sibling. Idempotent:
        the banner calls it again whenever it is shown or re-rendered while the glow is
        active, because the banner may not be mapped yet when the strips are built.
        The restack goes through GTK's own X connection (flushed first, X errors trapped).
        """
        if not self.active or not self.windows or self.banner_xid is None:
            return
        try:
            banner_xid = self.banner_xid()
            if banner_xid is None:  # hidden or not realized: nothing to stack under
                self.forget_frame()
                return
            display = self.gdk.Display.get_default()
            display.flush()  # the strips' create/map requests must reach the server first
            frame = self._frame_window(display, banner_xid)
            display.error_trap_push()
            try:
                for window in self.windows:
                    gdk_window = window.get_window()
                    if gdk_window is not None:  # an unrealized strip must not stop the others
                        gdk_window.restack(frame, False)
                display.flush()
            finally:
                error = display.error_trap_pop()
            if error:
                self.forget_frame()  # the wrapper may be the stale part
                _log.debug("X error %s while restacking the glow below the banner", error)
        except Exception as exc:  # cosmetic: the strips simply stay on top
            self.forget_frame()
            _log.debug("could not restack the glow below the banner: %r", exc)

    def _frame_window(self, display: Any, banner_xid: int) -> Any:
        """The banner's frame as a GdkWindow: looked up on every call, wrapped when it changes.

        The lookup is never cached (an ancestor can be reparented without any event the
        banner sees); the foreign wrapper is reused while the frame xid is unchanged.
        """
        frame_xid = self.find_frame(banner_xid)
        wrapper = self._frame_wrapper
        if wrapper is None or wrapper[0] != frame_xid:
            window = self.foreign_window(display, frame_xid)
            if window is None:
                raise RuntimeError("could not wrap the banner frame")
            wrapper = self._frame_wrapper = (frame_xid, window)
        return wrapper[1]

    def forget_frame(self) -> None:
        """Drop the foreign frame wrapper reference."""
        self._frame_wrapper = None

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
        self.forget_frame()
        if self.timer is not None:
            self.glib.source_remove(self.timer)
            self.timer = None
        windows, self.windows = self.windows, []
        for window in windows:
            try:
                window.destroy()
            except Exception as exc:  # keep destroying the others
                banner.log(f"could not destroy a glow strip: {exc!r}")
