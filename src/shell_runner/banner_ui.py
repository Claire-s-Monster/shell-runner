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
