"""EdgeGlow window ownership and input-shape support (issue #176), with mocked GTK."""

from __future__ import annotations

import ctypes
import ctypes.util
import sys
import types
from typing import Any
from unittest.mock import MagicMock, call

import pytest

from shell_runner import banner_glow


class GdkX11Display:
    """Stands in for the X11 display class (the name is what the backend check reads)."""


class GdkWaylandDisplay:
    """Stands in for the Wayland display class."""


def _fake_gdk(
    *, input_shapes: bool = True, monitors: int = 1, display_cls: type = GdkX11Display
) -> MagicMock:
    gdk = MagicMock()
    display = display_cls()  # a real instance: the check reads type(display).__name__
    display.supports_input_shapes = MagicMock(return_value=input_shapes)
    display.get_n_monitors = MagicMock(return_value=monitors)
    display.get_monitor = MagicMock()
    gdk.Display.get_default.return_value = display
    display.supports_input_shapes.return_value = input_shapes
    display.get_n_monitors.return_value = monitors
    geo = display.get_monitor.return_value.get_geometry.return_value
    geo.x, geo.y, geo.width, geo.height = 0, 0, 1920, 1080
    gdk.Screen.get_default.return_value.is_composited.return_value = False
    return gdk


@pytest.fixture(autouse=True)
def _fake_cairo(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "cairo", types.SimpleNamespace(Region=MagicMock()))


def _glow(gtk: Any, gdk: Any) -> banner_glow.EdgeGlow:
    return banner_glow.EdgeGlow(MagicMock(), gtk, gdk, (1.0, 0.0, 0.0))


def test_a_strip_that_fails_to_configure_is_destroyed_by_teardown() -> None:
    created: list[MagicMock] = []

    def make_window(**_kw: Any) -> MagicMock:
        window = MagicMock()
        window.set_resizable.side_effect = RuntimeError("boom")
        created.append(window)
        return window

    gtk = MagicMock()
    gtk.Window.side_effect = make_window
    edge_glow = _glow(gtk, _fake_gdk())

    edge_glow.set_active(True)  # _build logs the failure and tears down

    assert len(created) == 1
    created[0].destroy.assert_called_once()
    assert edge_glow.windows == []
    assert edge_glow.timer is None


def test_unsupported_input_shapes_means_no_strips_and_one_log_line(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    logged: list[str] = []
    monkeypatch.setattr(banner_glow.banner, "log", logged.append)
    gtk = MagicMock()
    edge_glow = _glow(gtk, _fake_gdk(input_shapes=False))

    edge_glow.set_active(True)
    edge_glow.set_active(False)
    edge_glow.set_active(True)

    gtk.Window.assert_not_called()
    assert edge_glow.windows == []
    assert edge_glow.timer is None
    assert len([m for m in logged if "input shapes" in m]) == 1


def test_non_x11_display_means_no_strips_and_one_log_line(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    logged: list[str] = []
    monkeypatch.setattr(banner_glow.banner, "log", logged.append)
    gtk = MagicMock()
    edge_glow = _glow(gtk, _fake_gdk(display_cls=GdkWaylandDisplay))

    edge_glow.set_active(True)
    edge_glow.set_active(False)
    edge_glow.set_active(True)

    gtk.Window.assert_not_called()
    assert edge_glow.windows == []
    assert edge_glow.timer is None
    assert len([m for m in logged if "X11" in m]) == 1


def test_x11_display_builds_strips() -> None:
    gtk = MagicMock()
    edge_glow = _glow(gtk, _fake_gdk(display_cls=GdkX11Display))

    edge_glow.set_active(True)

    assert len(edge_glow.windows) == 4


def test_strips_are_override_redirect_popups_with_an_empty_input_shape() -> None:
    gtk = MagicMock()
    gtk.Window.side_effect = lambda **_kw: MagicMock()  # a distinct window per strip
    edge_glow = _glow(gtk, _fake_gdk())

    edge_glow.set_active(True)

    # POPUP is override-redirect on X11: no WM (i3 floating minimum size) manages a strip
    for call in gtk.Window.call_args_list:
        assert call.kwargs == {"type": gtk.WindowType.POPUP}
    empty = sys.modules["cairo"].Region.return_value  # what cairo.Region() produced
    assert sys.modules["cairo"].Region.call_args_list == [call()] * 4  # no rectangles: empty
    for window in edge_glow.windows:
        window.input_shape_combine_region.assert_called_once_with(empty)
        window.set_type_hint.assert_not_called()
        window.set_accept_focus.assert_called_once_with(False)
        window.set_focus_on_map.assert_called_once_with(False)
        names = [c[0] for c in window.method_calls]
        assert names.index("input_shape_combine_region") < names.index("show")
        assert names.index("set_accept_focus") < names.index("show")
        assert names.index("set_focus_on_map") < names.index("show")


def _sized(edge_glow: banner_glow.EdgeGlow) -> set[tuple[int, int]]:
    return {c.args for w in edge_glow.windows for c in w.set_size_request.call_args_list}


def _composited(gdk: MagicMock) -> MagicMock:
    screen = gdk.Screen.get_default.return_value
    screen.is_composited.return_value = True
    screen.get_rgba_visual.return_value = MagicMock()
    return gdk


def _distinct_windows() -> MagicMock:
    gtk = MagicMock()
    gtk.Window.side_effect = lambda **_kw: MagicMock()
    return gtk


def test_plain_strips_are_12px_and_composited_strips_20px() -> None:
    plain = _glow(_distinct_windows(), _fake_gdk())
    plain.set_active(True)
    assert _sized(plain) == {(1920, 12), (12, 1080)}

    composited = _glow(_distinct_windows(), _composited(_fake_gdk()))
    composited.set_active(True)
    assert _sized(composited) == {(1920, 20), (20, 1080)}


def test_a_configured_width_reaches_the_strips() -> None:
    gdk = _fake_gdk()
    edge_glow = banner_glow.EdgeGlow(MagicMock(), _distinct_windows(), gdk, (1.0, 0.0, 0.0), 40)
    edge_glow.set_active(True)
    assert _sized(edge_glow) == {(1920, 24), (24, 1080)}  # plain: 60% of 40

    edge_glow = banner_glow.EdgeGlow(
        MagicMock(), _distinct_windows(), _composited(_fake_gdk()), (1.0, 0.0, 0.0), 40
    )
    edge_glow.set_active(True)
    assert _sized(edge_glow) == {(1920, 40), (40, 1080)}


@pytest.mark.parametrize("composited", [False, True])
def test_the_pulse_timer_starts_on_show_and_is_removed_on_hide(composited: bool) -> None:
    glib = MagicMock()
    glib.timeout_add.return_value = 77
    gdk = _fake_gdk()
    if composited:
        _composited(gdk)
    edge_glow = banner_glow.EdgeGlow(glib, _distinct_windows(), gdk, (1.0, 0.0, 0.0))

    edge_glow.set_active(True)
    glib.timeout_add.assert_called_once_with(40, edge_glow._tick)
    assert edge_glow.timer == 77

    edge_glow.set_active(False)
    glib.source_remove.assert_called_once_with(77)
    assert edge_glow.timer is None


def test_rebuild_replaces_the_timer_without_leaking() -> None:
    glib = MagicMock()
    glib.timeout_add.side_effect = [1, 2]
    edge_glow = banner_glow.EdgeGlow(glib, _distinct_windows(), _fake_gdk(), (1.0, 0.0, 0.0))
    edge_glow.set_active(True)
    edge_glow.rebuild()
    glib.source_remove.assert_called_once_with(1)
    assert edge_glow.timer == 2


FRAME = object()  # what the foreign-window stub returns for the resolved frame


def _restacking_glow(
    events: list[Any],
    banner_xid: Any,
    find_frame: Any = None,
    foreign: Any = None,
) -> banner_glow.EdgeGlow:
    """An EdgeGlow with stubbed X lookups; events records shows, trap calls and restacks."""
    gdk = _fake_gdk()
    display = gdk.Display.get_default.return_value
    display.flush = lambda: events.append("flush")
    display.error_trap_push = lambda: events.append("trap_push")
    display.error_trap_pop = lambda: events.append("trap_pop") or 0

    def make_window(**_kw: Any) -> MagicMock:
        window = MagicMock()
        window.show.side_effect = lambda: events.append("show")
        window.get_window.return_value.restack.side_effect = lambda sib, above: events.append(
            ("restack", sib, above)
        )
        return window

    gtk = MagicMock()
    gtk.Window.side_effect = make_window
    return banner_glow.EdgeGlow(
        MagicMock(),
        gtk,
        gdk,
        (1.0, 0.0, 0.0),
        banner_xid=banner_xid,
        find_frame_fn=find_frame or (lambda xid: events.append(("frame_of", xid)) or 30),
        foreign_window_fn=foreign
        # the wrapper must be made on GTK's own display, never None
        or (lambda d, xid: events.append(("wrap", xid, d is display)) or FRAME),
    )


_RESTACK_SEQUENCE = [
    ("frame_of", 42),
    ("wrap", 30, True),
    "trap_push",
    *[("restack", FRAME, False)] * 4,
    "flush",
    "trap_pop",
]


def test_strips_are_restacked_below_the_frame_after_every_show_build_and_rebuild() -> None:
    events: list[Any] = []
    edge_glow = _restacking_glow(events, lambda: 42)
    edge_glow.set_active(True)
    # shows first, then GTK's connection is flushed so the map requests are sent, then the
    # frame lookup, then the restack inside an error trap
    assert events == ["show"] * 4 + ["flush"] + _RESTACK_SEQUENCE
    events.clear()
    edge_glow.rebuild()  # new strips, new restack, still after every show
    assert events == ["show"] * 4 + ["flush"] + _RESTACK_SEQUENCE


def test_restack_is_idempotent_and_can_be_retried_after_the_banner_appears() -> None:
    events: list[Any] = []
    xid: list[int | None] = [None]  # the glow is built before the banner is shown
    edge_glow = _restacking_glow(events, lambda: xid[0])
    edge_glow.set_active(True)
    assert events == ["show"] * 4  # banner not up yet: strips on top
    xid[0] = 42  # banner shown / mapped
    events.clear()
    edge_glow.restack()
    assert ("restack", FRAME, False) in events
    first = list(events)
    events.clear()
    edge_glow.restack()  # again: the frame is looked up again, the wrapper is reused
    assert events == [e for e in first if not (isinstance(e, tuple) and e[0] == "wrap")]


def _lookups(events: list[Any]) -> int:
    return sum(1 for e in events if isinstance(e, tuple) and e[0] == "frame_of")


def _wraps(events: list[Any]) -> int:
    return sum(1 for e in events if isinstance(e, tuple) and e[0] == "wrap")


def test_the_frame_is_looked_up_on_every_restack_but_wrapped_once_while_unchanged() -> None:
    events: list[Any] = []
    edge_glow = _restacking_glow(events, lambda: 42)
    edge_glow.set_active(True)
    edge_glow.restack()
    edge_glow.restack()
    assert _lookups(events) == 3  # never cached: an ancestor can be reparented silently
    assert _wraps(events) == 1  # the wrapper is reused while the frame xid is the same
    assert events.count(("restack", FRAME, False)) == 12


def test_a_changed_frame_xid_without_a_map_event_is_picked_up_and_restacked_against() -> None:
    events: list[Any] = []
    frames = iter([30, 31])
    wrappers: dict[int, object] = {}

    def foreign(_display: Any, xid: int) -> object:
        events.append(("wrap", xid, True))
        return wrappers.setdefault(xid, object())

    edge_glow = _restacking_glow(events, lambda: 42, lambda _xid: next(frames), foreign)
    edge_glow.set_active(True)  # frame 30
    events.clear()
    edge_glow.restack()  # the frame is now 31: no map-event, nothing invalidated
    assert ("wrap", 31, True) in events
    restacked = [e[1] for e in events if isinstance(e, tuple) and e[0] == "restack"]
    assert restacked == [wrappers[31]] * 4  # against the new frame, not the old one
    assert edge_glow._frame_wrapper is not None
    assert edge_glow._frame_wrapper[0] == 31


def test_hiding_the_banner_or_the_glow_drops_the_wrapper() -> None:
    events: list[Any] = []
    xid: list[int | None] = [42]
    edge_glow = _restacking_glow(events, lambda: xid[0])
    edge_glow.set_active(True)
    assert edge_glow._frame_wrapper is not None
    xid[0] = None  # banner unmapped
    edge_glow.restack()
    assert edge_glow._frame_wrapper is None
    xid[0] = 42
    edge_glow.restack()
    assert edge_glow._frame_wrapper is not None
    edge_glow.set_active(False)  # glow hidden
    assert edge_glow._frame_wrapper is None


def test_a_failed_restack_drops_the_wrapper() -> None:
    events: list[Any] = []
    edge_glow = _restacking_glow(events, lambda: 42)
    edge_glow.set_active(True)
    edge_glow.windows[0].get_window.return_value.restack.side_effect = RuntimeError("x")
    edge_glow.restack()
    assert edge_glow._frame_wrapper is None


def test_a_gtk_trapped_x_error_drops_the_wrapper() -> None:
    events: list[Any] = []
    edge_glow = _restacking_glow(events, lambda: 42)
    edge_glow.gdk.Display.get_default.return_value.error_trap_pop = lambda: 8  # BadMatch
    edge_glow.set_active(True)
    assert edge_glow._frame_wrapper is None


def test_the_default_foreign_window_wraps_the_frame_on_the_given_display(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # gi may not be installed (CI): stand in for gi and GdkX11, record what we call
    calls: list[tuple[Any, int]] = []
    versions: list[tuple[str, str]] = []
    sentinel = object()

    def recorder(display: Any, xid: int) -> object:
        calls.append((display, xid))
        return sentinel

    gdkx11 = types.SimpleNamespace(
        X11Window=types.SimpleNamespace(foreign_new_for_display=recorder)
    )
    repository = types.ModuleType("gi.repository")
    repository.GdkX11 = gdkx11  # type: ignore[attr-defined]
    gi = types.ModuleType("gi")
    gi.require_version = lambda name, ver: versions.append((name, ver))  # type: ignore[attr-defined]
    gi.repository = repository  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "gi", gi)
    monkeypatch.setitem(sys.modules, "gi.repository", repository)
    display = object()
    assert banner_glow.foreign_window(display, 30) is sentinel
    assert calls == [(display, 30)]  # GTK's real display, not None
    assert versions == [("GdkX11", "3.0")]


def test_restack_does_nothing_while_the_glow_is_inactive() -> None:
    events: list[Any] = []
    edge_glow = _restacking_glow(events, lambda: 42)
    edge_glow.restack()
    edge_glow.set_active(True)
    edge_glow.set_active(False)
    events.clear()
    edge_glow.restack()
    assert events == []


def test_no_strip_is_ever_lowered() -> None:
    events: list[Any] = []
    edge_glow = _restacking_glow(events, lambda: 42)
    edge_glow.set_active(True)
    edge_glow.rebuild()
    for window in edge_glow.windows:
        window.get_window.return_value.lower.assert_not_called()
        window.lower.assert_not_called()


def test_a_hidden_banner_leaves_the_strips_on_top() -> None:
    events: list[Any] = []
    edge_glow = _restacking_glow(events, lambda: None)  # not shown / not realized
    edge_glow.set_active(True)
    assert events == ["show"] * 4  # no restack


def test_no_banner_provider_leaves_the_strips_on_top() -> None:
    events: list[Any] = []
    edge_glow = _restacking_glow(events, None)
    edge_glow.set_active(True)
    assert events == ["show"] * 4


def test_a_strip_without_a_gdk_window_is_skipped_and_the_others_still_restack() -> None:
    events: list[Any] = []
    edge_glow = _restacking_glow(events, lambda: 42)
    edge_glow.set_active(True)
    edge_glow.windows[1].get_window.return_value = None
    events.clear()
    edge_glow.restack()
    assert events.count(("restack", FRAME, False)) == 3
    assert events[-1] == "trap_pop"


@pytest.mark.parametrize("failure", ["banner_xid", "find_frame", "foreign"])
def test_any_restack_failure_is_logged_at_debug_and_leaves_the_strips_on_top(
    failure: str, caplog: pytest.LogCaptureFixture
) -> None:
    events: list[Any] = []

    def boom(*_a: Any) -> None:
        raise OSError("X error")

    edge_glow = _restacking_glow(
        events,
        boom if failure == "banner_xid" else (lambda: 42),
        boom if failure == "find_frame" else None,
        (lambda _d, _x: None) if failure == "foreign" else None,
    )
    with caplog.at_level("DEBUG", logger="shell_runner.banner_glow"):
        edge_glow.set_active(True)
    assert edge_glow.active  # nothing torn down
    assert len(edge_glow.windows) == 4
    assert ("restack", FRAME, False) not in events
    records = [r for r in caplog.records if "restack" in r.getMessage()]
    assert records
    assert all(r.levelname == "DEBUG" for r in records)


def test_an_x_error_trapped_by_gtk_is_logged_and_never_raised(
    caplog: pytest.LogCaptureFixture,
) -> None:
    events: list[Any] = []
    edge_glow = _restacking_glow(events, lambda: 42)
    edge_glow.gdk.Display.get_default.return_value.error_trap_pop = lambda: 3  # BadMatch
    with caplog.at_level("DEBUG", logger="shell_runner.banner_glow"):
        edge_glow.set_active(True)
    assert any(r.levelname == "DEBUG" and "X error 3" in r.getMessage() for r in caplog.records)


def test_a_raising_restack_still_pops_the_error_trap() -> None:
    events: list[Any] = []
    edge_glow = _restacking_glow(events, lambda: 42)
    edge_glow.set_active(True)
    edge_glow.windows[0].get_window.return_value.restack.side_effect = RuntimeError("boom")
    events.clear()
    edge_glow.restack()  # swallowed
    assert events.count("trap_push") == 1
    assert events.count("trap_pop") == 1


class _FakeX11:
    """Stands in for libX11: a window tree {child: parent}, a root, recorded calls."""

    def __init__(self, parents: dict[int, int], root: int = 1, fail: bool = False) -> None:
        self.parents, self.root, self.fail = parents, root, fail
        self.freed: list[int | None] = []
        self.handlers: list[Any] = []  # every XSetErrorHandler argument, in order
        self.synced = False
        self.closed = False
        self.order: list[str] = []
        self.previous_handler = 0x1234  # what the process had installed before us

    def XOpenDisplay(self, _name: Any) -> int:  # noqa: N802
        return 7

    def XSetErrorHandler(self, handler: Any) -> int:  # noqa: N802
        self.handlers.append(handler.value if hasattr(handler, "value") else handler)
        self.order.append("set_handler")
        return self.previous_handler

    def XSync(self, _d: Any, _discard: int) -> None:  # noqa: N802
        self.synced = True

    def XQueryTree(  # noqa: N802
        self, _d: Any, win: int, root: Any, parent: Any, children: Any, count: Any
    ) -> int:
        if self.fail:
            return 0
        root._obj.value = self.root
        parent._obj.value = self.parents.get(win, self.root)
        children._obj.value = 0xDEAD  # a non-null child list the caller must XFree
        return 1

    def XFree(self, pointer: Any) -> None:  # noqa: N802
        self.freed.append(pointer.value)

    def XCloseDisplay(self, _d: Any) -> None:  # noqa: N802
        self.closed = True
        self.order.append("close")


def _x_layer(monkeypatch: pytest.MonkeyPatch, fake: _FakeX11) -> None:
    monkeypatch.setattr(banner_glow, "_x11", lambda: fake)


def test_the_frame_of_a_reparented_banner_is_its_root_child(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _FakeX11({42: 30, 30: 1})  # banner 42 inside frame 30, a child of root 1
    _x_layer(monkeypatch, fake)
    assert banner_glow.find_frame(42) == 30
    assert fake.freed == [0xDEAD, 0xDEAD]  # one XFree per XQueryTree answer
    assert fake.synced
    assert fake.closed


def test_without_a_reparenting_wm_the_banner_is_its_own_frame(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _FakeX11({42: 1})  # banner is already a root child
    _x_layer(monkeypatch, fake)
    assert banner_glow.find_frame(42) == 42


def test_an_x_error_cannot_end_the_process_the_handler_is_non_fatal_and_restored(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _FakeX11({42: 30}, fail=True)  # the query errors out
    _x_layer(monkeypatch, fake)
    with pytest.raises(RuntimeError):
        banner_glow.find_frame(42)
    installed = ctypes.cast(banner_glow._ERROR_HANDLER, ctypes.c_void_p).value
    assert fake.handlers == [installed, fake.previous_handler]  # ours, then the old one back
    assert banner_glow._ERROR_HANDLER(None, None) == 0  # the handler swallows the error
    assert fake.closed


@pytest.mark.parametrize("fail", [False, True])
def test_the_display_is_closed_before_the_previous_error_handler_is_restored(
    monkeypatch: pytest.MonkeyPatch, fail: bool
) -> None:
    fake = _FakeX11({42: 30}, fail=fail)  # closing may still sync: our handler must be live
    _x_layer(monkeypatch, fake)
    if fail:
        with pytest.raises(RuntimeError):
            banner_glow.find_frame(42)
    else:
        banner_glow.find_frame(42)
    assert fake.order == ["set_handler", "close", "set_handler"]  # install, close, restore
    assert fake.handlers[-1] == fake.previous_handler


def _count_loads(monkeypatch: pytest.MonkeyPatch, cdll: Any) -> list[str]:
    """A fresh _x11 cache, with find_library counted and CDLL replaced."""
    found: list[str] = []
    monkeypatch.setattr(banner_glow, "_X11_CACHE", [])
    monkeypatch.setattr(
        ctypes.util, "find_library", lambda name: found.append(name) or "libX11.so.6"
    )
    monkeypatch.setattr(ctypes, "CDLL", cdll)
    return found


def test_the_x11_library_is_loaded_once_per_process(monkeypatch: pytest.MonkeyPatch) -> None:
    found = _count_loads(monkeypatch, lambda _name: MagicMock())
    first = banner_glow._x11()
    assert banner_glow._x11() is first
    assert found == ["X11"]  # find_library (and its ldconfig) ran once


def test_two_restacks_look_the_library_up_only_once(monkeypatch: pytest.MonkeyPatch) -> None:
    lib = MagicMock()
    lib.XOpenDisplay.return_value = 0  # no display: find_frame raises after the lookup
    found = _count_loads(monkeypatch, lambda _name: lib)
    for _ in range(2):
        with pytest.raises(RuntimeError, match="cannot open"):
            banner_glow.find_frame(42)
    assert lib.XOpenDisplay.call_count == 2  # X is still queried afresh each time
    assert found == ["X11"]  # but the library was looked up and bound once


def test_a_failed_library_load_is_cached_and_falls_back_cleanly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(_name: str) -> Any:
        raise OSError("no libX11")

    found = _count_loads(monkeypatch, broken)
    for _ in range(2):
        with pytest.raises(OSError, match="no libX11"):
            banner_glow.find_frame(42)
    assert found == ["X11"]  # the failure is not retried per render
    # the glow itself shrugs it off: strips stay on top, nothing is torn down
    edge_glow = banner_glow.EdgeGlow(
        MagicMock(), _distinct_windows(), _fake_gdk(), (1.0, 0.0, 0.0), banner_xid=lambda: 42
    )
    edge_glow.set_active(True)
    edge_glow.restack()
    assert edge_glow.active
    assert len(edge_glow.windows) == 4
    assert found == ["X11"]


def test_a_cached_load_failure_raises_a_fresh_exception_each_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(_name: str) -> Any:
        raise OSError("no libX11")

    _count_loads(monkeypatch, broken)
    caught: list[OSError] = []
    for _ in range(3):
        with pytest.raises(OSError, match="no libX11") as info:
            banner_glow._x11()
        caught.append(info.value)
    assert len({id(exc) for exc in caught}) == 3  # never the same object twice
    assert all(isinstance(entry, str) for entry in banner_glow._X11_CACHE)  # only text kept
    depths = []
    for exc in caught:
        depth, tb = 0, exc.__traceback__
        while tb is not None:
            depth, tb = depth + 1, tb.tb_next
        depths.append(depth)
    assert depths[2] <= depths[0]  # the traceback does not grow with each render


@pytest.mark.parametrize("lookup", ["raises", "none"])
def test_the_soname_is_the_fallback_when_find_library_fails_or_finds_nothing(
    monkeypatch: pytest.MonkeyPatch, lookup: str
) -> None:
    opened: list[str] = []
    monkeypatch.setattr(banner_glow, "_X11_CACHE", [])

    def find_library(_name: str) -> str | None:
        if lookup == "raises":
            raise OSError("ldconfig exploded")
        return None

    monkeypatch.setattr(ctypes.util, "find_library", find_library)
    monkeypatch.setattr(ctypes, "CDLL", lambda name: opened.append(name) or MagicMock())
    banner_glow._x11()
    assert opened == ["libX11.so.6"]


def test_the_name_find_library_returns_is_preferred_over_the_soname(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    opened: list[str] = []
    monkeypatch.setattr(banner_glow, "_X11_CACHE", [])
    monkeypatch.setattr(ctypes.util, "find_library", lambda _n: "libX11.so.99")
    monkeypatch.setattr(ctypes, "CDLL", lambda name: opened.append(name) or MagicMock())
    banner_glow._x11()
    assert opened == ["libX11.so.99"]


def test_no_x_display_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeX11({})
    fake.XOpenDisplay = lambda _n: None  # type: ignore[method-assign,assignment]
    _x_layer(monkeypatch, fake)
    with pytest.raises(RuntimeError):
        banner_glow.find_frame(42)
    assert fake.handlers == []  # never touched the process-wide handler


def test_a_runaway_window_tree_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeX11({n: n + 1 for n in range(2, 500)})  # never reaches root 1
    _x_layer(monkeypatch, fake)
    with pytest.raises(RuntimeError, match="too deep"):
        banner_glow.find_frame(2)
    assert fake.handlers[-1] == fake.previous_handler


def test_the_real_xlib_bindings_have_the_declared_signatures() -> None:
    """The real ctypes bindings (not the fake): argument and return types of what we call."""
    if ctypes.util.find_library("X11") is None:
        pytest.skip("libX11 not installed")
    lib = banner_glow._x11()
    pointer = ctypes.POINTER
    assert lib.XQueryTree.restype is ctypes.c_int
    assert lib.XQueryTree.argtypes == [
        ctypes.c_void_p,
        ctypes.c_ulong,
        pointer(ctypes.c_ulong),
        pointer(ctypes.c_ulong),
        pointer(ctypes.c_void_p),
        pointer(ctypes.c_uint),
    ]
    assert lib.XOpenDisplay.restype is ctypes.c_void_p
    assert lib.XSetErrorHandler.argtypes == [ctypes.c_void_p]
    assert lib.XSetErrorHandler.restype is ctypes.c_void_p
    assert lib.XSync.argtypes == [ctypes.c_void_p, ctypes.c_int]
    assert lib.XFree.argtypes == [ctypes.c_void_p]
    # the error handler is int (*)(Display *, XErrorEvent *)
    assert banner_glow._ERROR_HANDLER_TYPE._restype_ is ctypes.c_int
    assert banner_glow._ERROR_HANDLER_TYPE._argtypes_ == (ctypes.c_void_p, ctypes.c_void_p)


def test_find_frame_runs_against_the_real_bindings_without_a_display(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With no X server, XOpenDisplay returns NULL: a clean error, not a crash."""
    if ctypes.util.find_library("X11") is None:
        pytest.skip("libX11 not installed")
    monkeypatch.delenv("DISPLAY", raising=False)
    with pytest.raises(RuntimeError, match="cannot open"):
        banner_glow.find_frame(42)


def test_a_failed_build_leaves_no_timer() -> None:
    glib = MagicMock()
    gtk = MagicMock()
    gtk.Window.side_effect = RuntimeError("boom")
    edge_glow = banner_glow.EdgeGlow(glib, gtk, _fake_gdk(), (1.0, 0.0, 0.0))
    edge_glow.set_active(True)
    glib.timeout_add.assert_not_called()
    assert edge_glow.timer is None


def test_pulse_rate_zero_means_no_timer_and_a_configured_rate_is_used() -> None:
    glib = MagicMock()
    steady = banner_glow.EdgeGlow(
        glib, _distinct_windows(), _fake_gdk(), (1.0, 0.0, 0.0), pulse_hz=0.0
    )
    steady.set_active(True)
    glib.timeout_add.assert_not_called()
    assert steady.timer is None

    now = [0.0]
    fast = banner_glow.EdgeGlow(
        glib, _distinct_windows(), _fake_gdk(), (1.0, 0.0, 0.0), pulse_hz=2.0, clock=lambda: now[0]
    )
    fast.set_active(True)
    now[0] = 0.25  # half of a 0.5s period: the dimmest point
    assert fast._tick() is True
    assert fast.opacity == pytest.approx(0.4)


def test_the_tick_ends_once_the_glow_is_hidden() -> None:
    edge_glow = _glow(_distinct_windows(), _fake_gdk())
    edge_glow.set_active(True)
    edge_glow.set_active(False)
    assert edge_glow._tick() is False


def test_a_composited_strip_is_fully_saturated_at_its_edge() -> None:
    cairo = MagicMock()
    edge_glow = _glow(MagicMock(), MagicMock())
    edge_glow.color = (1.0, 0xA0 / 255, 0.0)
    edge_glow.composited = True
    edge_glow.opacity = 1.0
    widget = MagicMock()
    widget.get_allocated_width.return_value = 1920
    widget.get_allocated_height.return_value = 20
    edge_glow._on_draw(widget, MagicMock(), cairo, "top")
    stops = cairo.LinearGradient.return_value.add_color_stop_rgba.call_args_list
    assert stops[0].args == (0.0, 1.0, 0xA0 / 255, 0.0, 1.0)
    assert stops[1].args[0] == 1.0
    assert stops[1].args[-1] == 0.0


def test_a_plain_strip_is_painted_in_the_pulsed_solid_colour() -> None:
    edge_glow = _glow(MagicMock(), MagicMock())
    edge_glow.color = (1.0, 0.5, 0.0)
    cr = MagicMock()
    edge_glow.opacity = 1.0
    edge_glow._on_draw(MagicMock(), cr, MagicMock(), "top")
    cr.set_source_rgb.assert_called_with(1.0, 0.5, 0.0)
    edge_glow.opacity = 0.5
    edge_glow._on_draw(MagicMock(), cr, MagicMock(), "top")
    cr.set_source_rgb.assert_called_with(0.5, 0.25, 0.0)


def test_supported_input_shapes_builds_four_strips_per_monitor() -> None:
    gtk = MagicMock()
    edge_glow = _glow(gtk, _fake_gdk(monitors=2))

    edge_glow.set_active(True)

    assert len(edge_glow.windows) == 8
    edge_glow.set_active(False)
    assert edge_glow.windows == []
