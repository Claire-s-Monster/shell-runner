"""EdgeGlow window ownership and input-shape support (issue #176), with mocked GTK."""

from __future__ import annotations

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


def test_the_banner_is_raised_above_the_strips_after_every_build_and_rebuild() -> None:
    events: list[str] = []

    def make_window(**_kw: Any) -> MagicMock:
        window = MagicMock()
        window.show.side_effect = lambda: events.append("show")
        window.get_window.return_value.lower.side_effect = lambda: events.append("lower")
        return window

    gtk = MagicMock()
    gtk.Window.side_effect = make_window
    edge_glow = banner_glow.EdgeGlow(
        MagicMock(),
        gtk,
        _fake_gdk(),
        (1.0, 0.0, 0.0),
        raise_banner=lambda: events.append("raise"),
    )
    expected = ["show"] * 4 + ["lower"] * 4 + ["raise"]  # restack only after every show
    edge_glow.set_active(True)
    assert events == expected
    events.clear()
    edge_glow.rebuild()
    assert events == expected


def test_restack_tolerates_unrealized_strips_and_a_missing_callback() -> None:
    edge_glow = _glow(_distinct_windows(), _fake_gdk())  # no raise_banner callback
    edge_glow.set_active(True)
    for window in edge_glow.windows:
        window.get_window.return_value = None
    edge_glow._restack()  # must not raise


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
    assert stops[1].args[0] == 1.0 and stops[1].args[-1] == 0.0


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
