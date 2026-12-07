"""EdgeGlow window ownership and input-shape support (issue #176), with mocked GTK."""

from __future__ import annotations

import sys
import types
from typing import Any
from unittest.mock import MagicMock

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
    for window in edge_glow.windows:
        window.input_shape_combine_region.assert_called_once()
        window.set_type_hint.assert_not_called()


def test_supported_input_shapes_builds_four_strips_per_monitor() -> None:
    gtk = MagicMock()
    edge_glow = _glow(gtk, _fake_gdk(monitors=2))

    edge_glow.set_active(True)

    assert len(edge_glow.windows) == 8
    edge_glow.set_active(False)
    assert edge_glow.windows == []
