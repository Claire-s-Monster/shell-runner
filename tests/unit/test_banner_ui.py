"""Tests of the banner's non-GTK layer: flags, X11 strut helpers, open_ui, approve wrapper, main()."""

from __future__ import annotations

import ctypes
import ctypes.util
import queue
import sys
import threading
import types
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from shell_runner import banner, banner_ui, notifier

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


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://h/x", "javascript:1", "", "/x"])
def test_open_ui_rejects_non_http_urls(monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(banner_ui, "open_detached", calls.append)
    with pytest.raises(ValueError, match="http"):
        banner_ui.open_ui(url)
    assert calls == []


def test_open_ui_failure_is_logged_not_raised(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def failing(argv: list[str]) -> None:
        raise FileNotFoundError("xdg-open")

    monkeypatch.setattr(banner_ui, "open_detached", failing)
    banner_ui.open_ui("http://x/y")
    assert "shell-runner-banner: xdg-open failed" in capsys.readouterr().err


# --- libX11 binding ------------------------------------------------------------------


@pytest.mark.skipif(ctypes.util.find_library("X11") is None, reason="libX11 not installed")
@pytest.mark.skipif(ctypes.sizeof(ctypes.c_void_p) != 8, reason="needs a 64-bit platform")
def test_real_libx11_binds_the_data_pointer_and_long_is_64_bit() -> None:
    lib = banner_ui._libx11()
    assert lib.XChangeProperty.argtypes[6] is ctypes.c_void_p
    assert ctypes.sizeof(ctypes.c_long) == 8


# --- geometry constants --------------------------------------------------------------


def test_banner_height_is_only_a_minimum_of_max_rows_rows() -> None:
    assert banner_ui.ROW_H == 30
    assert banner_ui.BANNER_H == banner.MAX_ROWS * banner_ui.ROW_H


# --- approve catch-all ---------------------------------------------------------------


def test_approve_safely_passes_the_result_through() -> None:
    expected = banner.ApproveResult(banner.Outcome.APPLIED)
    seen: list[tuple[str, str, str]] = []

    def fake(url: str, prompt_id: str, decision: str) -> banner.ApproveResult:
        seen.append((url, prompt_id, decision))
        return expected

    assert banner_ui.approve_safely("http://h/a", "p1", banner.DENY, approve=fake) is expected
    assert seen == [("http://h/a", "p1", banner.DENY)]


def test_approve_safely_turns_any_exception_into_a_logged_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    def boom(url: str, prompt_id: str, decision: str) -> banner.ApproveResult:
        raise RuntimeError("kaput")

    result = banner_ui.approve_safely("http://h/a", "p1", banner.DENY, approve=boom)
    assert result.outcome is banner.Outcome.ERROR
    assert result.outcome not in banner.SETTLING_OUTCOMES
    assert "shell-runner-banner: approve crashed: RuntimeError" in capsys.readouterr().err


def test_approve_safely_defaults_to_banner_approve(monkeypatch: pytest.MonkeyPatch) -> None:
    sentinel = banner.ApproveResult(banner.Outcome.GONE)
    monkeypatch.setattr(banner, "approve", lambda url, pid, decision: sentinel)
    assert banner_ui.approve_safely("http://h/a", "p1", banner.DENY) is sentinel


# --- main() exit codes with fake/missing gi ----------------------------------------------


def test_main_parses_flags_before_importing_gi(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "gi", None)
    with pytest.raises(SystemExit) as exc:
        banner_ui.main(["--help"])
    assert exc.value.code == 0
    with pytest.raises(SystemExit) as bad:
        banner_ui.main(["--interval", "0"])
    assert bad.value.code == 2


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


# --- _Banner behaviour with fake glib/gtk/gdk --------------------------------------------


class FakeLoop:
    """MainLoop stand-in: run() drains idle callbacks until quit() is called."""

    def __init__(self, glib: FakeGlib) -> None:
        self.glib = glib
        self.quit_called = threading.Event()
        self.on_start: Callable[[], None] | None = None
        self.raises: Exception | None = None

    def run(self) -> None:
        if self.on_start:
            self.on_start()
        if self.raises:
            raise self.raises
        while not self.quit_called.is_set():
            try:
                func, argv = self.glib.idle.get(timeout=0.01)
            except queue.Empty:
                continue
            func(*argv)

    def quit(self) -> None:
        self.quit_called.set()


class FakeGlib:
    PRIORITY_DEFAULT = 0
    SOURCE_REMOVE = False

    def __init__(self) -> None:
        self.idle: queue.Queue[tuple[Callable[..., Any], tuple[Any, ...]]] = queue.Queue()
        self.signals: list[tuple[int, Callable[[], bool]]] = []

    def MainLoop(self) -> FakeLoop:  # noqa: N802  (mirrors GLib.MainLoop)
        return FakeLoop(self)

    def idle_add(self, func: Callable[..., Any], *argv: Any) -> int:
        self.idle.put((func, argv))
        return 1

    def unix_signal_add(self, _priority: int, signum: int, func: Callable[[], bool]) -> int:
        self.signals.append((signum, func))
        return 1


class FakeGdkWindow:
    def __init__(self, xid: int | Exception) -> None:
        self.xid = xid

    def get_xid(self) -> int:
        if isinstance(self.xid, Exception):
            raise self.xid
        return self.xid


class FakeWindow:
    def __init__(self, xid: int | Exception, allocated: int) -> None:
        self.gdk_window = FakeGdkWindow(xid)
        self.allocated = allocated
        self.calls: list[str] = []

    def get_window(self) -> FakeGdkWindow:
        return self.gdk_window

    def get_allocated_height(self) -> int:
        return self.allocated

    def show_all(self) -> None:
        self.calls.append("show_all")

    def hide(self) -> None:
        self.calls.append("hide")

    def __getattr__(self, name: str) -> Any:  # set_title, move, resize, connect, ... are no-ops
        return lambda *a, **k: None


def _make_banner(
    monkeypatch: pytest.MonkeyPatch,
    *,
    xid: int | Exception = 42,
    allocated: int = 94,
    worker: Callable[[threading.Event], None] | None = None,
) -> tuple[banner_ui._Banner, FakeWindow, list[tuple[str, int, Any]]]:
    strut_calls: list[tuple[str, int, Any]] = []
    monkeypatch.setattr(
        banner_ui, "set_strut", lambda x, v: strut_calls.append(("set", x, v)) or True
    )
    monkeypatch.setattr(banner_ui, "clear_strut", lambda x: strut_calls.append(("clear", x, None)))
    stop_aware = worker or (lambda stop: stop.wait(5))
    holder: list[banner_ui._Banner] = []
    monkeypatch.setattr(
        banner_ui, "run_loop", lambda _core, stop, _interval: stop_aware(holder[0].stop)
    )
    window = FakeWindow(xid, allocated)
    gtk = MagicMock()
    gtk.Window.return_value = window
    monitor = SimpleNamespace(get_geometry=lambda: SimpleNamespace(x=0, width=1920, y=0))
    display = SimpleNamespace(get_primary_monitor=lambda: monitor, get_monitor=lambda _i: monitor)
    gdk = MagicMock()
    gdk.Display.get_default.return_value = display
    args = banner_ui.parse_args([])
    ban = banner_ui._Banner(FakeGlib(), gtk, gdk, MagicMock(), args)
    holder.append(ban)
    return ban, window, strut_calls


def _view(visible: bool) -> Any:
    return SimpleNamespace(visible=visible)


def test_worker_crash_makes_run_return_1_and_clears_the_strut(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def crash(_stop: threading.Event) -> None:
        raise RuntimeError("fetch exploded")

    ban, _window, strut_calls = _make_banner(monkeypatch, worker=crash)
    ban.shown, ban.xid = True, 42
    assert ban.run() == 1
    assert strut_calls == [("clear", 42, None)]


def test_stop_request_via_signal_returns_cleanly_with_the_strut_cleared(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _window, strut_calls = _make_banner(monkeypatch)
    ban.shown, ban.xid = True, 42
    glib = ban.glib
    ban.loop.on_start = lambda: glib.signals[0][1]()
    assert ban.run() == 0
    assert ban.stop.is_set()
    assert len(glib.signals) == 2  # SIGTERM and SIGINT
    assert strut_calls == [("clear", 42, None)]


def test_a_failing_clear_does_not_mask_the_loop_error_and_the_worker_is_joined(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    ban.shown, ban.xid = True, 42

    def failing_clear(_xid: int) -> bool:
        raise OSError("x gone")

    monkeypatch.setattr(banner_ui, "clear_strut", failing_clear)
    ban.loop.raises = ValueError("loop broke")
    with pytest.raises(ValueError, match="loop broke"):
        ban.run()
    assert ban.stop.is_set()
    assert "clearing the strut failed" in capsys.readouterr().err


def test_the_strut_is_cleared_before_the_worker_join(monkeypatch: pytest.MonkeyPatch) -> None:
    order: list[str] = []

    cleared = threading.Event()

    def slow_worker(stop: threading.Event) -> None:
        stop.wait(5)
        cleared.wait(5)  # exits only after the clear; a join-first run() would time out here
        order.append("worker-exit")

    def recording_clear(_xid: int) -> bool:
        order.append("clear")
        cleared.set()
        return True

    ban, _window, _calls = _make_banner(monkeypatch, worker=slow_worker)
    ban.shown, ban.xid = True, 42
    monkeypatch.setattr(banner_ui, "clear_strut", recording_clear)
    ban.loop.on_start = ban.loop.quit  # stop stays unset until run()'s finally block
    ban.run()
    assert order == ["clear", "worker-exit"]  # worker-exit recorded means run() joined it


def test_visible_then_hidden_view_sets_then_clears_the_strut(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, window, strut_calls = _make_banner(monkeypatch, allocated=94)
    ban.view = _view(True)
    ban._render()
    expected = banner_ui.strut_partial(0, 1920, 94)
    assert strut_calls == [("set", 42, expected)]
    assert ban.shown
    assert ban.strut_height == 94

    ban._on_allocate(None, SimpleNamespace(height=94))  # dedupe: same height, no new call
    ban._on_allocate(None, SimpleNamespace(height=banner_ui.ROW_H - 1))  # below ROW_H: ignored
    assert strut_calls == [("set", 42, expected)]

    ban._on_allocate(None, SimpleNamespace(height=120))  # the size settled elsewhere
    assert strut_calls[-1] == ("set", 42, banner_ui.strut_partial(0, 1920, 120))

    ban.view = _view(False)
    ban._render()
    assert strut_calls[-1] == ("clear", 42, None)
    assert not ban.shown
    assert ban.strut_height == 0
    assert window.calls == ["show_all", "hide"]


def test_a_too_small_first_allocation_defers_the_strut(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _window, strut_calls = _make_banner(monkeypatch, allocated=1)
    ban.view = _view(True)
    ban._render()
    assert strut_calls == []
    ban._on_allocate(None, SimpleNamespace(height=60))
    assert strut_calls == [("set", 42, banner_ui.strut_partial(0, 1920, 60))]


def test_non_x11_window_runs_without_a_strut_and_warns_once(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ban, _window, strut_calls = _make_banner(monkeypatch, xid=AttributeError("no get_xid"))
    for visible in (True, False, True, False):
        ban.view = _view(visible)
        ban._render()
    assert strut_calls == []
    assert ban.xid == 0
    assert capsys.readouterr().err.count("no X11 window id") == 1
