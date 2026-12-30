"""Tests of the banner's non-GTK layer: flags, X11 strut helpers, open_ui, approve wrapper, main()."""

from __future__ import annotations

import ctypes
import ctypes.util
import dataclasses
import queue
import sys
import threading
import types
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from shell_runner import banner, banner_glow, banner_ui, glow, notifier

DECIDE_SOCK = "/run/user/4242/shell-runner/decide.sock"


@pytest.fixture(autouse=True)
def _decide_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    """tests/conftest.py turns the socket off for the run; the banner needs a path (#183).
    Nothing here ever connects to it."""
    monkeypatch.setenv("SHELL_RUNNER_DECIDE_SOCKET", DECIDE_SOCK)


# --- argparse ----------------------------------------------------------------------


def test_decide_socket_default_comes_from_decide_path() -> None:
    assert banner_ui.parse_args([]).decide_socket == DECIDE_SOCK


def test_decide_socket_flag_wins() -> None:
    args = banner_ui.parse_args(["--decide-socket", "/tmp/x/d.sock"])
    assert args.decide_socket == "/tmp/x/d.sock"


@pytest.mark.parametrize(
    ("env", "flags"),
    [("off", []), ("relative.sock", []), (DECIDE_SOCK, ["--decide-socket", "rel.sock"])],
)
def test_no_usable_decide_socket_exits_2(
    monkeypatch: pytest.MonkeyPatch, env: str, flags: list[str]
) -> None:
    monkeypatch.setenv("SHELL_RUNNER_DECIDE_SOCKET", env)
    with pytest.raises(SystemExit) as exc:
        banner_ui.parse_args(flags)
    assert exc.value.code == 2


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


def test_the_minimum_height_is_one_row() -> None:
    assert banner_ui.ROW_H == 30
    assert not hasattr(banner_ui, "BANNER_H")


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
    seen: list[Any] = []

    def fake(path: str, pid: str, decision: str, *, send: Any = None) -> banner.ApproveResult:
        seen.append(send)
        return sentinel

    def sender(_path: str, _body: bytes, _timeout: float) -> tuple[int, bytes]:
        raise AssertionError("not called by the fake")

    monkeypatch.setattr(banner, "approve", fake)
    assert banner_ui.approve_safely("/approve_pending", "p1", banner.DENY, send=sender) is sentinel
    assert seen == [sender]  # the decision-socket sender is passed through (#183)


def test_the_banner_sends_over_the_decision_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    assert (ban.post_url, ban.trust_url) == (banner.APPROVE_PATH, banner.EXTRA_PATH_DIRS_PATH)
    seen: list[Any] = []

    def fake(path: str, pid: str, decision: str, *, send: Any = None) -> banner.ApproveResult:
        seen.append((path, send))
        return banner.ApproveResult(banner.Outcome.APPLIED)

    monkeypatch.setattr(banner, "approve", fake)
    ban._send("p1", banner.DENY)
    assert seen == [(banner.APPROVE_PATH, ban.send)]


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
        self.timeouts: dict[int, tuple[int, Callable[..., bool], tuple[Any, ...]]] = {}
        self._next_source = 100

    def MainLoop(self) -> FakeLoop:  # noqa: N802  (mirrors GLib.MainLoop)
        return FakeLoop(self)

    def idle_add(self, func: Callable[..., Any], *argv: Any) -> int:
        self.idle.put((func, argv))
        return 1

    def unix_signal_add(self, _priority: int, signum: int, func: Callable[[], bool]) -> int:
        self.signals.append((signum, func))
        return 1

    def timeout_add(self, interval: int, func: Callable[..., bool], *argv: Any) -> int:
        source = self._next_source
        self._next_source += 1

        def once_or_repeat(*args: Any) -> bool:
            keep = func(*args)
            if not keep:  # like GLib: a source whose callback returns False is removed
                self.timeouts.pop(source, None)
            return keep

        self.timeouts[source] = (interval, once_or_repeat, argv)
        return source

    def source_remove(self, source: int) -> bool:
        return self.timeouts.pop(source, None) is not None


class FakeAdjustment:
    def __init__(self, upper: float = 100.0, page: float = 40.0) -> None:
        self.upper, self.page, self.value = upper, page, 0.0

    def get_upper(self) -> float:
        return self.upper

    def get_page_size(self) -> float:
        return self.page

    def get_value(self) -> float:
        return self.value

    def set_value(self, value: float) -> None:
        self.value = value


class FakeWidget:
    """Records the state the banner sets; unknown calls (pack_start, add, ...) are no-ops."""

    def __init__(self, **kwargs: Any) -> None:
        self.label: str = kwargs.get("label", "")
        self.text = ""
        self.visible = False
        self.sensitive = True
        self.tooltip: str | None = None
        self.opacity = 1.0
        self.classes: set[str] = set()
        self.handlers: dict[str, tuple[Callable[..., Any], tuple[Any, ...]]] = {}
        self.adjustment = FakeAdjustment()
        self.recorded: list[tuple[str, tuple[Any, ...]]] = []  # calls not modelled above

    def set_text(self, text: str) -> None:
        self.text = text

    def set_label(self, label: str) -> None:
        self.label = label

    def set_visible(self, visible: bool) -> None:
        self.visible = visible

    def set_sensitive(self, sensitive: bool) -> None:
        self.sensitive = sensitive

    def set_tooltip_text(self, text: str | None) -> None:
        self.tooltip = text

    def set_opacity(self, opacity: float) -> None:
        self.opacity = opacity

    def connect(self, name: str, callback: Callable[..., Any], *argv: Any) -> int:
        self.handlers[name] = (callback, argv)
        return 1

    def get_style_context(self) -> FakeWidget:
        return self

    def add_class(self, name: str) -> None:
        self.classes.add(name)

    def remove_class(self, name: str) -> None:
        self.classes.discard(name)

    def get_hadjustment(self) -> FakeAdjustment:
        return self.adjustment

    def __getattr__(self, name: str) -> Any:
        if name == "recorded":  # not set yet: never recurse during __init__
            raise AttributeError(name)

        def noop(*a: Any, **k: Any) -> None:
            self.recorded.append((name, a))

        return noop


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
        self.connected: list[tuple[str, Callable[..., Any]]] = []
        self.placed: list[tuple[str, int, int]] = []  # (set_size_request|resize|move, a, b)
        self.context = FakeWidget()

    def set_size_request(self, width: int, height: int) -> None:
        self.placed.append(("set_size_request", width, height))

    def resize(self, width: int, height: int) -> None:
        self.placed.append(("resize", width, height))

    def move(self, x: int, y: int) -> None:
        self.placed.append(("move", x, y))

    def get_style_context(self) -> FakeWidget:
        return self.context

    def connect(self, name: str, callback: Callable[..., Any], *_args: Any) -> int:
        self.connected.append((name, callback))
        return len(self.connected)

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
    monitor_geo: tuple[int, int, int] = (0, 1920, 0),  # x, width, y
    css_error: Exception | None = None,
    glow_flags: list[str] | None = None,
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
    gtk.CssProvider.return_value.load_from_data.side_effect = css_error
    for widget in ("Box", "Label", "ScrolledWindow", "EventBox", "Button"):
        getattr(gtk, widget).side_effect = lambda *_a, **kw: FakeWidget(**kw)
    geometry = SimpleNamespace(x=monitor_geo[0], width=monitor_geo[1], y=monitor_geo[2])
    monitor = SimpleNamespace(get_geometry=lambda: geometry)
    display = SimpleNamespace(get_primary_monitor=lambda: monitor, get_monitor=lambda _i: monitor)
    gdk = MagicMock()
    gdk.Display.get_default.return_value = display
    # The glow is off unless a test asks for it (the glow wiring has its own tests).
    args = banner_ui.parse_args(["--no-glow"] if glow_flags is None else glow_flags)
    ban = banner_ui._Banner(FakeGlib(), gtk, gdk, MagicMock(), args)
    holder.append(ban)
    return ban, window, strut_calls


def _row(prompt_id: str = "p1", *, can_reuse: bool = True) -> banner.BannerRow:
    return banner.BannerRow(
        id=prompt_id,
        command=f"echo {prompt_id}",
        tier="T3",
        template="echo *",
        scope_warning=None,
        can_reuse=can_reuse,
        reuse_block_reason=None if can_reuse else "path placeholders",
    )


def _full_view(
    *rows: banner.BannerRow | None,
    more: int = 0,
    unreachable: bool = False,
    ghosts: frozenset[str] = frozenset(),
) -> banner.BannerView:
    padded = (*rows, *([None] * (banner.MAX_ROWS - len(rows))))
    return banner.BannerView(padded, more, unreachable, ghosts)


def _view(visible: bool) -> banner.BannerView:
    return _full_view(_row()) if visible else _full_view()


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
    expected = banner_ui.strut_partial(480, 960, 94)
    assert strut_calls == [("set", 42, expected)]
    assert ban.shown
    assert ban.strut_height == 94

    ban._on_allocate(None, SimpleNamespace(height=94))  # dedupe: same height, no new call
    ban._on_allocate(None, SimpleNamespace(height=banner_ui.ROW_H - 1))  # below ROW_H: ignored
    assert strut_calls == [("set", 42, expected)]

    ban._on_allocate(None, SimpleNamespace(height=120))  # the size settled elsewhere
    assert strut_calls[-1] == ("set", 42, banner_ui.strut_partial(480, 960, 120))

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
    assert strut_calls == [("set", 42, banner_ui.strut_partial(480, 960, 60))]


@pytest.mark.parametrize(
    ("monitor_geo", "x", "width"),
    [
        ((0, 1920, 0), 480, 960),
        ((1920, 1280, 24), 2240, 640),
        ((-1600, 1601, 10), -1200, 800),
        ((0, 1003, 0), 251, 501),  # odd: equal margins left and right, not width // 4
    ],
)
def test_the_banner_is_half_the_monitor_wide_and_centred(
    monkeypatch: pytest.MonkeyPatch, monitor_geo: tuple[int, int, int], x: int, width: int
) -> None:
    ban, window, strut_calls = _make_banner(monkeypatch, allocated=94, monitor_geo=monitor_geo)
    ban.view = _view(True)
    ban._render()
    y = monitor_geo[2]
    assert window.placed == [
        ("set_size_request", width, banner_ui.ROW_H),  # still only a minimum height
        ("resize", width, 1),
        ("move", x, y),
    ]
    assert ban.geo == (x, width, y)
    [(kind, xid, values)] = strut_calls
    assert (kind, xid) == ("set", 42)
    assert values == banner_ui.strut_partial(x, width, y + 94)
    assert values[8:10] == (x, x + width - 1)  # the strut spans only the banner
    assert values[2] == y + 94
    left = x - monitor_geo[0]
    assert abs(left - (monitor_geo[1] - left - width)) <= 1  # centred within one pixel


def test_no_label_can_force_the_window_wider_than_its_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    ellipsize = ban.pango.EllipsizeMode.END
    for slot in ban.slots:
        for label, chars in (
            (slot.source, banner.LABEL_LIMIT + 1),
            (slot.note, banner_ui.NOTE_MAX_CHARS),
        ):
            assert ("set_ellipsize", (ellipsize,)) in label.recorded
            assert ("set_max_width_chars", (chars,)) in label.recorded
    assert banner_ui.NOTE_MAX_CHARS < banner.NOTE_LIMIT
    # the command label is clipped by its scroller instead (no horizontal minimum)
    assert ("set_policy", (ban.gtk.PolicyType.EXTERNAL, ban.gtk.PolicyType.NEVER)) in (
        ban.slots[0].scroller.recorded
    )


def test_the_full_session_label_is_always_the_tooltip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    long_cwd, agent = "/work/" + "p" * 40, "primary"
    ban, _dialogs = _live(
        monkeypatch,
        {**_prompt("p1"), "cwd": long_cwd, "agent_id": agent},
        {**_prompt("p2"), "cwd": "/work/short", "agent_id": agent},
    )
    full = "p" * 40 + " · primary"
    assert ban.slots[0].source.text == full[: banner.LABEL_LIMIT] + "…"
    assert ban.slots[0].source.tooltip == full
    assert ban.slots[1].source.text == "short · primary"
    assert ban.slots[1].source.tooltip == "short · primary"  # set even when nothing was cut


def test_the_session_tooltip_resets_on_reused_and_blank_slots(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _dialogs = _live(
        monkeypatch, {**_prompt("p1"), "cwd": "/w/" + "p" * 40, "agent_id": "primary"}
    )
    assert ban.slots[0].source.tooltip
    ban.view = _full_view(_row("p9"))  # slot reused by a row without a label
    ban._render()
    assert ban.slots[0].source.tooltip is None
    ban.view = _full_view(_with_source_full(_row("p1"), "x" * 5, "y" * 40))
    ban._render()
    assert ban.slots[0].source.tooltip == "y" * 40
    ban.view = _full_view(None, _row("p2"))  # slot 0 blank
    ban._render()
    assert ban.slots[0].source.tooltip is None


def test_the_full_outcome_note_is_its_tooltip_and_resets(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"))
    ban.notes["p1"] = ("n" * banner.NOTE_LIMIT, True)
    ban._render()
    assert ban.slots[0].note.tooltip == "n" * banner.NOTE_LIMIT
    del ban.notes["p1"]
    ban._render()
    assert ban.slots[0].note.tooltip is None


def test_a_short_outcome_note_has_no_tooltip(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"))
    ban.notes["p1"] = ("n" * banner_ui.NOTE_MAX_CHARS, True)  # exactly at the cap: not cut
    ban._render()
    assert ban.slots[0].note.tooltip is None


def test_a_long_outcome_note_tooltip_is_the_full_text(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"))
    long_note = "n" * (banner_ui.NOTE_MAX_CHARS + 1)
    ban.notes["p1"] = (long_note, True)
    ban._render()
    assert ban.slots[0].note.tooltip == long_note


def test_the_note_tooltip_resets_when_a_slot_goes_from_long_to_short(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"))
    ban.notes["p1"] = ("n" * (banner_ui.NOTE_MAX_CHARS + 1), True)
    ban._render()
    assert ban.slots[0].note.tooltip
    ban.notes["p1"] = ("ok", False)
    ban._render()
    assert ban.slots[0].note.tooltip is None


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


# --- rows ------------------------------------------------------------------------------


def _shown(monkeypatch: pytest.MonkeyPatch, view: banner.BannerView) -> banner_ui._Banner:
    ban, _window, _calls = _make_banner(monkeypatch)
    ban.view = view
    ban._render()
    return ban


def test_one_slot_per_row_and_only_the_last_has_the_more_button(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    assert len(ban.slots) == banner.MAX_ROWS
    assert [slot.more is not None for slot in ban.slots] == [False, False, True]
    assert {d: b.label for d, b in ban.slots[0].buttons.items()} == dict(banner_ui.ACTIONS)


def test_rows_fill_slots_in_order_and_blank_slots_stay_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban = _shown(monkeypatch, _full_view(_row("p1"), _row("p2")))
    first, second, third = ban.slots
    assert (first.tier.text, first.command.text) == ("T3", "echo p1")
    assert first.events.tooltip == "echo p1"
    assert second.command.text == "echo p2"
    assert first.content.visible
    assert second.content.visible
    assert not third.content.visible
    assert first.buttons[banner.APPROVE_ONCE].sensitive
    assert first.buttons[banner.DENY].label == "Deny"


def test_template_buttons_follow_can_reuse_and_carry_the_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban = _shown(monkeypatch, _full_view(_row("p1"), _row("p2", can_reuse=False)))
    ok, blocked = ban.slots[0].buttons, ban.slots[1].buttons
    assert ok[banner.APPROVE_TEMPLATE].sensitive
    assert ok[banner.APPROVE_GLOBAL].sensitive
    assert ok[banner.APPROVE_TEMPLATE].tooltip is None
    for decision in banner.TEMPLATE_DECISIONS:
        assert not blocked[decision].sensitive
        assert blocked[decision].tooltip == "path placeholders"
    assert blocked[banner.APPROVE_ONCE].sensitive
    assert blocked[banner.DENY].sensitive


def _with_source(row: banner.BannerRow, source: str) -> banner.BannerRow:
    return dataclasses.replace(row, source=source)


def _with_source_full(row: banner.BannerRow, source: str, full: str) -> banner.BannerRow:
    return dataclasses.replace(row, source=source, source_full=full)


def test_every_slot_starts_with_a_session_label_widget(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    assert all(slot.source is not slot.tier for slot in ban.slots)
    assert len({id(slot.source) for slot in ban.slots}) == banner.MAX_ROWS


def test_the_session_label_is_shown_as_plain_text_and_follows_the_slot_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban = _shown(
        monkeypatch,
        _full_view(
            _with_source(_row("p1"), "proj · primary"),
            _with_source(_row("p2"), "<b>x</b> · a&b"),  # markup is not interpreted
        ),
    )
    assert ban.slots[0].source.text == "proj · primary"
    assert ban.slots[1].source.text == "<b>x</b> · a&b"
    assert ban.slots[0].source.tooltip == "proj · primary"  # always set, even uncut


def test_the_session_label_resets_on_blank_and_reused_slots(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban = _shown(monkeypatch, _full_view(_with_source(_row("p1"), "proj · primary")))
    assert ban.slots[0].source.text == "proj · primary"
    ban.view = _full_view(_row("p9"))  # slot reused by a row without a label
    ban._render()
    assert ban.slots[0].source.text == ""
    ban.view = _full_view(_with_source(_row("p1"), "proj · primary"))
    ban._render()
    ban.view = _full_view(None, _row("p2"))  # slot 0 blank again, window still visible
    ban._render()
    assert ban.slots[0].source.text == ""


def test_a_busy_row_shows_ellipsis_and_locks_its_buttons(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    ban.busy.add("p1")
    ban.view = _full_view(_row("p1"), _row("p2"))
    ban._render()
    assert all(b.label == "…" and not b.sensitive for b in ban.slots[0].buttons.values())
    assert all(b.sensitive for b in ban.slots[1].buttons.values())


def test_a_ghost_row_is_locked_and_shows_its_note(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    ban.notes["p1"] = ("approved", False)
    ban.view = _full_view(_row("p1"), ghosts=frozenset({"p1"}))
    ban._render()
    slot = ban.slots[0]
    assert slot.note.text == "approved"
    assert not any(b.sensitive for b in slot.buttons.values())


def test_error_notes_get_the_error_class_and_lose_it_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    ban.notes["p1"] = ("denied by server", True)
    ban.view = _full_view(_row("p1"))
    ban._render()
    assert "banner-error" in ban.slots[0].note.classes
    ban.notes["p1"] = ("fine", False)
    ban._render()
    assert "banner-error" not in ban.slots[0].note.classes


def test_notes_of_rows_that_left_the_view_are_dropped(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    ban.notes = {"p1": ("a", False), "gone": ("b", True)}
    ban.view = _full_view(_row("p1"))
    ban._render()
    assert ban.notes == {"p1": ("a", False)}


def test_unreachable_greys_every_row_and_labels_the_more_button(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban = _shown(monkeypatch, _full_view(_row("p1"), _row("p2"), unreachable=True))
    for slot in ban.slots[:2]:
        assert slot.box.opacity == 0.5
        assert not any(b.sensitive for b in slot.buttons.values())
    assert ban.slots[1].status.visible
    assert ban.slots[1].status.label == banner.UNREACHABLE_TEXT
    assert not ban.slots[-1].more.visible


def test_the_more_button_shows_the_overflow_count_and_hides_without_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    ban.view = _full_view(_row("p1"), _row("p2"), _row("p3"), more=4)
    ban._render()
    more = ban.slots[-1].more
    assert more.visible
    assert more.sensitive
    assert more.label == "+4 more"
    ban.view = _full_view(_row("p1"), _row("p2"), _row("p3"))
    ban._render()
    assert not more.visible
    assert ban.slots[0].box.opacity == 1.0


def test_a_blank_last_slot_still_dims_its_more_button_and_recovers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    ban.view = _full_view(_row("p1"), unreachable=True)
    ban._render()
    assert ban.slots[-1].box.opacity == 0.5
    ban.view = _full_view(_row("p1"))
    ban._render()
    assert ban.slots[-1].box.opacity == 1.0


def test_blank_slots_and_hide_stop_pans_and_reset_the_scroll(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    ban.view = _full_view(_row("p1"), _row("p2"))
    ban._render()
    for slot in ban.slots[:2]:
        callback, argv = slot.events.handlers["enter-notify-event"]
        callback(slot.events, None, *argv)
        slot.scroller.adjustment.value = 9.0
    ban.view = _full_view(_row("p1"))  # slot 2 goes blank
    ban._render()
    assert ban.slots[1].pan_timer is None
    assert ban.slots[1].scroller.adjustment.value == 0
    assert len(ban.glib.timeouts) == 1
    ban.view = _full_view()
    ban._render()  # hidden
    assert ban.glib.timeouts == {}
    assert ban.slots[0].pan_timer is None
    assert ban.slots[0].scroller.adjustment.value == 0


def test_a_slot_reused_by_another_prompt_stops_its_pan_and_resets_the_scroll(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    ban.view = _full_view(_row("p1"))
    ban._render()
    slot = ban.slots[0]
    callback, argv = slot.events.handlers["enter-notify-event"]
    callback(slot.events, None, *argv)
    slot.scroller.adjustment.value = 9.0
    ban.view = _full_view(_row("p2"))  # p1 left and p2 took the slot in the same update
    ban._render()
    assert slot.pan_timer is None
    assert ban.glib.timeouts == {}
    assert slot.scroller.adjustment.value == 0
    assert slot.row_id == "p2"


def test_slot_visibility_is_right_when_the_window_is_shown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, window, _calls = _make_banner(monkeypatch)
    seen: list[list[bool]] = []
    window.show_all = lambda: seen.append([slot.box.visible for slot in ban.slots])  # type: ignore[method-assign]
    ban.view = _full_view(_row("p1"))
    ban._render()
    assert seen == [[True, False, False]]  # one row: the others are hidden before mapping
    for slot in ban.slots:  # show_all must not re-show a row the render hid
        assert ("set_no_show_all", (True,)) in slot.box.recorded


def test_a_poll_between_the_click_and_the_result_still_leaves_the_outcome_note(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"), _prompt("p2"))
    _fake_approve(monkeypatch, APPLIED)
    _click(ban, 0, banner.APPROVE_ONCE)
    ban._apply(notifier.Snapshot(prompts=(_prompt("p2"),), status="ok"))  # p1 dropped
    _drain_one(ban)  # the worker's result arrives after the poll
    assert ban.view is not None
    assert ban.view.ghosts == frozenset({"p1"})
    assert ban.slots[0].note.text == "✓"


def test_a_failed_strut_write_is_retried_on_the_next_allocation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _window, strut_calls = _make_banner(monkeypatch, allocated=94)
    results = iter([False, True])
    monkeypatch.setattr(
        banner_ui, "set_strut", lambda x, v: strut_calls.append(("set", x, v)) or next(results)
    )
    ban.view = _view(True)
    ban._render()
    assert ban.strut_height == 0  # not cached: the write did not land
    ban._on_allocate(None, SimpleNamespace(height=94))
    assert ban.strut_height == 94
    assert len(strut_calls) == 2


def test_a_raising_strut_write_is_logged_and_not_cached(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ban, _window, _calls = _make_banner(monkeypatch, allocated=94)

    def boom(_xid: int, _values: tuple[int, ...]) -> bool:
        raise RuntimeError("x gone")

    monkeypatch.setattr(banner_ui, "set_strut", boom)
    ban.view = _view(True)
    ban._render()
    assert ban.strut_height == 0
    assert "writing the strut failed" in capsys.readouterr().err


def test_hiding_still_hides_when_the_strut_clear_raises_or_fails(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ban, window, _calls = _make_banner(monkeypatch)
    ban.view = _view(True)
    ban._render()

    def boom(_xid: int) -> bool:
        raise RuntimeError("x gone")

    monkeypatch.setattr(banner_ui, "clear_strut", boom)
    ban.view = _view(False)
    ban._render()
    assert not ban.shown
    assert window.calls[-1] == "hide"
    assert "clearing the strut failed" in capsys.readouterr().err
    ban.view = _view(True)
    ban._render()
    monkeypatch.setattr(banner_ui, "clear_strut", lambda _xid: False)
    ban.view = _view(False)
    ban._render()
    assert not ban.shown
    assert "could not clear the strut" in capsys.readouterr().err


def test_a_monitor_layout_change_moves_the_banner_and_rewrites_the_strut(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, window, strut_calls = _make_banner(monkeypatch, allocated=94)
    ban.view = _view(True)
    ban._render()
    geometry = SimpleNamespace(x=1920, width=1280, y=24)
    monitor = SimpleNamespace(get_geometry=lambda: geometry)
    ban.gdk.Display.get_default.return_value = SimpleNamespace(
        get_primary_monitor=lambda: monitor, get_monitor=lambda _i: monitor
    )
    ban._on_monitors_changed()
    assert ban.geo == (2240, 640, 24)
    assert window.placed[-1] == ("move", 2240, 24)
    assert strut_calls[-1] == ("set", 42, banner_ui.strut_partial(2240, 640, 24 + 94))


def test_a_monitor_layout_change_while_hidden_does_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, window, strut_calls = _make_banner(monkeypatch)
    ban._on_monitors_changed()
    assert window.placed == []
    assert strut_calls == []


def test_the_banner_follows_monitor_changes(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    screen = ban.gdk.Screen.get_default.return_value
    screen.connect.assert_any_call("monitors-changed", ban._on_monitors_changed)


def test_the_glow_rebuilds_on_composited_changed(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    screen = ban.gdk.Screen.get_default.return_value
    screen.connect.assert_any_call("composited-changed", ban._on_composited_changed)
    ban.glow = MagicMock()
    ban._on_composited_changed()
    ban.glow.rebuild.assert_called_once_with()


def test_slots_grow_shrink_and_reset_on_reuse(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    ban.notes = {"p1": ("n1", False), "p2": ("n2", False)}
    ban.view = _full_view(_row("p1"), _row("p2", can_reuse=False))
    ban._render()
    second = ban.slots[1]
    assert second.content.visible
    assert not ban.slots[2].content.visible
    assert second.buttons[banner.APPROVE_TEMPLATE].tooltip == "path placeholders"

    ban.view = _full_view(_row("p1"))
    ban._render()
    assert not second.content.visible

    ban.view = _full_view(_row("p1"), _row("p9"), _row("p3"))
    ban._render()
    assert second.content.visible  # set_visible(True) on a previously blank slot
    assert ban.slots[2].content.visible
    assert second.command.text == "echo p9"
    assert second.note.text == ""
    assert second.events.tooltip == "echo p9"
    assert second.buttons[banner.APPROVE_TEMPLATE].tooltip is None
    assert second.buttons[banner.APPROVE_TEMPLATE].sensitive


def test_the_template_tooltip_clears_when_can_reuse_flips(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    button = ban.slots[0].buttons[banner.APPROVE_GLOBAL]
    ban.view = _full_view(_row("p1", can_reuse=False))
    ban._render()
    assert button.tooltip == "path placeholders"
    assert not button.sensitive
    ban.view = _full_view(_row("p1"))
    ban._render()
    assert button.tooltip is None
    assert button.sensitive


def test_the_more_button_opens_the_pending_prompts_page(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    opened: list[str] = []
    monkeypatch.setattr(banner_ui, "open_ui", opened.append)
    callback, _argv = ban.slots[-1].more.handlers["clicked"]
    callback(ban.slots[-1].more)
    assert opened == [ban.args.ui_url]


# --- one row growing per prompt ----------------------------------------------------------


def _visible_boxes(ban: banner_ui._Banner) -> list[bool]:
    return [slot.box.visible for slot in ban.slots]


def _resizes(window: FakeWindow) -> list[tuple[str, int, int]]:
    return [call for call in window.placed if call[0] == "resize"]


def test_one_prompt_shows_one_slot_and_requests_one_row(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, window, _calls = _make_banner(monkeypatch)
    ban.view = _full_view(_row("p1"))
    ban._render()
    assert _visible_boxes(ban) == [True, False, False]
    assert ("set_size_request", 960, banner_ui.ROW_H) in window.placed


def test_three_prompts_show_three_slots_and_the_more_button(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    ban.view = _full_view(_row("p1"), _row("p2"), _row("p3"), more=2)
    ban._render()
    assert _visible_boxes(ban) == [True, True, True]
    assert ban.slots[-1].more.visible


def test_a_blank_first_slot_stays_visible_and_a_lingering_row_counts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    ban.view = _full_view(None, _row("p2"), ghosts=frozenset({"p2"}))
    ban._render()
    assert _visible_boxes(ban) == [True, True, False]


def test_the_more_button_keeps_its_slot_visible_when_fewer_rows_remain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    ban.view = _full_view(_row("p1"), more=3)  # the server total outran the rows left
    ban._render()
    assert _visible_boxes(ban) == [True, False, True]
    assert ban.slots[-1].more.visible


def _status(ban: banner_ui._Banner) -> list[bool]:
    return [slot.status.visible for slot in ban.slots]


@pytest.mark.parametrize(
    ("count", "boxes", "status"),
    [
        (1, [True, False, False], [True, False, False]),
        (2, [True, True, False], [False, True, False]),
        (3, [True, True, True], [False, False, True]),
    ],
)
def test_unreachable_never_grows_the_banner_and_labels_the_last_visible_slot(
    monkeypatch: pytest.MonkeyPatch, count: int, boxes: list[bool], status: list[bool]
) -> None:
    ban, window, _calls = _make_banner(monkeypatch)
    rows = [_row(f"p{n}") for n in range(count)]
    ban.view = _full_view(*rows, more=2 if count == 3 else 0)
    ban._render()
    assert _status(ban) == [False, False, False]
    resizes = len(_resizes(window))
    ban.view = _full_view(*rows, unreachable=True)
    ban._render()
    assert _visible_boxes(ban) == boxes
    assert _status(ban) == status
    assert not ban.slots[-1].more.visible
    assert "banner-unreachable" in ban.slots[0].box.classes
    assert len(_resizes(window)) == resizes  # the row count did not change
    ban.view = _full_view(*rows, more=2 if count == 3 else 0)
    ban._render()
    assert _visible_boxes(ban) == boxes
    assert _status(ban) == [False, False, False]
    assert ban.slots[-1].more.visible is (count == 3)
    assert "banner-unreachable" not in ban.slots[0].box.classes
    assert len(_resizes(window)) == resizes  # recovery does not resize either


def test_going_from_three_to_one_hides_slots_and_resizes(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, window, _calls = _make_banner(monkeypatch)
    ban.view = _full_view(_row("p1"), _row("p2"), _row("p3"))
    ban._render()
    assert _resizes(window) == [("resize", 960, 1)]  # only the one from _show
    ban.view = _full_view(_row("p1"))
    ban._render()
    assert _visible_boxes(ban) == [True, False, False]
    assert _resizes(window) == [("resize", 960, 1)] * 2
    ban._render()  # unchanged: no further resize
    assert len(_resizes(window)) == 2
    ban.view = _full_view(_row("p1"), _row("p2"))
    ban._render()  # growth resizes too
    assert len(_resizes(window)) == 3
    assert window.placed[-1] == ("resize", 960, 1)  # the x and width stay put: still centred
    assert ban.geo == (480, 960, 0)


def test_the_strut_follows_the_allocation_on_shrink(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _window, strut_calls = _make_banner(monkeypatch, allocated=94)
    ban.view = _full_view(_row("p1"), _row("p2"), _row("p3"))
    ban._render()
    assert ban.strut_height == 94
    ban.view = _full_view(_row("p1"))
    ban._render()
    ban._on_allocate(None, SimpleNamespace(height=banner_ui.ROW_H))
    assert ban.strut_height == banner_ui.ROW_H
    assert strut_calls[-1] == ("set", 42, banner_ui.strut_partial(480, 960, banner_ui.ROW_H))


# --- dark theme ------------------------------------------------------------------------


def _css(ban: banner_ui._Banner) -> str:
    return ban.gtk.CssProvider.return_value.load_from_data.call_args.args[0].decode()


def test_the_css_carries_the_palette(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    css = _css(ban)
    # the provider must also be registered, or the palette never reaches the screen
    ban.gtk.StyleContext.add_provider_for_screen.assert_called_once()
    assert ban.gtk.StyleContext.add_provider_for_screen.call_args.args[1] is (
        ban.gtk.CssProvider.return_value
    )
    for colour in (
        banner_ui.BG,
        banner_ui.ROW_ALT_BG,
        banner_ui.FG,
        banner_ui.SOURCE_FG,
        banner_ui.COMMAND_FG,
        banner_ui.TIER_FG,
        banner_ui.BUTTON_BG,
        banner_ui.BUTTON_BORDER,
        banner_ui.BUTTON_HOVER_BG,
        banner_ui.ONCE_FG,
        banner_ui.DENY_FG,
        banner_ui.REUSE_FG,
        banner_ui.NOTE_FG,
        banner_ui.ERROR_FG,
        banner_ui.MORE_FG,
        banner_ui.MUTED_FG,
    ):
        assert colour in css
    assert "#1e1e2e" in css
    assert "background-image: none" in css
    assert ".banner-error" in css


def test_inner_boxes_are_transparent_so_the_zebra_row_shows() -> None:
    assert ".banner-root box { background-color: transparent; }" in banner_ui.CSS
    assert f".banner-root box.banner-alt {{ background-color: {banner_ui.ROW_ALT_BG}; }}" in (
        banner_ui.CSS
    )
    assert f".banner-root {{ background-color: {banner_ui.BG}" in banner_ui.CSS


def test_a_css_failure_is_logged_and_the_banner_runs_unstyled(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ban, _window, _calls = _make_banner(monkeypatch, css_error=RuntimeError("bad css"))
    ban.gtk.StyleContext.add_provider_for_screen.assert_not_called()
    assert "running unstyled" in capsys.readouterr().err
    ban.view = _full_view(_row("p1"))
    ban._render()
    assert ban.shown


def test_hiding_and_showing_again_restores_the_slot_visibility(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, window, _calls = _make_banner(monkeypatch)

    def show_all() -> None:  # GTK's show_all shows every child again, hidden ones included
        window.calls.append("show_all")
        for slot in ban.slots:
            slot.box.set_visible(True)
            slot.status.set_visible(True)
            if slot.more is not None:
                slot.more.set_visible(True)

    window.show_all = show_all  # type: ignore[method-assign]
    ban.view = _full_view(_row("p1"), _row("p2"), _row("p3"), more=2)
    ban._render()
    ban.view = _full_view()
    ban._render()
    assert not ban.shown
    ban.view = _full_view(_row("p1"))
    ban._render()
    assert ban.shown
    assert _visible_boxes(ban) == [True, False, False]
    assert not ban.slots[-1].more.visible
    assert _status(ban) == [False, False, False]


def test_the_widgets_carry_their_style_classes(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, window, _calls = _make_banner(monkeypatch)
    assert "banner-root" in window.context.classes
    assert "banner-root" in ban.box.classes
    slot = ban.slots[0]
    assert "banner-source" in slot.source.classes
    assert "banner-cmd" in slot.command.classes
    assert "banner-tier" in slot.tier.classes
    assert "banner-note" in slot.note.classes
    assert {d: b.classes for d, b in slot.buttons.items()} == {
        banner.APPROVE_ONCE: {"banner-once"},
        banner.DENY: {"banner-deny"},
        banner.APPROVE_TEMPLATE: {"banner-templ"},
        banner.APPROVE_GLOBAL: {"banner-glob"},
        banner.APPROVE_SCRIPT: {"banner-script"},
        banner.ROUTINE: {"banner-routine"},
        banner.TRUST_PATH: {"banner-trust"},
    }
    assert "banner-more" in ban.slots[-1].more.classes
    assert ban.slots[0].more is None


def test_hovering_pans_the_command_and_leaving_resets_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    slot = ban.slots[0]
    callback, argv = slot.events.handlers["enter-notify-event"]
    callback(slot.events, None, *argv)
    callback(slot.events, None, *argv)  # a second enter must not stack a second timer
    assert len(ban.glib.timeouts) == 1
    interval, step, step_argv = next(iter(ban.glib.timeouts.values()))
    assert interval == banner_ui.PAN_INTERVAL_MS
    assert step(*step_argv) is True
    assert slot.scroller.adjustment.value == banner_ui.PAN_STEP_PX
    leave, leave_argv = slot.events.handlers["leave-notify-event"]
    leave(slot.events, None, *leave_argv)
    assert ban.glib.timeouts == {}
    assert slot.pan_timer is None
    assert slot.scroller.adjustment.value == 0


def test_panning_stops_itself_at_the_end_of_the_text(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    slot = ban.slots[0]
    slot.scroller.adjustment.upper, slot.scroller.adjustment.page = 42.0, 40.0
    slot.pan_timer = 7
    assert ban._pan_step(slot) is False  # limit is 2, one step overshoots and clamps
    assert slot.scroller.adjustment.value == 2.0
    assert slot.pan_timer is None


# --- actions, outcomes and the confirm dialog ------------------------------------------


class FakeArea:
    def __init__(self) -> None:
        self.packed: list[Any] = []

    def pack_start(self, child: Any, *_rest: Any) -> None:
        self.packed.append(child)


class FakeDialog(FakeWidget):
    """gtk.Dialog stand-in: response() emits the connected handler like GTK does."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.area = FakeArea()
        self.buttons: dict[Any, FakeWidget] = {}
        self.destroyed = False

    def add_button(self, label: str, response: Any) -> FakeWidget:
        button = FakeWidget(label=label)
        self.buttons[response] = button
        return button

    def get_content_area(self) -> FakeArea:
        return self.area

    def destroy(self) -> None:
        self.destroyed = True

    def response(self, response: Any) -> None:
        callback, argv = self.handlers["response"]
        callback(self, response, *argv)

    def texts(self) -> list[str]:
        return [child.label for child in self.area.packed]


def _prompt(prompt_id: str, template: str = "echo *") -> dict[str, Any]:
    return {
        "id": prompt_id,
        "raw_cmd": f"echo {prompt_id}",
        "command_tier": 3,
        "normalized_template": template,
    }


def _live(
    monkeypatch: pytest.MonkeyPatch, *prompts: dict[str, Any]
) -> tuple[banner_ui._Banner, list[FakeDialog]]:
    ban, _window, _calls = _make_banner(monkeypatch)
    dialogs: list[FakeDialog] = []

    def make_dialog(**kwargs: Any) -> FakeDialog:
        dialogs.append(FakeDialog(**kwargs))
        return dialogs[-1]

    ban.gtk.Dialog.side_effect = make_dialog
    ban._apply(notifier.Snapshot(prompts=prompts, status="ok"))
    return ban, dialogs


def _click(ban: banner_ui._Banner, index: int, decision: str) -> None:
    button = ban.slots[index].buttons[decision]
    callback, argv = button.handlers["clicked"]
    callback(button, *argv)


def _drain_one(ban: banner_ui._Banner) -> None:
    """Run the next idle callback on this (the main) thread, as the GLib loop would."""
    func, argv = ban.glib.idle.get(timeout=5)
    func(*argv)


def _fake_approve(
    monkeypatch: pytest.MonkeyPatch, result: banner.ApproveResult
) -> list[tuple[threading.Thread, str, str]]:
    calls: list[tuple[threading.Thread, str, str]] = []

    def fake(url: str, prompt_id: str, decision: str, **_kw: Any) -> banner.ApproveResult:
        calls.append((threading.current_thread(), prompt_id, decision))
        return result

    monkeypatch.setattr(banner_ui, "approve_safely", fake)
    return calls


APPLIED = banner.ApproveResult(banner.Outcome.APPLIED)


def test_the_approve_call_runs_on_a_worker_and_only_the_result_crosses_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"))
    calls = _fake_approve(monkeypatch, APPLIED)
    _click(ban, 0, banner.APPROVE_ONCE)
    assert "p1" in ban.busy
    func, argv = ban.glib.idle.get(timeout=5)  # blocks until the worker posts its result
    assert calls[0][0] is not threading.main_thread()
    assert (calls[0][1], calls[0][2]) == ("p1", banner.APPROVE_ONCE)
    assert func == ban._done
    assert argv == ("p1", APPLIED)


def test_the_worker_never_touches_a_widget(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"))
    touched: list[threading.Thread] = []

    def wrap(original: Callable[..., Any]) -> Callable[..., Any]:
        def spy(*a: Any, **k: Any) -> Any:
            touched.append(threading.current_thread())
            return original(*a, **k)

        return spy

    for cls in (FakeWidget, FakeDialog):  # every method, __getattr__ no-ops and connect
        for name, member in list(vars(cls).items()):
            if callable(member) and name != "__init__":
                monkeypatch.setattr(cls, name, wrap(member))

    def spy_set(self: FakeWidget, name: str, value: Any) -> None:
        touched.append(threading.current_thread())
        object.__setattr__(self, name, value)

    monkeypatch.setattr(FakeWidget, "__setattr__", spy_set, raising=False)

    def spy_get(self: Any, name: str) -> Any:
        if not name.startswith("__"):  # plain attribute reads count too
            touched.append(threading.current_thread())
        return object.__getattribute__(self, name)

    for cls in (FakeWidget, FakeDialog):
        monkeypatch.setattr(cls, "__getattribute__", spy_get, raising=False)
    _fake_approve(monkeypatch, APPLIED)
    _click(ban, 0, banner.APPROVE_ONCE)
    _drain_one(ban)
    assert touched
    assert set(touched) == {threading.main_thread()}


def test_a_failing_thread_start_unlocks_the_row_with_an_error_note(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"))
    calls = _fake_approve(monkeypatch, APPLIED)
    logged: list[str] = []
    monkeypatch.setattr(banner, "log", logged.append)

    def refuse(_self: threading.Thread) -> None:
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Thread, "start", refuse)
    _click(ban, 0, banner.APPROVE_ONCE)
    assert ban.busy == set()
    assert ban.approvals == []
    assert calls == []
    assert any("could not start" in line for line in logged)
    slot = ban.slots[0]
    assert slot.note.text == "could not send"
    assert "banner-error" in slot.note.classes
    assert all(b.sensitive and b.label != "…" for b in slot.buttons.values())


def test_run_waits_a_bounded_time_for_in_flight_approvals_after_the_strut_clear(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    order: list[str] = []
    release = threading.Event()
    started = threading.Event()
    ban, _window, _calls = _make_banner(monkeypatch)
    ban.shown, ban.xid = True, 42

    def slow_approve(url: str, prompt_id: str, decision: str, **_kw: Any) -> banner.ApproveResult:
        started.set()
        release.wait(1.0)  # under APPROVE_JOIN_S: a join-first run() sees "approve-done" first
        order.append("approve-done")
        return APPLIED

    def recording_clear(_xid: int) -> bool:
        order.append("clear")
        release.set()
        return True

    monkeypatch.setattr(banner_ui, "approve_safely", slow_approve)
    monkeypatch.setattr(banner_ui, "clear_strut", recording_clear)
    thread = threading.Thread(target=ban._send, args=("p1", banner.APPROVE_ONCE), daemon=True)
    thread.start()
    ban.approvals.append(thread)
    assert started.wait(5)
    ban.loop.on_start = ban.loop.quit
    ban.run()
    assert order == ["clear", "approve-done"]  # run() joined the approve thread after clearing


def test_the_approve_join_is_bounded_in_total(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    timeouts: list[float] = []
    clock = [100.0]

    class Stuck:
        def join(self, timeout: float) -> None:
            timeouts.append(timeout)
            clock[0] += timeout  # a thread that never finishes consumes its whole timeout

    monkeypatch.setattr(banner_ui, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    ban.approvals = [Stuck(), Stuck(), Stuck()]  # type: ignore[list-item]
    ban._join_approvals()
    assert timeouts == [banner_ui.APPROVE_JOIN_S, 0.0, 0.0]
    assert sum(timeouts) <= banner_ui.APPROVE_JOIN_S


def test_a_second_click_on_a_busy_row_sends_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"))
    calls = _fake_approve(monkeypatch, APPLIED)
    _click(ban, 0, banner.APPROVE_ONCE)
    _click(ban, 0, banner.DENY)
    _click(ban, 0, banner.APPROVE_ONCE)
    _drain_one(ban)
    assert ban.glib.idle.empty()
    assert [(c[1], c[2]) for c in calls] == [("p1", banner.APPROVE_ONCE)]


@pytest.mark.parametrize("outcome", sorted(banner.SETTLING_OUTCOMES, key=lambda o: o.value))
def test_settling_outcomes_settle_the_row_and_clear_busy(
    monkeypatch: pytest.MonkeyPatch, outcome: banner.Outcome
) -> None:
    ban, _dialogs = _live(
        monkeypatch, _prompt("p1"), _prompt("p2")
    )  # p2 keeps p1 a lingering ghost
    _fake_approve(monkeypatch, banner.ApproveResult(outcome, "scope"))
    _click(ban, 0, banner.APPROVE_ONCE)
    _drain_one(ban)
    assert ban.busy == set()
    assert ban.view is not None
    assert "p1" in ban.view.ghosts
    assert ban.slots[0].note.text
    assert not ban.slots[0].buttons[banner.APPROVE_ONCE].sensitive
    assert ban.glib.timeouts  # the ghost-expiry re-feed is scheduled


def test_deciding_the_last_visible_row_hides_the_banner_at_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"))
    ban.shown, ban.xid = True, 42
    _fake_approve(monkeypatch, banner.ApproveResult(banner.Outcome.APPLIED, ""))
    _click(ban, 0, banner.APPROVE_ONCE)
    _drain_one(ban)
    assert ban.view is not None
    assert not ban.view.visible
    assert not ban.shown


def test_a_downgraded_last_row_keeps_the_banner_up_for_its_warning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"))
    ban.shown, ban.xid = True, 42
    _fake_approve(monkeypatch, banner.ApproveResult(banner.Outcome.DOWNGRADED, "scope"))
    _click(ban, 0, banner.APPROVE_ONCE)
    _drain_one(ban)
    assert ban.view is not None
    assert ban.view.ghosts == frozenset({"p1"})
    assert ban.shown


@pytest.mark.parametrize("outcome", [banner.Outcome.REFUSED, banner.Outcome.ERROR])
def test_other_outcomes_keep_the_row_actionable_with_a_bounded_error_note(
    monkeypatch: pytest.MonkeyPatch, outcome: banner.Outcome
) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"))
    _fake_approve(monkeypatch, banner.ApproveResult(outcome, "x" * 500))
    _click(ban, 0, banner.APPROVE_ONCE)
    _drain_one(ban)
    assert ban.busy == set()
    assert ban.view is not None
    assert ban.view.ghosts == frozenset()
    slot = ban.slots[0]
    assert 0 < len(slot.note.text) <= banner.NOTE_LIMIT
    assert "banner-error" in slot.note.classes
    assert all(b.sensitive for b in slot.buttons.values())
    assert ban.glib.timeouts == {}


def test_a_crashing_approve_call_surfaces_as_an_actionable_error_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"))

    def boom(*_a: Any, **_k: Any) -> banner.ApproveResult:
        raise RuntimeError("kaboom")

    monkeypatch.setattr(banner, "approve", boom)  # approve_safely stays the real one
    monkeypatch.setattr(banner, "log", lambda _m: None)
    _click(ban, 0, banner.DENY)
    _drain_one(ban)
    assert ban.busy == set()
    assert ban.view is not None
    assert ban.view.ghosts == frozenset()
    assert ban.slots[0].note.text == "internal error"
    assert ban.slots[0].buttons[banner.DENY].sensitive


def test_unreachable_or_ghost_rows_ignore_clicks(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"), _prompt("p2"))
    calls = _fake_approve(monkeypatch, APPLIED)
    ban.view = _full_view(_row("p1"), _row("p2"), ghosts=frozenset({"p2"}))
    _click(ban, 1, banner.APPROVE_ONCE)
    ban.view = _full_view(_row("p1"), unreachable=True)
    _click(ban, 0, banner.APPROVE_ONCE)
    _click(ban, 2, banner.APPROVE_ONCE)  # blank slot
    assert calls == []
    assert ban.busy == set()


@pytest.mark.parametrize("decision", sorted(banner.TEMPLATE_DECISIONS))
@pytest.mark.parametrize(
    "row",
    [
        _row("p1", can_reuse=False),
        banner.BannerRow("p1", "echo p1", "T3", "echo *", None, True, "has a reason"),
    ],
    ids=["can_reuse_false", "reason_set"],
)
def test_a_click_on_a_blocked_template_action_sends_nothing(
    monkeypatch: pytest.MonkeyPatch, decision: str, row: banner.BannerRow
) -> None:
    ban, dialogs = _live(monkeypatch, _prompt("p1"))
    calls = _fake_approve(monkeypatch, APPLIED)
    ban.view = _full_view(row)  # even though the button could still be clicked
    _click(ban, 0, decision)
    assert dialogs == []
    assert calls == []
    assert ban.busy == set()


def test_a_confirm_after_the_row_became_blocked_sends_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, dialogs = _live(monkeypatch, _prompt("p1"))
    calls = _fake_approve(monkeypatch, APPLIED)
    _click(ban, 0, banner.APPROVE_TEMPLATE)
    ban.view = _full_view(_row("p1", can_reuse=False))
    dialogs[0].response(ban.gtk.ResponseType.OK)
    assert calls == []
    assert ban.busy == set()


def test_confirming_the_dialog_sends_the_template_decision(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, dialogs = _live(monkeypatch, _prompt("p1"))
    calls = _fake_approve(monkeypatch, APPLIED)
    _click(ban, 0, banner.APPROVE_TEMPLATE)
    dialog = dialogs[0]
    assert ban.dialog is dialog
    assert ban.dialog_id == "p1"
    assert dialog.texts()[:3] == ["Command: echo p1", "Template: echo *", "→ T2"]
    assert not any("every project" in text for text in dialog.texts())
    dialog.response(ban.gtk.ResponseType.OK)
    _drain_one(ban)
    assert [(c[1], c[2]) for c in calls] == [("p1", banner.APPROVE_TEMPLATE)]
    assert dialog.destroyed
    assert ban.dialog is None
    assert ban.dialog_id == ""


def test_the_global_dialog_warns_and_cancel_sends_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, dialogs = _live(monkeypatch, _prompt("p1"))
    calls = _fake_approve(monkeypatch, APPLIED)
    _click(ban, 0, banner.APPROVE_GLOBAL)
    assert "Applies in every project and to every agent" in dialogs[0].texts()
    dialogs[0].response(ban.gtk.ResponseType.CANCEL)
    assert calls == []
    assert ban.glib.idle.empty()
    assert ban.dialog is None


def test_the_scoped_dialog_names_the_prompts_agent(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = "agent-7"
    ban, dialogs = _live(monkeypatch, {**_prompt("p1"), "agent_id": agent})
    _click(ban, 0, banner.APPROVE_TEMPLATE)
    assert f"Agent: {agent}" in dialogs[0].texts()


def test_only_one_dialog_at_a_time(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, dialogs = _live(monkeypatch, _prompt("p1"), _prompt("p2"))
    _click(ban, 0, banner.APPROVE_TEMPLATE)
    _click(ban, 1, banner.APPROVE_GLOBAL)
    assert len(dialogs) == 1
    assert ban.dialog_id == "p1"


def test_a_prompt_resolved_elsewhere_closes_the_dialog_once_after_a_delay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, dialogs = _live(monkeypatch, _prompt("p1"), _prompt("p2"))
    calls = _fake_approve(monkeypatch, APPLIED)
    _click(ban, 0, banner.APPROVE_TEMPLATE)
    dialog = dialogs[0]
    snapshot = notifier.Snapshot(prompts=(_prompt("p2"),), status="ok")
    ban._apply(snapshot)
    ban._apply(snapshot)  # a second poll must not schedule a second close
    assert ban.dialog_note.text == "resolved elsewhere"
    assert not ban.dialog_confirm.sensitive
    assert len(ban.glib.timeouts) == 1
    interval, close, argv = next(iter(ban.glib.timeouts.values()))
    assert interval == banner_ui.RESOLVED_CLOSE_MS
    assert close(*argv) is False
    assert ban.dialog is None
    assert dialog.destroyed
    assert ban.dialog_timer is None
    assert calls == []  # closing counts as Cancel


def test_a_prompt_missing_from_a_capped_page_does_not_close_the_dialog(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, dialogs = _live(monkeypatch, _prompt("p1"), _prompt("p2"))
    _click(ban, 0, banner.APPROVE_TEMPLATE)
    capped = notifier.Snapshot(prompts=(_prompt("p2"),), status="ok", total=5)
    ban._apply(capped)
    assert ban.glib.timeouts == {}  # no close timer: p1 may still be pending
    assert ban.dialog is dialogs[0]
    assert "may still be pending" in ban.dialog_note.text
    assert not ban.dialog_confirm.sensitive


def test_a_prompt_that_reappears_cancels_the_pending_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, dialogs = _live(monkeypatch, _prompt("p1"), _prompt("p2"))
    _click(ban, 0, banner.APPROVE_TEMPLATE)
    ban._apply(notifier.Snapshot(prompts=(_prompt("p2"),), status="ok"))
    assert len(ban.glib.timeouts) == 1
    ban._apply(notifier.Snapshot(prompts=(_prompt("p1"), _prompt("p2")), status="ok"))
    assert ban.glib.timeouts == {}
    assert ban.dialog_timer is None
    assert ban.dialog is dialogs[0]
    assert ban.dialog_confirm.sensitive
    assert ban.dialog_note.text == ""


def test_closing_a_dialog_removes_its_timer(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, dialogs = _live(monkeypatch, _prompt("p1"), _prompt("p2"))
    _click(ban, 0, banner.APPROVE_TEMPLATE)
    ban._apply(notifier.Snapshot(prompts=(_prompt("p2"),), status="ok"))
    assert len(ban.glib.timeouts) == 1
    dialogs[0].response(ban.gtk.ResponseType.CANCEL)  # the user cancels first
    assert ban.glib.timeouts == {}
    assert ban.dialog_timer is None


def test_a_stale_timer_cannot_close_a_newer_dialog(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, dialogs = _live(monkeypatch, _prompt("p1"), _prompt("p2"))
    _click(ban, 0, banner.APPROVE_TEMPLATE)
    ban._apply(notifier.Snapshot(prompts=(_prompt("p2"),), status="ok"))
    _interval, stale_close, stale_argv = next(iter(ban.glib.timeouts.values()))
    dialogs[0].response(ban.gtk.ResponseType.CANCEL)
    _click(ban, 1, banner.APPROVE_TEMPLATE)  # a newer dialog for p2
    newer = dialogs[1]
    assert ban.dialog is newer
    assert stale_close(*stale_argv) is False  # the old source fires anyway
    assert ban.dialog is newer
    assert not newer.destroyed
    assert ban.dialog_id == "p2"


def test_the_dialog_confirm_follows_reachability(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"))
    _click(ban, 0, banner.APPROVE_TEMPLATE)
    ban._apply(notifier.Snapshot(prompts=(_prompt("p1"),), status="unreachable"))
    assert not ban.dialog_confirm.sensitive
    assert ban.dialog_note.text == banner.UNREACHABLE_NOTE
    ban._apply(notifier.Snapshot(prompts=(_prompt("p1"),), status="ok"))
    assert ban.dialog_confirm.sensitive
    assert ban.dialog_note.text == ""
    assert ban.glib.timeouts == {}


# --- approve_script (issue #153) ---------------------------------------------------------


def _pinned(prompt_id: str) -> dict[str, Any]:
    return {**_prompt(prompt_id), "script_pinned": True}


def test_the_script_action_shows_only_for_pinned_prompts(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _dialogs = _live(monkeypatch, _pinned("p1"), _prompt("p2"))
    pinned, plain = ban.slots[0].buttons, ban.slots[1].buttons
    assert pinned[banner.APPROVE_SCRIPT].visible
    assert pinned[banner.APPROVE_SCRIPT].sensitive
    assert pinned[banner.APPROVE_SCRIPT].label == "Script"
    assert not plain[banner.APPROVE_SCRIPT].visible
    # the other actions and their layout are unchanged
    for decision in (banner.APPROVE_ONCE, banner.DENY, *banner.TEMPLATE_DECISIONS):
        assert plain[decision].sensitive


def test_the_script_action_follows_the_row_when_a_slot_is_reused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _dialogs = _live(monkeypatch, _pinned("p1"))
    button = ban.slots[0].buttons[banner.APPROVE_SCRIPT]
    assert button.visible
    ban._apply(notifier.Snapshot(prompts=(_prompt("p2"),), status="ok"))
    assert not button.visible


def test_confirming_the_script_dialog_sends_approve_script(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, dialogs = _live(monkeypatch, _pinned("p1"))
    calls = _fake_approve(monkeypatch, APPLIED)
    _click(ban, 0, banner.APPROVE_SCRIPT)
    texts = dialogs[0].texts()
    assert texts[:2] == ["Command: echo p1", "Template: echo *"]
    assert any("every agent" in text and "content" in text for text in texts)
    dialogs[0].response(ban.gtk.ResponseType.OK)
    _drain_one(ban)
    assert [(c[1], c[2]) for c in calls] == [("p1", banner.APPROVE_SCRIPT)]


def test_the_script_dialog_lists_each_pinned_file_with_its_own_sha(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pins = {"/w/a.sh": "a" * 64, "/w/b.sh": "b" * 64}
    ban, dialogs = _live(monkeypatch, {**_pinned("p1"), "script_pins": pins})
    _click(ban, 0, banner.APPROVE_SCRIPT)
    [pin_label] = [c for c in dialogs[0].area.packed if "Pinned files:" in c.label]
    assert pin_label.label.splitlines() == [
        "Pinned files:",
        f"/w/a.sh  sha256 {'a' * 12}",
        f"/w/b.sh  sha256 {'b' * 12}",
        banner.FOLDER_PIN_NOTE,
    ]
    assert f"sha256 {'a' * 64}" in pin_label.tooltip  # the full digest is on hover


def test_a_click_on_the_script_action_of_an_unpinned_row_sends_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, dialogs = _live(monkeypatch, _prompt("p1"))
    calls = _fake_approve(monkeypatch, APPLIED)
    _click(ban, 0, banner.APPROVE_SCRIPT)  # hidden, but a stray signal must still be ignored
    assert dialogs == []
    assert calls == []
    assert ban.busy == set()


def test_a_script_confirm_after_the_pin_went_away_sends_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, dialogs = _live(monkeypatch, _pinned("p1"))
    calls = _fake_approve(monkeypatch, APPLIED)
    _click(ban, 0, banner.APPROVE_SCRIPT)
    ban.view = _full_view(_row("p1"))  # the row no longer carries a script pin
    dialogs[0].response(ban.gtk.ResponseType.OK)
    assert calls == []


# --- "Should be routine" (issue #219 phase 2) ---------------------------------------------------


def _routine(prompt_id: str) -> dict[str, Any]:
    return {**_prompt(prompt_id), "routine_eligible": True}


def test_the_routine_action_shows_only_for_eligible_prompts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _dialogs = _live(monkeypatch, _routine("p1"), _prompt("p2"))
    eligible, plain = ban.slots[0].buttons, ban.slots[1].buttons
    assert eligible[banner.ROUTINE].visible
    assert eligible[banner.ROUTINE].sensitive
    assert eligible[banner.ROUTINE].label == "Routine"
    assert eligible[banner.ROUTINE].tooltip == banner_ui.ROUTINE_TOOLTIP
    assert "Records a routine vote" in banner_ui.ROUTINE_TOOLTIP
    assert "nothing runs now" in banner_ui.ROUTINE_TOOLTIP
    assert "otherwise approves this one run" in banner_ui.ROUTINE_TOOLTIP
    assert "Creates no reusable rule" in banner_ui.ROUTINE_TOOLTIP
    assert not plain[banner.ROUTINE].visible
    # the other actions and their layout are unchanged
    for decision in (banner.APPROVE_ONCE, banner.DENY, *banner.TEMPLATE_DECISIONS):
        assert plain[decision].sensitive
    assert [d for d, _label in banner_ui.ACTIONS].index(banner.ROUTINE) > [
        d for d, _label in banner_ui.ACTIONS
    ].index(banner.APPROVE_SCRIPT)


def test_the_routine_action_follows_the_row_when_a_slot_is_reused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _dialogs = _live(monkeypatch, _routine("p1"))
    button = ban.slots[0].buttons[banner.ROUTINE]
    assert button.visible
    ban._apply(notifier.Snapshot(prompts=(_prompt("p2"),), status="ok"))
    assert not button.visible


def test_clicking_routine_sends_the_decision_without_a_dialog(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, dialogs = _live(monkeypatch, _routine("p1"))
    calls = _fake_approve(monkeypatch, APPLIED)
    _click(ban, 0, banner.ROUTINE)
    _drain_one(ban)
    assert dialogs == []  # not a persistent grant: no confirmation
    assert [(c[1], c[2]) for c in calls] == [("p1", banner.ROUTINE)]


def test_a_click_on_the_routine_action_of_an_ineligible_row_sends_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, dialogs = _live(monkeypatch, _prompt("p1"))
    calls = _fake_approve(monkeypatch, APPLIED)
    _click(ban, 0, banner.ROUTINE)  # hidden, but a stray signal must still be ignored
    assert dialogs == []
    assert calls == []
    assert ban.busy == set()


# --- trusting untrusted PATH dirs (issue #157) ---------------------------------------------


def _untrusted(prompt_id: str, *dirs: str) -> dict[str, Any]:
    return {**_prompt(prompt_id), "untrusted_path_dirs": list(dirs)}


def _fake_trust(
    monkeypatch: pytest.MonkeyPatch, result: banner.ApproveResult
) -> list[tuple[str, str, tuple[str, ...]]]:
    calls: list[tuple[str, str, tuple[str, ...]]] = []

    def fake(url: str, prompt_id: str, dirs: tuple[str, ...], **_kw: Any) -> banner.ApproveResult:
        calls.append((url, prompt_id, dirs))
        return result

    monkeypatch.setattr(banner_ui, "trust_safely", fake)
    return calls


def test_the_trust_action_and_note_show_only_for_rows_with_untrusted_dirs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _dialogs = _live(monkeypatch, _untrusted("p1", "/opt/a"), _prompt("p2"))
    flagged, plain = ban.slots[0], ban.slots[1]
    button = flagged.buttons[banner.TRUST_PATH]
    assert button.visible
    assert button.sensitive
    assert button.label == "Trust PATH dir"
    assert flagged.note.text == "approve_script unavailable: untrusted PATH dir(s)"
    assert not plain.buttons[banner.TRUST_PATH].visible
    assert plain.note.text == ""


def test_the_trust_action_follows_the_row_when_a_slot_is_reused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _dialogs = _live(monkeypatch, _untrusted("p1", "/opt/a"))
    button = ban.slots[0].buttons[banner.TRUST_PATH]
    assert button.visible
    ban._apply(notifier.Snapshot(prompts=(_prompt("p2"),), status="ok"))
    assert not button.visible
    assert ban.slots[0].note.text == ""


def test_confirming_the_trust_dialog_posts_the_dirs_and_keeps_the_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, dialogs = _live(monkeypatch, _untrusted("p1", "/opt/a", "/opt/b"))
    calls = _fake_trust(monkeypatch, APPLIED)
    _click(ban, 0, banner.TRUST_PATH)
    texts = dialogs[0].texts()
    assert any("/opt/a" in text for text in texts)
    assert any("/opt/b" in text for text in texts)
    assert any("auto-pinned" in text and "approve_script" in text for text in texts)
    assert calls == []  # nothing is sent before the confirmation
    dialogs[0].response(ban.gtk.ResponseType.OK)
    assert "p1" in ban.busy
    func, argv = ban.glib.idle.get(timeout=5)
    func(*argv)
    assert calls == [(ban.trust_url, "p1", ("/opt/a", "/opt/b"))]
    assert ban.busy == set()
    assert ban.notes["p1"] == (banner.TRUST_DONE_NOTE, False)
    assert ban.view is not None
    assert ban.view.ghosts == frozenset()  # trusting is not a decision: the row stays live


def test_cancelling_the_trust_dialog_sends_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, dialogs = _live(monkeypatch, _untrusted("p1", "/opt/a"))
    calls = _fake_trust(monkeypatch, APPLIED)
    _click(ban, 0, banner.TRUST_PATH)
    dialogs[0].response(ban.gtk.ResponseType.CANCEL)
    assert calls == []
    assert ban.busy == set()


def test_a_refused_trust_shows_the_reason_and_stays_actionable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, dialogs = _live(monkeypatch, _untrusted("p1", "/opt/a"))
    _fake_trust(monkeypatch, banner.ApproveResult(banner.Outcome.REFUSED, "world-writable"))
    _click(ban, 0, banner.TRUST_PATH)
    dialogs[0].response(ban.gtk.ResponseType.OK)
    func, argv = ban.glib.idle.get(timeout=5)
    func(*argv)
    assert ban.notes["p1"] == ("world-writable", True)
    assert ban.slots[0].note.text == "world-writable"
    assert ban.slots[0].buttons[banner.TRUST_PATH].sensitive


def test_a_click_on_the_trust_action_of_a_row_without_dirs_sends_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, dialogs = _live(monkeypatch, _prompt("p1"))
    calls = _fake_trust(monkeypatch, APPLIED)
    _click(ban, 0, banner.TRUST_PATH)  # hidden, but a stray signal must still be ignored
    assert dialogs == []
    assert calls == []
    assert ban.busy == set()


def test_trust_safely_turns_a_crash_into_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: Any, **_kwargs: Any) -> banner.ApproveResult:
        raise RuntimeError("x")

    monkeypatch.setattr(banner, "trust_dirs", boom)
    result = banner_ui.trust_safely("/x", "p1", ("/opt/a",))
    assert result == banner.ApproveResult(banner.Outcome.ERROR, "internal error")


# --- screen-edge glow wiring (issue #176); the GTK strips are covered manually ------------


class GlowSpy:
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self.args = args
        self.kwargs = kwargs
        self.states: list[bool] = []
        self.rebuilds = 0
        self.restacks = 0
        self.forgets = 0

    def set_active(self, active: bool) -> None:
        self.states.append(active)

    def rebuild(self) -> None:
        self.rebuilds += 1

    def restack(self) -> None:
        self.restacks += 1

    def forget_frame(self) -> None:
        self.forgets += 1


def _glowing(
    monkeypatch: pytest.MonkeyPatch, flags: list[str] | None = None
) -> tuple[banner_ui._Banner, list[GlowSpy]]:
    spies: list[GlowSpy] = []

    def make(*args: Any, **kwargs: Any) -> GlowSpy:
        spies.append(GlowSpy(*args, **kwargs))
        return spies[-1]

    monkeypatch.setattr(banner_glow, "EdgeGlow", make)
    monkeypatch.delenv("SHELL_RUNNER_BANNER_GLOW", raising=False)  # an inherited =0 must not win
    ban, _window, _calls = _make_banner(monkeypatch, glow_flags=flags or [])
    return ban, spies


def test_the_glow_gets_a_provider_of_the_shown_banners_xid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, spies = _glowing(monkeypatch)
    provider = spies[0].kwargs["banner_xid"]
    assert provider == ban._banner_xid
    ban.shown = True
    assert provider() == 42  # _make_banner's default xid


def test_the_glow_is_restacked_when_the_banner_is_shown_rendered_and_mapped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, spies = _glowing(monkeypatch)
    spy = spies[0]
    window = ban.window
    handlers = [cb for name, cb in window.connected if name == "map-event"]
    assert handlers == [ban._on_map]  # the real signal is connected, to the real handler
    ban.view = _view(True)
    ban._render()  # shows the banner (the glow was built before it existed) and restacks
    assert ban.shown
    assert spy.restacks >= 2  # once in _show, once at the end of the render
    before = spy.restacks
    ban._render()  # a later render retries: idempotent
    assert spy.restacks == before + 1
    assert handlers[0]() is False  # emit map-event: the event propagates
    assert spy.restacks == before + 2


def test_hiding_the_banner_drops_the_glows_cached_frame(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, spies = _glowing(monkeypatch)
    ban.view = _view(True)
    ban._render()
    forgets = spies[0].forgets
    ban.view = _view(False)
    ban._render()
    assert not ban.shown
    assert spies[0].forgets == forgets + 1


def test_a_failing_glow_restack_never_breaks_a_render(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, spies = _glowing(monkeypatch)

    def boom() -> None:
        raise RuntimeError("x")

    spies[0].restack = boom  # type: ignore[method-assign]
    ban.view = _view(True)
    ban._render()  # must not raise
    assert ban.shown


def test_a_hidden_or_unrealized_banner_has_no_xid(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _spies = _glowing(monkeypatch)
    ban.shown = False  # hidden
    assert ban._banner_xid() is None
    ban.shown = True  # shown but no gdk window yet (withdrawn / not realized)
    ban.window.get_window = lambda: None
    assert ban._banner_xid() is None


def test_no_glow_flag_parses() -> None:
    assert banner_ui.parse_args([]).no_glow is False
    assert banner_ui.parse_args(["--no-glow"]).no_glow is True


def test_glow_option_defaults_and_values() -> None:
    args = banner_ui.parse_args([])
    assert (args.glow_width, args.glow_color, args.glow_pulse_hz) == (20, None, 1.0)
    args = banner_ui.parse_args(
        ["--glow-width", "40", "--glow-color", "#112233", "--glow-pulse-hz", "0"]
    )
    assert (args.glow_width, args.glow_color, args.glow_pulse_hz) == (40, "#112233", 0.0)


@pytest.mark.parametrize(
    "flags",
    [
        ["--glow-width", "0"],
        ["--glow-width", "201"],
        ["--glow-width", "wide"],
        ["--glow-color", "orange"],
        ["--glow-color", "#abc"],
        ["--glow-pulse-hz", "11"],
        ["--glow-pulse-hz", "-1"],
    ],
)
def test_bad_glow_options_are_argparse_errors(
    flags: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exc:
        banner_ui.parse_args(flags)
    assert exc.value.code == 2
    assert "glow" in capsys.readouterr().err


def test_glow_options_reach_the_edge_glow(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(glow.ENV_ENABLED, raising=False)
    monkeypatch.setenv(glow.ENV_COLOR, "#00ff00")  # the flag wins over the env var
    _ban, spies = _glowing(
        monkeypatch, ["--glow-width", "33", "--glow-color", "#0000ff", "--glow-pulse-hz", "2.5"]
    )
    assert spies[0].args[3:] == ((0.0, 0.0, 1.0), 33, 2.5)


def test_the_glow_follows_the_pending_count(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(glow.ENV_ENABLED, raising=False)
    monkeypatch.setenv(glow.ENV_COLOR, "#00ff00")
    ban, spies = _glowing(monkeypatch)
    assert len(spies) == 1
    assert spies[0].args[3] == (0.0, 1.0, 0.0)
    ban.view = _full_view(_row("p1"))
    ban._render()
    ban.view = _full_view(_row("p1"), ghosts=frozenset({"p1"}))  # decided: no longer pending
    ban._render()
    ban.view = _full_view(more=2)  # only overflow
    ban._render()
    assert spies[0].states == [True, False, True]


def test_the_glow_is_rebuilt_on_monitor_changes_and_hidden_on_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(glow.ENV_ENABLED, raising=False)
    ban, spies = _glowing(monkeypatch)
    ban._on_monitors_changed()
    assert spies[0].rebuilds == 1
    ban.loop.on_start = ban.loop.quit
    ban.run()
    assert spies[0].states[-1] is False


@pytest.mark.parametrize(("flags", "env"), [(["--no-glow"], None), ([], "0")])
def test_the_glow_can_be_disabled(
    monkeypatch: pytest.MonkeyPatch, flags: list[str], env: str | None
) -> None:
    if env is None:
        monkeypatch.delenv(glow.ENV_ENABLED, raising=False)
    else:
        monkeypatch.setenv(glow.ENV_ENABLED, env)
    spies: list[GlowSpy] = []
    monkeypatch.setattr(banner_glow, "EdgeGlow", lambda *a: spies.append(GlowSpy(*a)))
    ban, _window, _calls = _make_banner(monkeypatch, glow_flags=flags)
    assert ban.glow is None
    assert spies == []
    ban.view = _full_view(_row("p1"))
    ban._render()  # rendering without a glow is fine


def test_a_failing_glow_never_breaks_a_render(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv(glow.ENV_ENABLED, raising=False)
    ban, spies = _glowing(monkeypatch)

    def boom(_active: bool) -> None:
        raise RuntimeError("no compositor today")

    spies[0].set_active = boom  # type: ignore[method-assign]
    ban.view = _full_view(_row("p1"))
    ban._render()
    assert ban.shown
    assert "edge glow failed" in capsys.readouterr().err


# --- readability: display command, script note, read-only viewer (issue #192) -------------

LONG_TMP = "/tmp/claude-1000/slug/0b8e1c5a-1111-2222-3333-444455556666/scratchpad/x.sh"


def test_the_command_label_is_shortened_and_the_tooltip_is_the_full_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _dialogs = _live(monkeypatch, {**_prompt("p1"), "raw_cmd": f"bash {LONG_TMP}"})
    slot = ban.slots[0]
    assert slot.command.text == "bash /tmp/…/scratchpad/x.sh"
    assert slot.events.tooltip == f"bash {LONG_TMP}"


def test_the_source_tooltip_is_set_even_when_nothing_was_cut(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _dialogs = _live(monkeypatch, {**_prompt("p1"), "cwd": "/work/proj", "agent_id": "main"})
    assert ban.slots[0].source.text == "proj · main"
    assert ban.slots[0].source.tooltip == "proj · main"


def _script_change() -> dict[str, Any]:
    return {
        "approval_id": 19,
        "approved_at": "2026-01-02",
        "changed": ["/w/run.sh"],
        "added": [],
        "removed": [],
    }


def test_the_note_shows_the_script_change_first_and_its_tooltip_lists_the_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ban, _dialogs = _live(monkeypatch, {**_prompt("p1"), "script_change": _script_change()})
    short, full = banner.describe_script_change(_script_change())
    assert ban.slots[0].note.text == short
    assert ban.slots[0].note.tooltip == full
    assert "/w/run.sh" in full
    ban.notes["p1"] = ("approved", False)
    ban._render()
    assert ban.slots[0].note.text == f"{short} · approved"
    assert ban.slots[0].note.tooltip == f"{full}\n\napproved"
    del ban.notes["p1"]
    ban.view = _full_view(_row("p9"))  # slot reused by a row without a change
    ban._render()
    assert ban.slots[0].note.text == ""
    assert ban.slots[0].note.tooltip is None


def _click_command(ban: banner_ui._Banner, index: int = 0, button: int = 1) -> bool:
    events = ban.slots[index].events
    callback, argv = events.handlers["button-press-event"]
    return callback(events, SimpleNamespace(button=button), *argv)


def _viewer_fakes(ban: banner_ui._Banner) -> tuple[MagicMock, MagicMock]:
    viewer, notebook = MagicMock(), MagicMock()
    ban.gtk.Window.return_value = viewer
    ban.gtk.Notebook.return_value = notebook
    return viewer, notebook


def test_the_command_field_listens_for_button_presses(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _window, _calls = _make_banner(monkeypatch)
    events = ban.slots[0].events
    assert "button-press-event" in events.handlers
    assert any(name == "add_events" for name, _a in events.recorded)


def test_clicking_the_command_opens_a_viewer_with_a_tab_per_script(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    one, two = tmp_path / "one.sh", tmp_path / "two.sh"
    one.write_text("echo one\n")
    two.write_text("echo two\n")
    pins = {str(one): "0" * 64, str(two): "1" * 64}
    ban, _dialogs = _live(monkeypatch, {**_prompt("p1"), "script_pins": pins})
    viewer, notebook = _viewer_fakes(ban)
    assert _click_command(ban) is True
    assert notebook.append_page.call_count == 1 + len(pins)
    viewer.set_title.assert_called_with("Read-only view")
    viewer.set_transient_for.assert_called_with(ban.window)
    viewer.show_all.assert_called_once()
    labels = [call.args[1].label for call in notebook.append_page.call_args_list]
    assert labels == ["command", "one.sh", "two.sh"]


def test_a_row_without_scripts_gets_only_the_command_tab(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"))
    _viewer, notebook = _viewer_fakes(ban)
    _click_command(ban)
    assert notebook.append_page.call_count == 1


def test_other_buttons_and_blank_slots_open_no_viewer(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"))
    viewer, _notebook = _viewer_fakes(ban)
    assert _click_command(ban, button=3) is False
    assert _click_command(ban, index=2) is False  # no row in this slot
    viewer.show_all.assert_not_called()


def test_the_viewer_reads_files_through_the_safe_reader_and_never_spawns(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    script = tmp_path / "s.sh"
    script.write_text("echo s\n")
    seen: list[tuple[str, str]] = []
    real = banner.read_for_viewer

    def spy(path: str, pinned: str) -> tuple[str, str, str]:
        seen.append((path, pinned))
        return real(path, pinned)

    monkeypatch.setattr(banner, "read_for_viewer", spy)
    opened: list[str] = []
    monkeypatch.setattr(banner_ui, "open_ui", opened.append)
    ban, _dialogs = _live(monkeypatch, {**_prompt("p1"), "script_pins": {str(script): "p" * 64}})
    _viewer_fakes(ban)
    _click_command(ban)
    for thread in ban.viewer_threads:
        thread.join(timeout=5)
    assert seen == [(str(script), "p" * 64)]
    assert opened == []  # nothing is handed to xdg-open


def test_the_viewer_reads_files_off_the_gtk_thread_and_fills_pages_after(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    script = tmp_path / "s.sh"
    script.write_text("echo s\n")
    readers: list[threading.Thread] = []
    real = banner.read_for_viewer

    def spy(path: str, pinned: str) -> tuple[str, str, str]:
        readers.append(threading.current_thread())
        return real(path, pinned)

    monkeypatch.setattr(banner, "read_for_viewer", spy)
    ban, _dialogs = _live(monkeypatch, {**_prompt("p1"), "script_pins": {str(script): "p" * 64}})
    _viewer_fakes(ban)
    _click_command(ban)
    for thread in ban.viewer_threads:
        thread.join(timeout=5)
    assert readers
    assert threading.main_thread() not in readers
    func, argv = ban.glib.idle.get(timeout=5)
    while func != ban._fill_viewer_page:
        func, argv = ban.glib.idle.get(timeout=5)
    _label, _buffer, text, status = argv
    label, buffer = MagicMock(), MagicMock()
    assert func(label, buffer, text, status) is False
    label.set_text.assert_called_once_with(status)
    buffer.set_text.assert_called_once_with("echo s\n")
    assert "matches" not in status  # the pin given was not the file's hash


def test_the_viewer_says_when_pins_were_left_out(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _dialogs = _live(monkeypatch, {**_prompt("p1"), "script_pins_omitted": 3})
    _viewer, notebook = _viewer_fakes(ban)
    _click_command(ban)
    labels = [call.args[1].label for call in notebook.append_page.call_args_list]
    assert labels == ["command", "more"]


def test_closing_the_viewer_destroys_it(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"))
    viewer, _notebook = _viewer_fakes(ban)
    _click_command(ban)
    callback, argv = next(
        (c.args[1], c.args[2:])
        for c in viewer.connect.call_args_list
        if c.args[0] == "delete-event"
    )
    callback(viewer, None, *argv)
    viewer.destroy.assert_called_once()


def test_a_click_leaves_the_pan_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    ban, _dialogs = _live(monkeypatch, _prompt("p1"))
    _viewer_fakes(ban)
    slot = ban.slots[0]
    enter, argv = slot.events.handlers["enter-notify-event"]
    enter(slot.events, None, *argv)
    timer = slot.pan_timer
    assert timer is not None
    _click_command(ban)
    assert slot.pan_timer == timer
