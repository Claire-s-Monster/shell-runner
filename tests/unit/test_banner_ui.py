"""Tests of the banner's non-GTK layer: flags, X11 strut helpers, open_ui, approve wrapper, main()."""

from __future__ import annotations

import ctypes
import ctypes.util
import sys
import types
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
