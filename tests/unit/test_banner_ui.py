"""Tests of the banner's non-GTK layer: flags, X11 strut helpers, open_ui, main() exit codes."""

from __future__ import annotations

import ctypes
from unittest.mock import MagicMock

import pytest

from shell_runner import banner_ui, notifier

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


def test_open_ui_failure_is_logged_not_raised(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def failing(argv: list[str]) -> None:
        raise FileNotFoundError("xdg-open")

    monkeypatch.setattr(banner_ui, "open_detached", failing)
    banner_ui.open_ui("http://x/y")
    assert "shell-runner-banner: xdg-open failed" in capsys.readouterr().err
