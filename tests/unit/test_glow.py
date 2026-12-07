"""Tests of the GTK-free screen-edge glow logic (issue #176)."""

from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

import pytest

from shell_runner import banner, glow

AMBER = (1.0, 0xA0 / 255, 0.0)


def _row(prompt_id: str) -> banner.BannerRow:
    return banner.BannerRow(prompt_id, f"echo {prompt_id}", "T3", "echo *", None, True, None)


def _view(
    *rows: banner.BannerRow | None,
    more: int = 0,
    unreachable: bool = False,
    ghosts: frozenset[str] = frozenset(),
) -> banner.BannerView:
    padded = (*rows, *([None] * (banner.MAX_ROWS - len(rows))))
    return banner.BannerView(padded, more, unreachable, ghosts)


# --- visibility --------------------------------------------------------------------------


def test_no_view_or_an_empty_view_shows_no_glow() -> None:
    assert not glow.glow_visible(None)
    assert not glow.glow_visible(_view())


def test_a_pending_row_shows_the_glow() -> None:
    view = _view(_row("p1"))
    assert glow.pending_count(view) == 1
    assert glow.glow_visible(view)


def test_overflow_alone_counts_as_pending() -> None:
    view = _view(more=4)
    assert glow.pending_count(view) == 4
    assert glow.glow_visible(view)


def test_rows_and_overflow_add_up() -> None:
    assert glow.pending_count(_view(_row("a"), _row("b"), _row("c"), more=2)) == 5


def test_decided_ghost_rows_are_not_pending() -> None:
    view = _view(_row("p1"), _row("p2"), ghosts=frozenset({"p1", "p2"}))
    assert glow.pending_count(view) == 0
    assert not glow.glow_visible(view)
    assert glow.glow_visible(_view(_row("p1"), _row("p2"), ghosts=frozenset({"p1"})))


def test_no_glow_while_the_server_is_unreachable() -> None:
    assert not glow.glow_visible(_view(_row("p1"), more=3, unreachable=True))


# --- configuration -----------------------------------------------------------------------


def test_the_glow_is_on_by_default() -> None:
    assert glow.glow_enabled({}, no_glow=False)
    assert glow.glow_enabled({glow.ENV_ENABLED: "1"}, no_glow=False)
    assert glow.glow_enabled({glow.ENV_ENABLED: ""}, no_glow=False)


def test_the_flag_turns_the_glow_off() -> None:
    assert not glow.glow_enabled({}, no_glow=True)
    assert not glow.glow_enabled({glow.ENV_ENABLED: "1"}, no_glow=True)


@pytest.mark.parametrize("value", ["0", "false", "No", " OFF "])
def test_the_env_var_turns_the_glow_off(value: str) -> None:
    assert not glow.glow_enabled({glow.ENV_ENABLED: value}, no_glow=False)


def test_the_default_colour_is_amber() -> None:
    assert glow.DEFAULT_COLOR == "#FFA000"
    assert glow.parse_color(None) == AMBER
    assert glow.glow_color({}) == AMBER


@pytest.mark.parametrize(
    ("text", "rgb"),
    [("#00FF00", (0.0, 1.0, 0.0)), ("ff0000", (1.0, 0.0, 0.0)), (" #0000ff ", (0.0, 0.0, 1.0))],
)
def test_hex_colours_parse(text: str, rgb: tuple[float, float, float]) -> None:
    assert glow.parse_color(text) == rgb
    assert glow.glow_color({glow.ENV_COLOR: text}) == rgb


@pytest.mark.parametrize("text", ["", "red", "#fff", "#12345", "#1234567", "#gggggg", "##ffb000"])
def test_bad_colours_fall_back_to_the_default(text: str) -> None:
    assert glow.parse_color(text) == AMBER


# --- pulse -------------------------------------------------------------------------------


def test_the_pulse_spans_its_bounds() -> None:
    assert glow.pulse_opacity(0.0) == pytest.approx(glow.PULSE_MAX)
    assert glow.pulse_opacity(glow.PULSE_PERIOD_S / 2) == pytest.approx(glow.PULSE_MIN)
    assert glow.pulse_opacity(glow.PULSE_PERIOD_S) == pytest.approx(glow.PULSE_MAX)
    assert (glow.PULSE_MIN, glow.PULSE_MAX, glow.PULSE_PERIOD_S) == (0.4, 1.0, 1.0)
    assert glow.pulse_opacity(0.25, 0.5) == pytest.approx(glow.PULSE_MIN)  # custom period


def test_sizes_and_the_plain_colour_pulse() -> None:
    assert glow.THICKNESS_PX == 20
    assert glow.plain_width(glow.THICKNESS_PX) == 12
    assert glow.plain_width(1) == 1
    assert glow.pulse_color((1.0, 0.5, 0.0), 1.0) == (1.0, 0.5, 0.0)
    assert glow.pulse_color((1.0, 0.5, 0.0), 0.5) == (0.5, 0.25, 0.0)
    assert glow.glow_color({glow.ENV_COLOR: "#00ff00"}, "#0000ff") == (0.0, 0.0, 1.0)


@pytest.mark.parametrize("value", ["1", "20", "200"])
def test_good_widths(value: str) -> None:
    assert glow.width_arg(value) == int(value)


@pytest.mark.parametrize("value", ["0", "-3", "201", "2.5", "x", ""])
def test_bad_widths(value: str) -> None:
    with pytest.raises(argparse.ArgumentTypeError):
        glow.width_arg(value)


@pytest.mark.parametrize("value", ["0", "0.5", "10"])
def test_good_pulse_rates(value: str) -> None:
    assert glow.pulse_hz_arg(value) == float(value)


def test_a_black_glow_still_pulses_without_a_compositor() -> None:
    black = (0.0, 0.0, 0.0)
    assert glow.pulse_color(black, 1.0) == black
    dim = glow.pulse_color(black, glow.PULSE_MIN)
    assert all(channel > 0.2 for channel in dim)
    assert dim != glow.pulse_color(black, 1.0)


def test_the_plain_pulse_is_continuous_across_the_dark_limit() -> None:
    below = glow.pulse_color((0x3F / 255,) * 3, glow.PULSE_MIN)
    above = glow.pulse_color((0x40 / 255,) * 3, glow.PULSE_MIN)
    assert all(abs(a - b) < 0.02 for a, b in zip(below, above, strict=True))
    for level in (1.0, 0.7, glow.PULSE_MIN):  # no jump anywhere on the way up either
        steps = [glow.pulse_color((v / 255,) * 3, level)[0] for v in range(0, 256, 1)]
        assert all(abs(a - b) < 0.03 for a, b in zip(steps, steps[1:], strict=False))


@pytest.mark.parametrize(
    "value",
    ["-1", "10.1", "nan", "inf", "-inf", "1e999", "-1e999", "-1e-999", "-0", "-0.0"]
    + ["fast", "abc", "", " "],
)
def test_bad_pulse_rates(value: str) -> None:
    with pytest.raises(argparse.ArgumentTypeError):
        glow.pulse_hz_arg(value)


@pytest.mark.parametrize("value", ["red", "#fff", "ffa000", "#gggggg", "#FFA0000"])
def test_bad_colour_args(value: str) -> None:
    with pytest.raises(argparse.ArgumentTypeError):
        glow.color_arg(value)


def test_the_pulse_stays_within_bounds() -> None:
    for step in range(400):
        value = glow.pulse_opacity(step * 0.037)
        assert glow.PULSE_MIN - 1e-9 <= value <= glow.PULSE_MAX + 1e-9


# --- geometry ----------------------------------------------------------------------------


def test_edge_rects_cover_the_four_edges_of_a_monitor() -> None:
    rects = glow.edge_rects(1920, 0, 2560, 1440, 6)
    assert set(rects) == set(glow.EDGES)
    assert rects["top"] == (1920, 0, 2560, 6)
    assert rects["bottom"] == (1920, 1434, 2560, 6)
    assert rects["left"] == (1920, 0, 6, 1440)
    assert rects["right"] == (4474, 0, 6, 1440)


@pytest.mark.parametrize(
    ("edge", "vector"),
    [
        ("top", (0.0, 0.0, 0.0, 6.0)),
        ("bottom", (0.0, 6.0, 0.0, 0.0)),
        ("left", (0.0, 0.0, 6.0, 0.0)),
        ("right", (6.0, 0.0, 0.0, 0.0)),
    ],
)
def test_the_gradient_runs_from_the_screen_edge_inward(
    edge: str, vector: tuple[float, float, float, float]
) -> None:
    assert glow.gradient_vector(edge, 6, 6) == vector


# --- import guards -----------------------------------------------------------------------


def test_the_glow_logic_is_stdlib_only() -> None:
    tree = ast.parse(Path(glow.__file__).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert {a.name.split(".")[0] for a in node.names} <= sys.stdlib_module_names
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            assert root in sys.stdlib_module_names or node.module in (
                "__future__",
                "shell_runner.banner",
            ), node.lineno
