"""GTK-free logic of the banner's screen-edge glow (issue #176).

Standard library only, like banner.py: whether the glow shows, its colour, its
pulse and its geometry. shell_runner.banner_glow draws it with GTK and cairo.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping

from shell_runner.banner import BannerView

ENV_ENABLED = "SHELL_RUNNER_BANNER_GLOW"
ENV_COLOR = "SHELL_RUNNER_BANNER_GLOW_COLOR"
DEFAULT_COLOR = "#FFB000"  # amber
THICKNESS_PX = 6  # composited: gradient from opaque at the edge to transparent inward
FALLBACK_THICKNESS_PX = 3  # no compositor: a solid strip, no transparency
PULSE_PERIOD_S = 1.6
PULSE_MIN = 0.35
PULSE_MAX = 0.9
PULSE_INTERVAL_MS = 50
EDGES = ("top", "bottom", "left", "right")
_OFF_VALUES = frozenset({"0", "false", "no", "off"})
_HEX_COLOR = re.compile(r"#?([0-9a-fA-F]{6})")

RGB = tuple[float, float, float]
Rect = tuple[int, int, int, int]  # x, y, width, height


def glow_enabled(env: Mapping[str, str], no_glow: bool) -> bool:
    """On by default; --no-glow or SHELL_RUNNER_BANNER_GLOW=0/false/no/off turns it off."""
    if no_glow:
        return False
    return env.get(ENV_ENABLED, "").strip().lower() not in _OFF_VALUES


def parse_color(text: str | None) -> RGB:
    """'#RRGGBB' (the '#' optional) as 0..1 floats; anything else gives DEFAULT_COLOR."""
    match = _HEX_COLOR.fullmatch(text.strip()) if isinstance(text, str) else None
    digits = match.group(1) if match else DEFAULT_COLOR[1:]
    red, green, blue = (int(digits[i : i + 2], 16) / 255 for i in (0, 2, 4))
    return (red, green, blue)


def glow_color(env: Mapping[str, str]) -> RGB:
    return parse_color(env.get(ENV_COLOR))


def pulse_opacity(elapsed_s: float) -> float:
    """Opacity at `elapsed_s` into the pulse: PULSE_MAX at 0, PULSE_MIN at half a period."""
    phase = (1 + math.cos(2 * math.pi * elapsed_s / PULSE_PERIOD_S)) / 2
    return PULSE_MIN + (PULSE_MAX - PULSE_MIN) * phase


def pending_count(view: BannerView) -> int:
    """Live pending prompts behind the view: shown rows (decided ghosts excluded) + overflow."""
    shown = sum(1 for row in view.slots if row is not None and row.id not in view.ghosts)
    return shown + view.more


def glow_visible(view: BannerView | None) -> bool:
    """Glow while a prompt can be acted on: not before the first poll, not while unreachable."""
    return view is not None and not view.unreachable and pending_count(view) > 0


def edge_rects(x: int, y: int, width: int, height: int, thickness: int) -> dict[str, Rect]:
    """The four strips along a monitor's edges, keyed by EDGES."""
    return {
        "top": (x, y, width, thickness),
        "bottom": (x, y + height - thickness, width, thickness),
        "left": (x, y, thickness, height),
        "right": (x + width - thickness, y, thickness, height),
    }


def gradient_vector(edge: str, width: int, height: int) -> tuple[float, float, float, float]:
    """(x0, y0, x1, y1) of a linear gradient from the screen edge (x0, y0) inward."""
    vectors = {
        "top": (0, 0, 0, height),
        "bottom": (0, height, 0, 0),
        "left": (0, 0, width, 0),
        "right": (width, 0, 0, 0),
    }
    x0, y0, x1, y1 = vectors[edge]
    return (float(x0), float(y0), float(x1), float(y1))
