"""GTK-free logic of the banner's screen-edge glow (issue #176).

Standard library only, like banner.py: whether the glow shows, its colour, its
pulse and its geometry. shell_runner.banner_glow draws it with GTK and cairo.
"""

from __future__ import annotations

import argparse
import math
import re
from collections.abc import Mapping

from shell_runner.banner import BannerView

ENV_ENABLED = "SHELL_RUNNER_BANNER_GLOW"
ENV_COLOR = "SHELL_RUNNER_BANNER_GLOW_COLOR"
DEFAULT_COLOR = "#FFA000"  # saturated amber
THICKNESS_PX = 20  # composited: gradient from opaque at the edge to transparent inward
PLAIN_RATIO = 0.6  # no compositor: a solid strip, no transparency, this share of the width
MAX_WIDTH_PX = 200
DEFAULT_PULSE_HZ = 1.0
MAX_PULSE_HZ = 10.0
PULSE_PERIOD_S = 1.0 / DEFAULT_PULSE_HZ
PULSE_MIN = 0.4
PULSE_MAX = 1.0
PULSE_INTERVAL_MS = 40
DARK_LIMIT = 0.25  # brightest channel below this: the plain pulse lightens instead of dimming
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


def glow_color(env: Mapping[str, str], flag: str | None = None) -> RGB:
    """--glow-color wins over the environment, which wins over DEFAULT_COLOR."""
    return parse_color(flag if flag is not None else env.get(ENV_COLOR))


def width_arg(value: str) -> int:
    """argparse type of --glow-width: an integer of 1..MAX_WIDTH_PX."""
    try:
        width = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("glow width must be an integer") from None
    if not 1 <= width <= MAX_WIDTH_PX:
        raise argparse.ArgumentTypeError(f"glow width must be between 1 and {MAX_WIDTH_PX}")
    return width


def color_arg(value: str) -> str:
    """argparse type of --glow-color: strict '#RRGGBB' (what Gdk.RGBA.parse accepts too)."""
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", value):
        raise argparse.ArgumentTypeError("glow colour must look like #RRGGBB")
    return value


def pulse_hz_arg(value: str) -> float:
    """argparse type of --glow-pulse-hz: a finite number of 0..MAX_PULSE_HZ (0 = no pulse)."""
    try:
        hertz = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("glow pulse rate must be a number") from None
    # copysign catches -0.0, which "-1e-999" underflows to and 0 <= -0.0 would accept
    if math.copysign(1.0, hertz) < 0 or not math.isfinite(hertz) or hertz > MAX_PULSE_HZ:
        raise argparse.ArgumentTypeError(
            f"glow pulse rate must be between 0 and {MAX_PULSE_HZ:g} Hz"
        )
    return hertz


def plain_width(width: int) -> int:
    """Strip width without a compositor: scaled to PLAIN_RATIO of the composited width."""
    return max(1, round(width * PLAIN_RATIO))


def pulse_opacity(elapsed_s: float, period_s: float = PULSE_PERIOD_S) -> float:
    """Opacity at `elapsed_s` into the pulse: PULSE_MAX at 0, PULSE_MIN at half a period."""
    phase = (1 + math.cos(2 * math.pi * elapsed_s / period_s)) / 2
    return PULSE_MIN + (PULSE_MAX - PULSE_MIN) * phase


def pulse_color(color: RGB, level: float) -> RGB:
    """`color` at `level` (1.0 = full colour): the no-compositor pulse.

    Colours scale toward black; a very dark colour (black stays black) would not visibly
    pulse, so it blends toward white instead, by up to half at the dimmest level. The two
    behaviours are mixed by brightness (all dark below DARK_LIMIT, none above), so
    neighbouring colours give neighbouring results.
    """
    mix = (1.0 - level) * 0.5
    keep = min(1.0, max(color) / DARK_LIMIT)  # 0 = fully dark colour, 1 = bright enough
    red, green, blue = (keep * (c * level) + (1.0 - keep) * (c + (1 - c) * mix) for c in color)
    return (red, green, blue)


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
