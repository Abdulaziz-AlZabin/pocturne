"""Colours, meters and the moon."""

from __future__ import annotations

import math
from datetime import datetime, timezone

from rich.color import Color
from rich.style import Style
from rich.text import Text

NIGHT = "#0b0e1a"
PANEL = "#111627"
RULE = "#2a3150"
MOON = "#f2e8c9"
TEXT = "#c9cee3"
DIM = "#7b84a8"
EMBER = "#ff9d4d"
FLARE = "#ff5a4f"
LURE = "#d18bff"
CALM = "#7fb7c9"
GOOD = "#8fd6a3"

WORDMARK = (
    "┏━┓ ┏━┓ ┏━╸ ╺┳╸ ╻ ╻ ┏━┓ ┏┓╻ ┏━╸",
    "┣━┛ ┃ ┃ ┃    ┃  ┃ ┃ ┣┳┛ ┃┗┫ ┣╸ ",
    "╹   ┗━┛ ┗━╸  ╹  ┗━┛ ╹┗╸ ╹ ╹ ┗━╸",
)


def blend(a: str, b: str, t: float) -> str:
    ca, cb = Color.parse(a).triplet, Color.parse(b).triplet
    return "#" + "".join(f"{round(x + (y - x) * t):02x}" for x, y in zip(ca, cb))


def wordmark() -> list[Text]:
    rows = []
    for line in WORDMARK:
        row = Text()
        for i, ch in enumerate(line):
            row.append(ch, Style(color=blend(MOON, "#8f9bd6", i / len(line)), bold=True))
        rows.append(row)
    return rows


def meter(value: int, colour: str, width: int = 8) -> Text:
    """A thin bar in half cells. Full blocks would melt together down a column."""
    full, half = divmod(round(value / 100 * width * 2), 2)
    bar = "━" * full + ("╸" if half else "")
    return Text.assemble((bar, colour), ("─" * (width - len(bar)), RULE))


def heat_colour(heat: int) -> str:
    return FLARE if heat >= 70 else EMBER if heat >= 45 else blend(DIM, EMBER, 0.45) if heat >= 25 else DIM


def verdict_text(verdict: str, bait: int) -> Text:
    if verdict == "LIKELY BAIT":
        return Text(f"▲ LIKELY BAIT {bait}", f"bold {LURE}")
    if verdict == "SUSPICIOUS":
        return Text(f"△ suspicious {bait}", LURE)
    if verdict == "NO RED FLAGS":
        return Text("· no red flags" + (f" {bait}" if bait else ""), CALM)
    return Text("? not inspected", DIM)


def moon_phase(when: datetime | None = None) -> float:
    """0 is new, 0.5 is full. Mean-cycle arithmetic, good to about half a day."""
    when = when or datetime.now(timezone.utc)
    new_moon = datetime(2000, 1, 6, 18, 14, tzinfo=timezone.utc)
    return ((when - new_moon).total_seconds() / 86400 % 29.530588853) / 29.530588853


def phase_name(phase: float) -> str:
    names = ("new moon", "waxing crescent", "first quarter", "waxing gibbous",
             "full moon", "waning gibbous", "last quarter", "waning crescent")
    return names[int(phase * 8 + 0.5) % 8]


CRATERS = ((-0.35, -0.3, 0.22), (0.25, 0.1, 0.28), (-0.15, 0.45, 0.18), (0.45, -0.45, 0.13), (-0.55, 0.15, 0.12))


def _pixel(x: float, y: float, phase: float) -> str | None:
    r2 = x * x + y * y
    if r2 > 1:
        return None
    # longitude of the sun relative to the viewer decides which side is lit
    angle = 2 * math.pi * phase
    light = math.sqrt(1 - r2) * -math.cos(angle) + x * math.sin(angle)
    shade = max(0.0, min(1.0, light * 2.2 + 0.05))
    if any((x - cx) ** 2 + (y - cy) ** 2 < cr * cr for cx, cy, cr in CRATERS):
        shade *= 0.8
    return blend("#1c2238", MOON, shade)


def moon(rows: int = 5, phase: float | None = None, bg: str | None = None) -> list[Text]:
    """Tonight's moon, drawn two pixels per cell with half blocks."""
    phase = moon_phase() if phase is None else phase
    size, width = rows * 2, round(rows * 2.3)  # terminal cells are a little taller than 2:1

    def shade(col: int, half: int) -> str | None:
        """Average a few samples so the edge and the shadow line stay soft."""
        spots = [_pixel((col + i / 4) / width * 2 - 1, (half + j / 4) / size * 2 - 1, phase)
                 for i in (0.5, 1.5, 2.5, 3.5) for j in (0.5, 1.5, 2.5, 3.5)]
        lit = [Color.parse(s).triplet for s in spots if s]
        if len(lit) < 8:
            return None
        return "#" + "".join(f"{round(sum(channel) / len(lit)):02x}" for channel in zip(*lit))

    out = []
    for row in range(rows):
        line = Text()
        for col in range(width):
            top, bottom = shade(col, row * 2), shade(col, row * 2 + 1)
            if top and bottom:
                line.append("▀", Style(color=top, bgcolor=bottom))
            elif top:
                line.append("▀", Style(color=top, bgcolor=bg))
            elif bottom:
                line.append("▄", Style(color=bottom, bgcolor=bg))
            else:
                line.append(" ", Style(bgcolor=bg))
        out.append(line)
    return out


def age(then: datetime | None, now: datetime | None = None) -> str:
    if not then:
        return "?"
    s = ((now or datetime.now(timezone.utc)) - then).total_seconds()
    return "now" if s < 60 else f"{int(s // 60)}m" if s < 3600 else f"{int(s // 3600)}h" if s < 172800 else f"{int(s // 86400)}d"
