"""The live dashboard."""

from __future__ import annotations

import asyncio
import json
import time
from collections import Counter
from copy import deepcopy
from datetime import datetime, timedelta

from rich.console import Group
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import DataTable, Footer, RichLog, Static

from .engine import Engine, mask
from .fix import crowd_of
from .http import SourceError
from .models import Finding, parse_ts, utcnow
from .render import bait_body, fix_body, heat_body, intel_body, tags
from .theme import (CALM, DIM, EMBER, FLARE, GOOD, LURE, MOON, NIGHT, PANEL, RULE, TEXT, age, heat_colour, meter, moon,
                    moon_phase, verdict_text, wordmark)

FILTERS = ("everything", "hot", "exploited", "bait")
SORTS = ("heat", "newest", "bait")
LEVELS = {"info": DIM, "good": GOOD, "warn": EMBER, "bad": LURE}
RECHECK = 6 * 3600  # seconds between known-answer checks while watching
BARS = "▁▂▃▄▅▆▇█"


class Pocturne(App):
    TITLE = "POCTURNE"
    ENABLE_COMMAND_PALETTE = False
    CSS = f"""
    Screen {{ background: {NIGHT}; color: {TEXT}; }}
    #head {{ height: 6; padding: 1 2 0 2; }}
    #moon {{ width: 15; }}
    #mark {{ width: 46; }}
    #tiles {{ width: 1fr; }}
    #body {{ height: 1fr; margin: 0 1; }}
    #feed {{ width: 1fr; height: 100%; scrollbar-size-horizontal: 0; background: {NIGHT}; border: round {RULE}; border-title-color: {MOON}; border-subtitle-color: {DIM}; }}
    #feed:focus {{ border: round #4a5688; }}
    #side {{ width: 54; border: round {RULE}; border-title-color: {MOON}; padding: 0 1; }}
    #side.kev {{ border: round {FLARE}; }}
    #side.bait {{ border: round {LURE}; }}
    #log {{ height: 7; margin: 0 1; background: {NIGHT}; border: round {RULE}; border-title-color: {MOON}; padding: 0 1; }}
    DataTable > .datatable--header {{ background: {NIGHT}; color: {DIM}; text-style: none; }}
    DataTable > .datatable--cursor {{ background: #232b49; }}
    DataTable > .datatable--odd-row, DataTable > .datatable--even-row {{ background: {NIGHT}; }}
    DataTable:focus {{ background-tint: transparent; }}
    DataTable > .datatable--hover {{ background: {PANEL}; }}
    Footer {{ background: {PANEL}; }}
    FooterKey .footer-key--key {{ color: {MOON}; background: {PANEL}; }}
    FooterKey .footer-key--description {{ color: {DIM}; background: {PANEL}; }}
    * {{ scrollbar-size-vertical: 1; scrollbar-color: {RULE}; scrollbar-background: {NIGHT}; }}
    """
    BINDINGS = [
        Binding("r", "sweep", "Sweep now"),
        Binding("f", "filter", "Filter"),
        Binding("s", "sort", "Sort"),
        Binding("m", "mask", "Mask names"),
        Binding("tab", "app.focus_next", "Switch pane"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(self, engine: Engine | None, replay: dict | None = None, masked: bool = False, pace: float = 1.0):
        super().__init__()
        self.engine, self.replay, self.masked, self.pace = engine, replay, masked, pace
        self.items: dict[int, Finding] = {}
        self.masks: dict[int, Finding] = {}
        self.filter, self.order = FILTERS[0], SORTS[0]
        self.next_sweep = 0.0
        self.sweeping = False
        self.kick = asyncio.Event()
        self.dirty = True
        self.order_ids: list[int] = []
        self.captured = parse_ts(replay["captured"]) if replay else None
        if engine:
            engine.label = lambda f: (mask(f) if self.masked else f).repo.full_name

    # the clock stands still in a replay, so ages stay true to the moment of capture
    def now(self) -> datetime:
        return self.captured or utcnow()

    def compose(self) -> ComposeResult:
        with Horizontal(id="head"):
            yield Static(Group(*moon(5, moon_phase(self.now()), NIGHT)), id="moon")
            yield Static(id="mark")
            yield Static(id="tiles")
        with Horizontal(id="body"):
            yield DataTable(id="feed", cursor_type="row", zebra_stripes=False, cell_padding=1)
            with VerticalScroll(id="side"):
                yield Static(id="dossier")
        yield RichLog(id="log", wrap=False, markup=False, max_lines=500)
        yield Footer()

    def on_mount(self) -> None:
        feed = self.query_one("#feed", DataTable)
        for label, width in (("AGE", 4), ("CVE", 16), ("HEAT", 12), ("BAIT", 17), ("WHY", 21), ("REPOSITORY", 24)):
            feed.add_column(label, width=width, key=label)
        self.query_one("#log").border_title = "Night log"
        self.query_one("#side").border_title = "Dossier"
        feed.focus()
        self.set_interval(0.25, self.refresh_feed)
        self.set_interval(1.0, self.refresh_head)
        self.refresh_head()
        self.run_worker(self.play() if self.replay else self.patrol(), exclusive=True)

    # work
    def note(self, level: str, text: str) -> None:
        line = Text(f"{self.now():%H:%M:%S}  ", DIM).append(text, LEVELS.get(level, TEXT))
        self.query_one("#log", RichLog).write(line)

    def found(self, f: Finding) -> None:
        self.items[f.repo.id] = f
        self.masks.pop(f.repo.id, None)
        self.dirty = True

    async def patrol(self) -> None:
        since = (utcnow() - timedelta(hours=self.engine.cfg.lookback_hours)).isoformat()
        for f in self.engine.store.findings(since):
            self.found(f)
        checked = 0.0
        while True:
            self.sweeping = True
            if not checked or time.monotonic() - checked > RECHECK:
                checked = time.monotonic()
                self.note("info", "checking that every source tells the truth")
                for name, (ok, text) in (await self.engine.canaries()).items():
                    self.note("good" if ok else "bad", f"{name}: {text}")
            try:
                await self.engine.sweep(self.found, self.note)
            except SourceError as e:
                self.note("bad", f"sweep failed, nothing was skipped, will retry: {e.reason}")
            self.sweeping = False
            self.next_sweep = time.monotonic() + self.engine.cfg.interval
            self.kick.clear()
            try:
                await asyncio.wait_for(self.kick.wait(), self.engine.cfg.interval)
            except asyncio.TimeoutError:
                pass

    async def play(self) -> None:
        """Show a saved sweep again at a pace people can follow."""
        found = [Finding.from_dict(d) for d in self.replay["findings"]]
        self.note("info", f"replaying a sweep captured {self.captured:%d %b %Y %H:%M} UTC")
        for name, note in self.replay.get("canaries", {}).items():
            await asyncio.sleep(0.25 * self.pace)
            self.note("good" if note[0] else "bad", f"{name}: {note[1]}")
        self.sweeping = True
        await asyncio.sleep(0.6 * self.pace)
        for f in sorted(found, key=lambda f: f.repo.created_at):
            early = deepcopy(f)
            if f.inspected:
                early.signals, early.bait, early.inspected = [], 0, False
            self.found(early)
            await asyncio.sleep(0.09 * self.pace)
        self.note("info", f"{len(found)} new repos, looking inside the hottest")
        for f in sorted(found, key=lambda f: -f.heat):
            if f.inspected:
                await asyncio.sleep(0.28 * self.pace)
                self.found(f)
                if f.bait >= 30:
                    shown = mask(f) if self.masked else f
                    self.note("bad" if f.bait >= 60 else "warn",
                              f"{f.verdict.lower()}: {shown.repo.full_name} ({f.signals[0].title.lower()})")
        self.sweeping = False
        self.note("good", "sweep complete")

    # drawing
    def shown(self, f: Finding) -> Finding:
        if not self.masked:
            return f
        if f.repo.id not in self.masks:
            self.masks[f.repo.id] = mask(f)
        return self.masks[f.repo.id]

    def visible(self) -> list[Finding]:
        keep = {"everything": lambda f: True, "hot": lambda f: f.heat >= 45, "exploited": lambda f: f.kev,
                "bait": lambda f: f.bait >= 30}[self.filter]
        key = {"heat": lambda f: (-f.heat, -f.bait, f.repo.id), "bait": lambda f: (-f.bait, -f.heat, f.repo.id),
               "newest": lambda f: (-(parse_ts(f.repo.created_at) or self.now()).timestamp(), f.repo.id)}[self.order]
        return sorted(filter(keep, self.items.values()), key=key)

    def refresh_feed(self) -> None:
        if not self.dirty:
            return
        self.dirty = False
        feed = self.query_one("#feed", DataTable)
        rows = self.visible()
        # stay on the same repo while rows move, unless the cursor rests on the top row
        chosen = self.order_ids[feed.cursor_row] if 0 < feed.cursor_row < len(self.order_ids) else None
        top = feed.scroll_y
        feed.clear()
        for f in rows:
            s, colour = self.shown(f), heat_colour(f.heat)
            feed.add_row(
                Text(age(parse_ts(f.repo.created_at), self.now()), DIM, justify="right"),
                Text(f.cve or f.via, f"bold {MOON}" if f.heat >= 45 else TEXT),
                meter(f.heat, colour).append(f" {f.heat:>3}", colour),
                verdict_text(f.verdict, f.bait),
                tags(f),
                Text(s.repo.full_name, TEXT if f.heat >= 45 else DIM, overflow="ellipsis", no_wrap=True),
                key=str(f.repo.id))
        self.order_ids = [f.repo.id for f in rows]
        if chosen in self.order_ids:
            feed.move_cursor(row=self.order_ids.index(chosen), animate=False, scroll=False)
            feed.scroll_to(y=top, animate=False)
        feed.border_title = "Sightings"
        feed.border_subtitle = f"{len(rows)} shown, {self.filter}, by {self.order}"
        self.refresh_side()
        self.refresh_head()

    def refresh_side(self) -> None:
        feed, side = self.query_one("#feed", DataTable), self.query_one("#side")
        panel = self.query_one("#dossier", Static)
        if not self.order_ids or feed.cursor_row >= len(self.order_ids):
            panel.update(Text("Nothing here yet.", DIM))
            return
        f = self.shown(self.items[self.order_ids[feed.cursor_row]])
        side.border_title = f.cve or f.via
        side.set_class(f.bait >= 30, "bait")
        side.set_class(f.kev and f.bait < 30, "kev")
        parts = [Text(f.repo.full_name, f"bold {MOON}"),
                 Text(f"{f.kind}, details masked" if f.repo.stars < 0 else
                      f"{f.kind}, {f.repo.language or 'no language'}, {f.repo.stars} stars", DIM)]
        if f.repo.description:
            parts.append(Text(f.repo.description[:200], TEXT))
        parts += [Text(""), Text("BAIT", f"bold {LURE}"), bait_body(f), Text(""), Text("HEAT", f"bold {EMBER}"), heat_body(f)]
        if f.intel:
            if f.intel.state == "PUBLISHED":
                parts += [Text(""), Text("WHAT TO DO", f"bold {GOOD}"), fix_body(f.intel, crowd_of(f))]
            parts += [Text(""), Text("RECORD", f"bold {CALM}"), intel_body(f.intel)]
        panel.update(Group(*parts))

    def refresh_head(self) -> None:
        now = self.now()
        if self.replay:
            state = Text("REPLAY", f"bold {EMBER}").append(f"  captured {now:%d %b %Y %H:%M} UTC", f"not bold {DIM}")
        elif self.sweeping:
            state = Text("● sweeping", GOOD)
        else:
            left = max(0, int(self.next_sweep - time.monotonic()))
            state = Text(f"○ next sweep in {left // 60}:{left % 60:02d}", DIM)
        self.query_one("#mark", Static).update(Group(*wordmark(), Text(), state))

        items = list(self.items.values())
        verdicts = Counter(f.verdict for f in items)
        kev = len({f.cve for f in items if f.kev})
        hot = sum(f.heat >= 45 for f in items)
        bait = verdicts["LIKELY BAIT"] + verdicts["SUSPICIOUS"]
        numbers, labels = Text(), Text()
        for value, label, colour in ((len(items), "repos", MOON), (len({f.cve for f in items if f.cve}), "CVEs", MOON),
                                     (hot, "hot", EMBER), (kev, "exploited", FLARE), (bait, "bait", LURE)):
            numbers.append(f"{value:<11}", f"bold {colour if value else DIM}")
            labels.append(f"{label:<11}", DIM)

        hours = [0] * 24
        for f in items:
            made = parse_ts(f.repo.created_at)
            back = int((now - made).total_seconds() // 3600) if made else 99
            if 0 <= back < 24:
                hours[23 - back] += 1
        peak = max(hours) or 1
        spark = Text("last 24h  ", DIM)
        for n in hours:
            spark.append(BARS[round(n / peak * 7)] if n else "·", CALM if n else RULE)
        health = Text("sources   ", DIM)
        board = ({k: v[0] for k, v in self.replay.get("canaries", {}).items()} if self.replay
                 else {k: h.ok for k, h in self.engine.http.health.items()})
        for name in ("github", "cve records", "cisa kev", "epss", "raw files"):
            ok = board.get(name)
            health.append("● " if ok else "✕ " if ok is False else "○ ", GOOD if ok else FLARE if ok is False else DIM)
            health.append(name + "  ", DIM if ok is not False else FLARE)
        self.query_one("#tiles", Static).update(Group(numbers, labels, spark, health))

    def on_data_table_row_highlighted(self, event) -> None:
        self.refresh_side()

    def on_resize(self) -> None:
        self.call_after_refresh(self.fit_columns)

    def fit_columns(self) -> None:
        """Give the repository column whatever width the others leave over."""
        feed = self.query_one("#feed", DataTable)
        rest = sum(c.width + 2 for k, c in feed.columns.items() if k.value != "REPOSITORY")
        feed.columns["REPOSITORY"].width = max(12, feed.size.width - rest - 3)
        self.dirty = True

    # keys
    def action_sweep(self) -> None:
        self.kick.set()

    def action_filter(self) -> None:
        self.filter = FILTERS[(FILTERS.index(self.filter) + 1) % len(FILTERS)]
        self.dirty = True

    def action_sort(self) -> None:
        self.order = SORTS[(SORTS.index(self.order) + 1) % len(SORTS)]
        self.dirty = True

    def action_mask(self) -> None:
        self.masked = not self.masked
        self.dirty = True


def load_replay(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if "findings" not in data or not parse_ts(data.get("captured")):
        raise ValueError("this is not a file made by: pocturne scan --save")
    return data
