"""Command line."""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
from datetime import timedelta
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text

from . import __version__, config, notify, render
from .engine import Engine, mask
from .fix import patch_list
from .http import SourceError
from .models import find_cves, utcnow
from .report import brief
from .store import Store
from .theme import CALM, DIM, EMBER, FLARE, GOOD, MOON, TEXT

COMMANDS = (
    ("watch", "", "Live dashboard. Sweeps every few minutes and sends alerts"),
    ("scan", "", "One sweep, printed as a table"),
    ("patch", "", "What to patch first, and which version fixes it"),
    ("cve", "CVE-2024-3094", "Everything public about one CVE, and the repos that name it"),
    ("inspect", "owner/repo", "Bait check for one repository. Nothing is cloned or run"),
    ("brief", "", "Write a Markdown brief for the team"),
    ("test-alert", "", "Send a sample alert to every channel you set up"),
    ("doctor", "", "Prove that every source still tells the truth"),
    ("init", "", "Create a commented pocturne.toml here"),
)


def help_screen(console: Console) -> None:
    render.banner(console)
    t = Table.grid(padding=(0, 2))
    for name, arg, text in COMMANDS:
        t.add_row(Text.assemble("  pocturne ", (name, f"bold {MOON}"), " ", (arg, CALM)), Text(text, DIM))
    console.print(t)
    console.print(Text("\n  Try  pocturne scan --hours 24   or  pocturne <command> --help\n", DIM))


def parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", metavar="FILE", help="config file (default: ./pocturne.toml if present)")
    common.add_argument("--db", metavar="FILE", default="pocturne.db", help="where to remember things (default: pocturne.db)")
    common.add_argument("--mask", action="store_true", help="hide account and repo names, for screenshots and posts")
    common.add_argument("--no-banner", action="store_true", help="skip the moon")

    p = argparse.ArgumentParser(prog="pocturne", description="A night watch for public exploit code.")
    p.add_argument("--version", action="version", version=f"pocturne {__version__}")
    sub = p.add_subparsers(dest="command", metavar="command")
    texts = {name: text for name, _, text in COMMANDS}

    def add(name: str) -> argparse.ArgumentParser:
        return sub.add_parser(name, parents=[common], help=texts[name], description=texts[name])

    w = add("watch")
    w.add_argument("--replay", metavar="FILE", help="play back a file made by scan --save, without any network access")
    w.add_argument("--pace", type=float, default=1.0, help="replay speed: 2 is half as fast, 0.5 twice as fast")
    s = add("scan")
    s.add_argument("--hours", type=float, default=24, help="how far back to look (default: 24)")
    s.add_argument("--inspect", type=int, default=None, metavar="N", help="look inside at most N repos")
    s.add_argument("--top", type=int, default=25, metavar="N", help="rows to print (default: 25)")
    s.add_argument("--json", action="store_true", help="print JSON instead of a table")
    s.add_argument("--save", metavar="FILE", help="save the sweep for watch --replay")
    t = add("patch")
    t.add_argument("--hours", type=float, default=24, help="how far back to look (default: 24)")
    t.add_argument("--top", type=int, default=25, metavar="N", help="rows to print (default: 25)")
    t.add_argument("--mine", action="store_true", help="only products from the [stack] section of your config")
    c = add("cve")
    c.add_argument("id")
    c.add_argument("--inspect", type=int, default=6, metavar="N", help="look inside at most N repos (default: 6)")
    i = add("inspect")
    i.add_argument("repo", nargs="?", help="owner/repo or a GitHub URL")
    i.add_argument("--sample", action="store_true", help="check a harmless built-in example instead")
    b = add("brief")
    b.add_argument("--hours", type=float, default=24)
    b.add_argument("-o", "--output", metavar="FILE", help="write here instead of the screen")
    add("test-alert")
    add("doctor")
    add("init")
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    console, err = Console(highlight=False), Console(stderr=True, highlight=False)
    args = parser().parse_args(argv)
    if not args.command:
        help_screen(console)
        return 0
    try:
        return asyncio.run(run(args, console, err))
    except config.ConfigError as e:
        err.print(Text(f"Config problem: {e}", FLARE))
        return 2
    except SourceError as e:
        err.print(Text(f"Could not finish. {e}", FLARE))
        return 3
    except KeyboardInterrupt:
        return 130


async def run(args, console: Console, err: Console) -> int:
    if args.command == "init":
        target = Path("pocturne.toml")
        if target.exists():
            err.print(Text("pocturne.toml already exists, so it was left alone.", EMBER))
            return 1
        target.write_text(config.EXAMPLE, "utf-8")
        console.print(Text("Wrote pocturne.toml. Every setting is optional.", GOOD))
        return 0

    if args.command == "watch" and args.replay:
        from .tui import Pocturne, load_replay
        try:
            data = load_replay(args.replay)
        except (OSError, ValueError) as e:
            err.print(Text(f"Cannot replay {args.replay}: {e}", FLARE))
            return 2
        await Pocturne(None, data, args.mask, args.pace).run_async()
        return 0

    quiet = getattr(args, "json", False) or (args.command == "brief" and not args.output)
    if not args.no_banner and not quiet and args.command != "watch":
        render.banner(console)

    colours = {"info": DIM, "good": GOOD, "warn": EMBER, "bad": render.LURE}

    def log(level: str, text: str) -> None:
        err.print(Text(f"  {text}", colours[level]))

    if args.command == "inspect" and (args.sample or not args.repo):
        if not args.sample:
            err.print(Text("Which repository? Try owner/repo, or --sample for a built-in example.", FLARE))
            return 2
        from .sample import specimen
        console.print(Text("  This is a built-in, harmless sample, not a real repository.\n", EMBER))
        render.print_examination(console, specimen())
        return 0

    cfg = config.load(args.config)
    if args.command == "test-alert":
        if not cfg.channels:
            err.print(Text("No channel is set up yet. Run pocturne init, then fill in one of the [alerts] sections.", FLARE))
            return 2
        bad = 0
        for name, opts in cfg.channels.items():
            why = await notify.send(name, opts, notify.test_message())
            bad += bool(why)
            console.print(Text.assemble("  ", ("✕" if why else "●", FLARE if why else GOOD), (f"  {name:<10}", TEXT),
                                        (why or "accepted the test alert", FLARE if why else DIM)))
        return 1 if bad else 0

    store = Store(args.db)
    engine = Engine(cfg, store)
    show = mask if args.mask else (lambda f: f)
    engine.label = lambda f: show(f).repo.full_name
    try:
        if args.command == "watch":
            from .tui import Pocturne
            await Pocturne(engine, masked=args.mask).run_async()
            return 0

        if args.command in ("scan", "brief"):
            canaries = await engine.canaries() if getattr(args, "save", None) else {}
            n = getattr(args, "inspect", None)
            sweep = await engine.sweep(log=log, since=utcnow() - timedelta(hours=args.hours), skip_known=False,
                                       inspect=n if n is not None else (40 if cfg.token else 24))
            found = [show(f) for f in sweep.findings]
            if args.command == "brief":
                text = brief(found, args.hours, sweep.problems)
                if args.output:
                    Path(args.output).write_text(text, "utf-8")
                    console.print(Text(f"  Wrote {args.output}", GOOD))
                else:
                    print(text)
                return 0
            if args.save:
                Path(args.save).write_text(json.dumps({"captured": utcnow().isoformat(timespec="seconds"), "canaries": canaries,
                                                       "findings": [f.to_dict() for f in found]}, indent=1), "utf-8")
            if args.json:
                print(json.dumps({"complete": sweep.complete and not sweep.problems, "problems": sweep.problems,
                                  "findings": [f.to_dict() for f in found]}, indent=2))
                return 0
            console.print(render.scan_table(found, args.top, console.width))
            console.print(render.tally(found))
            if len(found) > args.top:
                console.print(Text(f"  {len(found) - args.top} more, use --top to see them", DIM))
            if not sweep.complete:
                console.print(Text("  GitHub gave partial results, so something may be missing.", EMBER))
            console.print()
            return 0

        if args.command == "patch":
            if args.mine and not cfg.products:
                err.print(Text("--mine needs your products. Run pocturne init, then fill in the [stack] section.", FLARE))
                return 2
            sweep = await engine.sweep(log=log, since=utcnow() - timedelta(hours=args.hours), skip_known=False, inspect=0)
            bugs = patch_list(sweep.findings)
            if args.mine:
                bugs = [f for f in bugs if any(s.code == "STACK" for s in f.heat_reasons)]
            if bugs:
                console.print(render.patch_table(bugs, args.top, console.width))
            else:
                console.print(Text("  Nothing to patch from this window.", GOOD))
            if len(bugs) > args.top:
                console.print(Text(f"  {len(bugs) - args.top} more, use --top to see them", DIM))
            console.print(Text("  Fixed versions come from the public CVE record. pocturne cve <ID> shows the steps and links.", DIM))
            if not sweep.complete:
                console.print(Text("  GitHub gave partial results, so something may be missing.", EMBER))
            console.print()
            return 0

        if args.command == "cve":
            ids = find_cves(args.id)
            if not ids:
                err.print(Text(f"{args.id} does not look like a CVE ID, e.g. CVE-2024-3094", FLARE))
                return 2
            intel, repos, complete = await engine.dossier(ids[0], args.inspect, log)
            render.print_dossier(console, intel, [show(f) for f in repos], complete)
            return 0

        if args.command == "inspect":
            m = re.search(r"(?:github\.com/)?([\w.-]+/[\w.-]+?)(?:\.git)?/?$", args.repo.strip())
            finding = await engine.examine(m[1]) if m else None
            if not finding:
                err.print(Text(f"No public repository found at {args.repo}", FLARE))
                return 1
            render.print_examination(console, show(finding))
            return 0

        ok = render.print_doctor(console, await engine.canaries(), engine.http.quota, store.pending(), list(cfg.channels))
        return 0 if ok else 1
    finally:
        await engine.close()
        store.close()
