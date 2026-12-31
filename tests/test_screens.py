"""Every screen renders, and the dashboard reacts to its keys."""

from pathlib import Path

from rich.console import Console

from pocturne import render
from pocturne.cli import main
from pocturne.models import Finding, Intel, Repo, Signal, utcnow
from pocturne.theme import meter, moon_phase, phase_name
from pocturne.tui import Pocturne

from datetime import datetime, timezone


def findings():
    made = utcnow().isoformat()
    return [
        Finding(Repo(1, "alice/hot-one", created_at=made), "CVE-2026-1111", heat=90, inspected=True,
                intel=Intel("CVE-2026-1111", "PUBLISHED", kev=True, cvss=9.8, epss=0.9, epss_pct=0.99)),
        Finding(Repo(2, "bob/trap", created_at=made), "CVE-2026-2222", heat=20, bait=70, inspected=True,
                signals=[Signal("BINARY", 30, "Binary", "x.exe")], intel=Intel("CVE-2026-2222", "NOT_FOUND")),
        Finding(Repo(3, "carol/quiet", created_at=made), "CVE-2026-3333", intel=Intel("CVE-2026-3333")),
    ]


def test_printed_screens():
    c = Console(width=120, record=True, file=open("nul" if __import__("os").name == "nt" else "/dev/null", "w", encoding="utf-8"))
    render.banner(c)
    c.print(render.scan_table(findings()))
    c.print(render.scan_table(findings(), width=80))
    c.print(render.tally(findings()))
    render.print_dossier(c, findings()[0].intel, findings(), True)
    for f in findings():
        render.print_examination(c, f)
        c.print(render.intel_body(f.intel))
    text = c.export_text()
    for want in ("LIKELY BAIT", "not inspected", "exploited in the wild", "No public record", "could not be reached"):
        assert want in text


async def test_dashboard():
    replay = {"captured": utcnow().isoformat(), "canaries": {"github": [True, "ok"]}, "findings": [f.to_dict() for f in findings()]}
    app = Pocturne(None, replay, pace=0.01)
    async with app.run_test(size=(150, 42)) as pilot:
        await pilot.pause(1.0)
        assert [f.repo.id for f in app.visible()] == [1, 2, 3]
        await pilot.press("f", "f", "f")
        assert [f.repo.id for f in app.visible()] == [2]
        await pilot.press("f", "s", "s")
        assert app.visible()[0].repo.id == 2
        await pilot.press("m")
        await pilot.pause(0.5)
        assert "bob" not in str(app.query_one("#feed").get_row_at(0)[5])


def test_moon():
    assert phase_name(moon_phase(datetime(2024, 1, 25, 17, 54, tzinfo=timezone.utc))) == "full moon"
    assert phase_name(moon_phase(datetime(2024, 4, 8, 18, 21, tzinfo=timezone.utc))) == "new moon"


def test_meter_is_always_the_same_width():
    assert {len(meter(v, "red", 8).plain) for v in range(101)} == {8}


def test_init_does_not_overwrite(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["init"]) == 0 and main(["init"]) == 1
    assert Path("pocturne.toml").read_text("utf-8").startswith("# POCTURNE")
