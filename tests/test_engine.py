import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from conftest import iso, record, repo

from pocturne import notify
from pocturne.config import Config, ConfigError, load
from pocturne.engine import mask
from pocturne.http import SourceError
from pocturne.models import Finding, Intel, Repo, Signal
from pocturne.report import brief
from pocturne.store import Store

C = "CVE-2026-1111"
HOOK = {"dingtalk": {"webhook": "https://hook.example/x?a=1"}}


async def test_sweep_end_to_end(world, make):
    world.repos = [repo(1, "a/CVE-2026-1111"), repo(2, "b/tool", "nothing to do with it")]
    world.records[C], world.kev[C], world.epss[C] = record(C), {}, 0.5
    r = await make().sweep()
    assert [f.repo.id for f in r.findings] == [1]
    f = r.findings[0]
    assert f.kev and f.inspected and f.heat == 40 + 12 + 20


# One test for each way the original project loses alerts

async def test_repo_without_description_is_reported(world, make):
    world.repos = [repo(1, "friend/new-tool", None)]
    world.repos[0]["description"] = None
    r = await make(Config(users=["friend"])).sweep()
    assert r.findings[0].via == "user:friend"


async def test_time_window_is_utc_and_not_a_calendar_day(world, make):
    await make().sweep(since=datetime(2026, 5, 1, 23, 30, tzinfo=timezone.utc))
    q = next(r.url.params["q"] for r in world.requests if r.url.path == "/search/repositories")
    assert "created:>=2026-05-01T23:30:00Z" in q


async def test_prolific_owner_is_never_muted(world, make):
    e = make()
    for n in range(1, 8):
        world.repos = [repo(i, f"busy/CVE-2026-{1000 + i}") for i in range(1, n + 1)]
        assert len((await e.sweep()).findings) == 1


async def test_keyword_repo_that_names_a_cve_is_kept(world, make):
    world.repos = [repo(1, "a/CVE-2026-1111-beacon")]
    assert len((await make(Config(keywords=["beacon"])).sweep()).findings) == 1


async def test_failed_alert_stays_queued_then_goes_out(world, make, monkeypatch):
    world.repos, world.records[C], world.kev[C] = [repo(1, "a/CVE-2026-1111")], record(C), {}
    real = httpx.AsyncClient
    monkeypatch.setattr(notify.httpx, "AsyncClient", lambda **k: real(transport=httpx.MockTransport(world)))
    e = make(Config(channels=HOOK))
    world.accept_posts = False  # DingTalk says "200 OK" and refuses in the body
    await e.sweep()
    assert e.store.pending() == 1
    world.accept_posts = True
    e.store.db.execute("UPDATE outbox SET next_try = 0")
    await e.sweep()
    await e.sweep()
    assert e.store.pending() == 0
    assert sum(r.method == "POST" for r in world.requests) == 2


async def test_source_that_moved_is_an_error_not_a_no(world, make):
    world.repos, world.moved = [repo(1, "a/CVE-2026-1111")], {"cveawg.mitre.org"}
    e = make()
    f = (await e.sweep()).findings[0]
    assert f.intel.state == "UNKNOWN"
    assert "moved from cveawg.mitre.org" in e.http.health["cve records"].note


# The rest

async def test_canaries_catch_a_source_that_answers_nonsense(world, make):
    out = await make().canaries()
    assert out["cve records"][0] is False and out["epss"][0] is False and out["github"][0] is False


async def test_kev_outage_is_unknown_not_no(world, make):
    world.repos, world.records[C], world.down = [repo(1, "a/CVE-2026-1111")], record(C), {"www.cisa.gov"}
    assert (await make().sweep()).findings[0].intel.kev is None


async def test_watermark_waits_for_a_complete_search(world, make):
    e = make()
    world.incomplete = True
    await e.sweep()
    assert e.store.meta("watermark") is None
    world.incomplete = False
    await e.sweep()
    assert e.store.meta("watermark")
    world.down = {"api.github.com"}
    before = e.store.meta("watermark")
    with pytest.raises(SourceError):
        await e.sweep()
    assert e.store.meta("watermark") == before


async def test_low_quota_defers_inspection_to_the_next_sweep(world, make):
    world.repos = [repo(i, f"o{i}/CVE-2026-{1000 + i}") for i in range(1, 13)]
    world.core_left = 9
    e = make()
    first = await e.sweep()
    assert 0 < sum(f.inspected for f in first.findings) < 12
    world.core_left = 1000
    await e.sweep()
    assert not e.store.findings(uninspected=True)


async def test_repo_that_changes_is_inspected_again(world, make):
    world.repos = [repo(1, "a/CVE-2026-1111", pushed_at="one")]
    world.records[C] = record(C)
    e = make()
    assert (await e.sweep()).findings[0].bait == 0
    world.trees["a/CVE-2026-1111"] = ["README.md", "x.py", "setup.exe"]
    await e.sweep()
    assert e.store.findings()[0].bait == 0  # same push time, so nothing was spent on it
    world.repos[0]["pushed_at"] = "two"
    await e.sweep()
    assert e.store.findings()[0].signals[0].code == "BINARY"


async def test_scan_reuses_earlier_inspections(world, make):
    world.repos = [repo(1, "a/CVE-2026-1111", pushed_at="one")]
    e = make()
    await e.sweep(skip_known=False)
    spent = world.core_left
    assert (await e.sweep(skip_known=False)).findings[0].inspected and world.core_left == spent


async def test_spent_quota_is_said_once_and_is_not_an_outage(world, make):
    world.repos = [repo(i, f"o{i}/CVE-2026-{1000 + i}") for i in range(1, 9)]
    world.core_left, said = 0, []
    e = make()
    await e.sweep(log=lambda level, text: said.append(text))
    assert sum("quota" in s for s in said) == 1 and e.http.health["github"].ok
    assert not any("/git/trees" in r.url.path for r in world.requests)


async def test_growing_crowd_reheats_known_findings(world, make):
    world.records[C] = record(C, 8.0)
    e = make()
    world.repos = [repo(1, "a/CVE-2026-1111")]
    assert (await e.sweep()).findings[0].heat == 16
    world.repos = [repo(i, f"o{i}/CVE-2026-1111") for i in range(1, 7)]
    await e.sweep()
    assert {f.heat for f in e.store.findings()} == {36}


async def test_token_goes_only_to_the_github_api(world, make):
    world.repos, world.records[C] = [repo(1, "a/CVE-2026-1111")], record(C)
    await make(token="secret").sweep()
    seen = {r.url.host for r in world.requests if "authorization" in r.headers}
    assert seen == {"api.github.com"} and len({r.url.host for r in world.requests}) >= 4


def test_mask_removes_what_identifies_a_repo():
    f = Finding(Repo(77, "RealPerson/CVE-2026-1111-kit", "by RealPerson", "https://github.com/RealPerson/x",
                     "2026-12-30T11:22:33Z", stars=1234, pushed_at="2026-12-30T11:25:44Z"), C, via="user:RealPerson",
                signals=[Signal("BINARY", 30, "Binary", "tools/odd-name.exe")], heat_reasons=[Signal("STARS", 5, "1234 stars already")])
    text = json.dumps(mask(f).to_dict()).lower()
    for secret in ("realperson", "odd-name", "1234", "22:33", "25:44", "77,"):
        assert secret not in text
    assert f.repo.owner == "RealPerson"


def test_alert_text_cannot_ping_or_link():
    f = Finding(Repo(1, "a/b", url="https://github.com/a/b"), C, intel=Intel(C, title="@everyone https://evil.example"))
    msg = notify.message(f)
    # The fields keep one real link, the repository's own, so it can be matched against proxy logs.
    assert msg["facts"]["repos"][0].pop("url") == "https://github.com/a/b"
    text = json.dumps(msg, ensure_ascii=False)
    assert "@everyone" not in text and "https://" not in text


def test_every_channel_builds():
    opts = {"webhook": "https://h.example/?t=1", "token": "t", "chat_id": "1", "url": "https://u.example", "secret": "s"}
    for name in ("slack", "discord", "telegram", "dingtalk", "feishu", "ntfy", "webhook"):
        url, kwargs = notify.build(name, opts, {"title": "T", "lines": ["x"]})
        httpx.Request("POST", url, **kwargs)


def test_brief_says_when_it_is_incomplete():
    assert "This brief is incomplete" in brief([], 24, ["github: HTTP 503"])


def test_config(tmp_path, monkeypatch):
    from pocturne.config import EXAMPLE
    p = tmp_path / "p.toml"
    p.write_text(EXAMPLE, "utf-8")
    assert load(str(p)).interval == 300
    p.write_text('[alerts.slack]\nwebhook = "env:NOPE_X"', "utf-8")
    with pytest.raises(ConfigError, match="NOPE_X"):
        load(str(p))
    monkeypatch.setenv("NOPE_X", "https://h")
    assert load(str(p)).channels["slack"]["webhook"] == "https://h"


def test_quotes_in_names_do_not_break_the_store():
    s = Store()
    s.save(Finding(Repo(1, "a/b'); DROP TABLE findings;--"), C, first_seen=iso(hours=1)))
    assert s.known_ids() == {1}


def test_expired_cache_is_ignored():
    s = Store()
    s.cache_put("k", "v", -1)
    assert s.cache_get("k") is None


# One alert per bug
def queued(e):
    return [json.loads(r["message"]) for r in e.store.db.execute("SELECT message FROM outbox ORDER BY id")]


@pytest.fixture
def quiet(monkeypatch):
    async def nothing(store, cfg):
        return 0, 0

    monkeypatch.setattr(notify, "flush", nothing)


def alerting(**kw):
    return Config(channels={"webhook": {"url": "https://hook.example/"}}, **kw)


async def test_a_crowd_is_one_alert(world, make, quiet):
    world.records["CVE-2026-1111"] = record("CVE-2026-1111")
    world.repos = [repo(i, f"user{i}/CVE-2026-1111") for i in range(12)]
    e = make(alerting())
    await e.sweep()
    [msg] = queued(e)
    text = "\n".join(msg["lines"])
    assert msg["title"] == "CVE-2026-1111" and "12 repos from 12 accounts" in text and "and 9 more" in text


async def test_an_update_needs_a_new_milestone(world, make, quiet):
    world.records["CVE-2026-1111"] = record("CVE-2026-1111")
    e = make(alerting(min_heat=10))
    sizes = []
    for n in (1, 2, 3, 4, 5, 9, 10):
        world.repos = [repo(i, f"user{i}/CVE-2026-1111") for i in range(n)]
        await e.sweep()
        sizes.append(len(queued(e)))
    assert sizes == [1, 1, 2, 2, 3, 3, 4]
    assert queued(e)[-1]["title"] == "CVE-2026-1111: now 10 accounts"


async def test_exploitation_is_always_news(world, make, quiet):
    world.records["CVE-2026-1111"] = record("CVE-2026-1111")
    world.repos = [repo(1, "a/CVE-2026-1111")]
    e = make(alerting(min_heat=10))
    await e.sweep()
    world.kev["CVE-2026-1111"] = {}
    e.store.db.execute("DELETE FROM cache")
    world.repos.append(repo(2, "b/CVE-2026-1111"))
    await e.sweep()
    await e.sweep()
    assert [m["title"] for m in queued(e)] == ["CVE-2026-1111", "CVE-2026-1111: now known to be exploited"]


async def test_different_bugs_stay_separate(world, make, quiet):
    for c in ("CVE-2026-1111", "CVE-2026-2222"):
        world.records[c] = record(c)
    world.repos = [repo(1, "a/CVE-2026-1111"), repo(2, "a/CVE-2026-2222"), repo(3, "a/tool", "watch me")]
    e = make(alerting(min_heat=10, keywords=["watch"]))
    await e.sweep()
    assert len(queued(e)) == 3


async def test_turning_alerts_on_later_still_works(world, make, quiet):
    world.records["CVE-2026-1111"] = record("CVE-2026-1111")
    world.repos = [repo(1, "a/CVE-2026-1111")]
    e = make(Config(min_heat=10))
    await e.sweep()
    e.cfg = alerting(min_heat=10)
    world.repos.append(repo(2, "b/CVE-2026-1111"))
    await e.sweep()
    assert len(queued(e)) == 1
