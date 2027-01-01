"""The early warning: a brand-new bug that several separate accounts are already working on."""

import json
from datetime import timedelta

import pytest
from conftest import NOW, iso, record, repo

from pocturne import notify
from pocturne.config import Config, load
from pocturne.models import Finding, Intel, Repo

CVE = f"CVE-{NOW.year}-4242"


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    async def nothing(store, cfg):
        return 0, 0

    monkeypatch.setattr(notify, "flush", nothing)


def alerting(**kw):
    return Config(channels={"webhook": {"url": "https://hook.example/"}}, **kw)


def fresh(cve=CVE, score=9.8, **ago):
    body = record(cve, score)
    body["cveMetadata"]["datePublished"] = iso(**(ago or {"hours": 5}))
    return body


def crowd(n, cve=CVE, start=0):
    return [repo(i, f"user{i}/{cve}") for i in range(start, start + n)]


def queued(e):
    return [json.loads(r["message"]) for r in e.store.db.execute("SELECT message FROM outbox ORDER BY id")]


def found(owner, state="NOT_FOUND", bait=0, cve=CVE, published=""):
    return Finding(Repo(1, f"{owner}/x"), cve, intel=Intel(cve, state, published=published), bait=bait, inspected=True)


async def test_three_accounts_on_a_bug_without_a_record(world, make):
    world.repos = crowd(2)
    e = make(alerting())
    await e.sweep()
    assert queued(e) == []
    world.repos = crowd(3)
    await e.sweep()
    [msg] = queued(e)
    text = "\n".join(msg["lines"])
    assert msg["title"] == f"{CVE}: early warning"
    assert "3 separate accounts on a bug with no public record yet" in text and "No fix is listed yet" in text


async def test_a_fresh_record_counts_and_brings_its_advice(world, make):
    world.records[CVE] = fresh(hours=5, minutes=10)
    world.repos = crowd(3)
    e = make(alerting())
    await e.sweep()
    [msg] = queued(e)
    text = "\n".join(msg["lines"])
    assert "bug published 5 hours ago" in text and "Patch this week" in text and "No fix is listed yet" not in text


async def test_an_old_bug_is_not_early(world, make):
    world.records[CVE] = fresh(days=8)
    world.repos = crowd(4)
    e = make(alerting())
    await e.sweep()
    assert queued(e) == []


async def test_it_can_be_turned_off(world, make):
    world.repos = crowd(4)
    e = make(alerting(early_accounts=0))
    await e.sweep()
    assert queued(e) == []


async def test_one_account_with_many_repos_is_one_account(world, make):
    world.repos = [repo(i, f"same/{CVE}-{i}") for i in range(6)]
    e = make(alerting())
    await e.sweep()
    assert queued(e) == []


async def test_accounts_that_publish_everything_do_not_count(world, make):
    world.repos = crowd(2) + [repo(100 + i, f"factory/CVE-{NOW.year}-{5000 + i}") for i in range(5)] + [repo(200, f"factory/{CVE}")]
    e = make(alerting())
    await e.sweep()
    assert queued(e) == []
    world.repos += crowd(1, start=2)
    await e.sweep()
    assert [m["title"] for m in queued(e)] == [f"{CVE}: early warning"]


async def test_the_record_arriving_is_news_once(world, make):
    world.repos = crowd(3)
    e = make(alerting())
    await e.sweep()
    world.records[CVE] = fresh(minutes=1)
    e.store.db.execute("DELETE FROM cache")
    world.repos = crowd(4)
    await e.sweep()
    world.repos = crowd(4) + [repo(50, f"user0/{CVE}-again")]
    await e.sweep()
    first, second = queued(e)
    assert second["title"] == f"{CVE}: now has a public record" and "Patch this week" in "\n".join(second["lines"])


async def test_known_repos_learn_about_a_new_record(world, make):
    world.repos = crowd(1)
    e = make()
    await e.sweep()
    world.records[CVE] = fresh()
    e.store.db.execute("DELETE FROM cache")
    world.repos = crowd(2)
    await e.sweep()
    assert {f.intel.state for f in e.store.findings()} == {"PUBLISHED"}


async def test_an_early_warning_is_followed_up_after_the_first_week(world, make):
    world.records[CVE] = fresh(score=7.0)
    world.repos = crowd(3)
    e = make(alerting())
    await e.sweep()
    world.records[CVE] = fresh(score=7.0, days=9)
    e.store.db.execute("DELETE FROM cache")
    world.repos = crowd(5)
    await e.sweep()
    assert [m["title"] for m in queued(e)] == [f"{CVE}: early warning", f"{CVE}: now 5 accounts"]


async def test_a_hot_bug_keeps_its_normal_alert(world, make):
    world.records[CVE] = fresh()
    world.kev[CVE] = {}
    world.repos = crowd(3)
    e = make(alerting())
    await e.sweep()
    assert [m["title"] for m in queued(e)] == [CVE]


def test_what_does_not_count():
    cfg = Config()
    three = [found("a"), found("b"), found("c")]
    assert notify.early_reason(three, set(), cfg)
    assert not notify.early_reason(three[:2] + [found("c", bait=70)], set(), cfg)  # likely bait
    assert not notify.early_reason([found(o, "UNKNOWN") for o in "abc"], set(), cfg)  # could not ask
    assert not notify.early_reason([found(o, "REJECTED") for o in "abc"], set(), cfg)
    assert not notify.early_reason([found(o, cve="CVE-2019-4242") for o in "abc"], set(), cfg)  # a typo in an old ID
    assert not notify.early_reason([found(o, "PUBLISHED") for o in "abc"], set(), cfg)  # no date to go by


@pytest.mark.parametrize("ago, age", [({"minutes": 5}, "less than an hour ago"), ({"hours": 1, "minutes": 1}, "1 hour ago"),
                                      ({"hours": 47}, "47 hours"), ({"days": 3}, "3 days"), ({"days": 6, "hours": 23}, "6 days")])
def test_age_in_words(ago, age):
    when = (NOW - timedelta(**ago)).isoformat()
    assert age in notify.early_reason([found(o, "PUBLISHED", published=when) for o in "abc"], set(), Config(), now=NOW)


def test_setting(tmp_path):
    p = tmp_path / "p.toml"
    p.write_text("[alerts]\nearly_accounts = 2\n")
    assert load(str(p)).early_accounts == 2
    p.write_text("[alerts]\nmin_heat = 60\n")
    assert load(str(p)).early_accounts == 3
