import pytest
from conftest import record, repo
from rich.console import Console

from pocturne import cli, render
from pocturne.config import Config
from pocturne.fix import advise, name_of, patch_list, read_fixes, short, urgency
from pocturne.intel import parse_record
from pocturne.models import Finding, Intel, Repo
from pocturne.notify import message
from pocturne.report import brief

C = "CVE-2026-1111"


def product(versions, name="Thing", **kw):
    return {"vendor": "Acme", "product": name, "versions": versions, **kw}


def fix_of(versions, **kw):
    [row] = read_fixes({"affected": [product(versions, **kw)]})["fixes"]
    return row["fixed"], row["last"], row["listed"]


def bad(version, **kw):
    return {"version": version, "status": "affected", **kw}


@pytest.mark.parametrize("versions, fixed, last, listed", [
    ([bad("0", lessThan="1.5.10"), bad("1.6.0", lessThan="1.6.11")], ["1.5.10", "1.6.11"], [], []),
    ([bad("2.2", lessThanOrEqual="2.44")], [], ["2.44"], []),
    ([bad(">= 1.0.0-rc93, < 1.1.12")], ["1.1.12"], [], []),
    ([bad("<= 3.2")], [], ["3.2"], []),
    ([bad("2.0", lessThan="*", changes=[{"at": "2.3.1", "status": "unaffected"}])], ["2.3.1"], [], []),
    ([bad("4.5.0-4.5.36")], [], [], ["4.5.0-4.5.36"]),
])
def test_ways_issuers_write_versions(versions, fixed, last, listed):
    assert fix_of(versions) == (fixed, last, listed)


def test_kernel_records():
    """The kernel says where the bug began and lists the good release of each branch, sometimes twice."""
    good = lambda v, upto: {"version": v, "lessThanOrEqual": upto, "status": "unaffected"}  # noqa: E731
    out = read_fixes({"affected": [
        product([bad("a" * 40, lessThan="b" * 40, versionType="git"), bad("3.13.8", lessThan="3.14")], "Linux", defaultStatus="unaffected"),
        product([bad("3.14"), {"version": "0", "lessThan": "3.14", "status": "unaffected"}, good("5.15.205", "5.15.*"),
                 good("5.15.206", "5.15.*"), good("7.4", "*")], "Linux", defaultStatus="affected")]})
    assert out["fixes"] == [{"product": "Linux", "fixed": ["5.15.206", "7.4"], "last": [], "listed": []}]


def test_red_hat_lists_the_first_good_package():
    v = [{"version": "26.4.15-1", "lessThan": "*", "versionType": "rpm", "status": "unaffected"}]
    assert fix_of(v, defaultStatus="affected") == (["26.4.15-1"], [], [])


def test_chrome_repeats_the_fixed_version():
    assert fix_of([bad("137.0.7151.68", lessThan="137.0.7151.68")]) == (["137.0.7151.68"], [], [])


def test_a_record_that_contradicts_itself_gives_no_version():
    assert fix_of([bad("0.5.8", lessThan="0.5.22"), bad("0.5.22")]) == ([], [], ["0.5.22"])


def test_an_old_unaffected_version_is_not_a_fix():
    v = [bad("2.0", lessThan="2.5"), {"version": "1.0", "status": "unaffected"}]
    assert fix_of(v, defaultStatus="unaffected") == (["2.5"], [], [])


def test_nothing_is_invented():
    a = advise(Intel(C, "PUBLISHED", cvss=5.0, fixes=[]))
    assert "names no fixed version" in a.steps[0] and "lists no workaround" in a.steps[1]
    assert advise(Intel(C, "NOT_FOUND")).headline == "No advice yet"
    assert advise(None).headline == "No advice yet"
    assert short(Intel(C)) == "no public record"


def test_unsupported_products_are_replaced_not_updated():
    i = Intel(C, "PUBLISHED", kev=True, unsupported=True, fixes=[{"product": "Old", "fixed": [], "last": ["1.4"], "listed": []}])
    a = advise(i)
    assert a.headline == "Act now" and not any("Update" in s for s in a.steps)


@pytest.mark.parametrize("intel, crowd, when", [
    ({"kev": True, "cvss": 5.0}, 0, "now"), ({"epss": 0.4, "cvss": 5.0}, 0, "this week"), ({"cvss": 7.8}, 12, "this week"),
    ({"cvss": 9.8}, 0, "this week"), ({"cvss": 7.8}, 2, "this month"), ({"cvss": 4.0}, 0, "in your normal cycle"), ({}, 0, "unknown")])
def test_urgency(intel, crowd, when):
    assert urgency(Intel(C, "PUBLISHED", **intel), crowd)[0] == when


def test_microsoft_builds_are_not_called_versions():
    i = Intel(C, "PUBLISHED", vendor="Microsoft", fixes=[{"product": "X", "fixed": ["10.0.1"], "last": [], "listed": []}])
    assert advise(i).steps[0] == "Install Microsoft's security update for X. Fixed build: 10.0.1."


@pytest.mark.parametrize("vendor, product, name", [
    ("Roundcube", "Webmail", "Roundcube Webmail"), ("Apache Software Foundation", "Apache Log4j2", "Apache Log4j2"),
    ("Six Apart Ltd.", "Movable Type", "Six Apart Movable Type"), ("xwiki", "xwiki-platform", "xwiki-platform"), ("", "", "not named")])
def test_names(vendor, product, name):
    assert name_of(Intel(C, vendor=vendor, product=product)) == name


def test_deadline_that_passed_says_so():
    assert "2020-01-01 (passed)" in advise(Intel(C, "PUBLISHED", kev=True, kev_due="2020-01-01")).steps[-1]


def test_record_text_is_not_trusted():
    out = read_fixes({"affected": [product([bad("0", lessThan="1.2\x1b[31m")])],
                      "workarounds": [{"lang": "en", "value": "<b>Turn</b> it\x1b[2J off"}],
                      "references": [{"url": "javascript:alert(1)", "tags": ["patch"]}, {"url": "https://ok.example/x", "tags": ["vendor-advisory"]}]})
    assert "\x1b" not in str(out) and "<b>" not in out["workaround"] and out["fix_links"] == [("Advisory", "https://ok.example/x")]


def finding(cve, n, **intel):
    return Finding(Repo(n, f"a{n}/x", url=f"https://github.com/a{n}/x"), cve, intel=Intel(cve, "PUBLISHED", product="Thing", **intel))


def test_patch_list_is_one_row_per_bug_most_urgent_first():
    fs = [finding("CVE-2026-1", 1, cvss=9.9), finding("CVE-2026-2", 2, kev=True), finding("CVE-2026-2", 3, kev=True),
          Finding(Repo(4, "a/y"), "CVE-2026-3", intel=Intel("CVE-2026-3", "NOT_FOUND"))]
    assert [f.cve for f in patch_list(fs)] == ["CVE-2026-2", "CVE-2026-1"]


def test_advice_reaches_the_alert_and_the_brief():
    f = finding(C, 1, kev=True, fixes=[{"product": "Thing", "fixed": ["2.0"], "last": [], "listed": []}])
    assert "Fix: 2.0" in message(f)["lines"] and any(x.startswith("Patch now") for x in message(f)["lines"])
    assert "## Patch first" in brief([f], 24, []) and f"| now | {C} | Thing | 2.0 |" in brief([f], 24, [])


async def test_from_the_record_to_the_screen(world, make):
    world.records[C] = record(C, affected=[product([bad("0", lessThan="3.1")])])
    world.repos = [repo(1, f"a/{C}")]
    e = make(Config())
    [f] = (await e.sweep()).findings
    again = Finding.from_dict(e.store.findings()[0].to_dict())
    c = Console(record=True, width=130)
    c.print(render.patch_table(patch_list([again])))
    c.print(render.fix_body(f.intel))
    assert "Update Thing to 3.1 or newer." in c.export_text() and short(again.intel) == "3.1"


def test_mine_needs_products(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["patch", "--mine", "--no-banner"]) == 2


def test_a_finding_saved_by_an_older_version_does_not_claim_there_is_no_fix():
    assert parse_record(C, record(C)).fixes == []
    old = Intel(cve=C, state="PUBLISHED")
    assert "not checked yet" in short(old) and not any("names no" in s or "no workaround" in s for s in advise(old).steps)
