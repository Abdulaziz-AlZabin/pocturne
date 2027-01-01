"""Splunk, webhooks with a custom body, the log file, and the test command."""

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from xml.etree import ElementTree

import httpx
import pytest

from pocturne import cli, notify
from pocturne.config import Config, ConfigError, load
from pocturne.models import Finding, Intel, Repo, Signal
from pocturne.store import Store

C = "CVE-2026-1111"
SPLUNK = {"url": "https://splunk.example:8088", "token": "secret-token"}


def found(n=1, **kw):
    f = Finding(Repo(n, f"owner{n}/poc", url=f"https://github.com/owner{n}/poc"), C,
                intel=Intel(C, "PUBLISHED", title="@everyone https://evil.example", product="Widget", cvss=9.8, kev=True, fixes=[]),
                heat=70, inspected=True, **kw)
    f.heat_reasons = [Signal("KEV", 40, "Known to be exploited"), Signal("STACK", 15, "Touches something you run", "widget")]
    return f


def answer(status, body):
    return httpx.Response(status, json=body) if isinstance(body, dict) else httpx.Response(status, text=body)


def test_splunk_event_shape():
    msg = notify.bug_message([found(1), found(2)]) | {"time": 1767225600.5}
    url, kw = notify.build("splunk", SPLUNK, msg)
    assert url == "https://splunk.example:8088/services/collector/event"
    assert kw["headers"]["Authorization"] == "Splunk secret-token" and kw["headers"]["X-Splunk-Request-Channel"]
    sent = kw["json"]
    assert sent["time"] == 1767225600.5 and sent["sourcetype"] == "pocturne:alert" and "index" not in sent
    e = sent["event"]
    assert (e["cve"], e["heat"], e["exploited"], e["yours"], e["patch"], e["accounts"]) == (C, 70, True, "widget", "now", 2)
    assert [r["url"] for r in e["repos"]] == ["https://github.com/owner1/poc", "https://github.com/owner2/poc"]
    assert "text" not in e and None not in e.values() and "" not in e.values()
    assert notify.build("splunk", SPLUNK | {"index": "security"}, msg)[1]["json"]["index"] == "security"
    assert "secret-token" not in json.dumps(sent)


@pytest.mark.parametrize("url", ["https://s:8088/", "https://s:8088/services/collector/event"])
def test_splunk_address_can_be_short_or_full(url):
    assert notify.collector(url) == "https://s:8088/services/collector/event"


@pytest.mark.parametrize("status,body,ok", [
    (200, {"text": "Success", "code": 0}, True),
    (200, {"text": "HEC queue is approaching its capacity limit", "code": 24}, True),  # taken: do not send it twice
    (403, {"text": "Invalid token", "code": 4}, False),
    (400, {"text": "Incorrect index", "code": 7, "invalid-event-number": 0}, False),
    (503, {"text": "Server is busy", "code": 9}, False),
    (200, "<html>login</html>", False),
    (200, {"hello": "I am another service"}, False),
    (303, "", False),
])
def test_splunk_answers(status, body, ok):
    why = notify.refusal("splunk", answer(status, body))
    assert (why is None) == ok
    if isinstance(body, dict) and "code" in body and not ok:
        assert why == f"{body['text']} (code {body['code']})"


async def test_refused_events_wait_and_say_why():
    store, cfg, say = Store(), Config(channels={"splunk": SPLUNK}), {"code": 4, "text": "Invalid token"}
    got = []

    def splunk(r):
        got.append(json.loads(r.content))
        return answer(403 if say["code"] else 200, say)

    store.enqueue("bug", "splunk", notify.message(found()) | {"time": 1000.0})
    async with httpx.AsyncClient(transport=httpx.MockTransport(splunk)) as client:
        assert await notify.flush(store, cfg, client) == (0, 1)
        assert store.problems() == [("splunk", 1, "Invalid token (code 4)")]
        say.update(code=0, text="Success")
        store.db.execute("UPDATE outbox SET next_try = 0")
        assert await notify.flush(store, cfg, client) == (1, 0)
        assert await notify.flush(store, cfg, client) == (0, 0)
    assert store.problems() == [] and [g["time"] for g in got] == [1000.0, 1000.0]  # late, but dated when it was found


async def test_an_unreachable_tool_is_tried_once_and_does_not_hold_up_the_others():
    store, tried = Store(), []
    cfg = Config(channels={"splunk": SPLUNK, "webhook": {"url": "https://ok.example/"}})

    def net(r):
        tried.append(r.url.host)
        if r.url.host == "splunk.example":
            raise httpx.ConnectTimeout("slow")
        return httpx.Response(200)

    for i in range(5):
        for channel in cfg.channels:
            store.enqueue(f"bug{i}", channel, notify.test_message())
    async with httpx.AsyncClient(transport=httpx.MockTransport(net)) as client:
        assert await notify.flush(store, cfg, client) == (5, 1)
    assert tried.count("splunk.example") == 1 and store.problems() == [("splunk", 5, "ConnectTimeout")]


def test_webhook_keeps_title_and_text_and_adds_fields():
    body = notify.build("webhook", {"url": "https://u", "headers": {"X-Key": "k"}}, notify.bug_message([found()], why="now 3 accounts"))[1]
    assert body["json"]["title"] == f"{C}: now 3 accounts" and "Heat 70/100" in body["json"]["text"]
    assert body["json"]["kind"] == "update" and body["json"]["cvss"] == 9.8 and body["headers"] == {"X-Key": "k"}


def test_custom_body():
    body = {"routing_key": "k", "dedup_key": "{cve}", "payload": {"summary": "{title}: {summary}", "score": "{heat}", "tags": ["{product}", 1]},
            "why": "because {heat_reasons}"}
    sent = notify.build("webhook-pager", {"url": "https://u", "body": body}, notify.message(found()))[1]["json"]
    assert sent["dedup_key"] == C and sent["payload"]["score"] == 70 and sent["payload"]["tags"] == ["Widget", 1]
    assert sent["why"] == "because Known to be exploited, Touches something you run"
    assert "@everyone" not in json.dumps(sent, ensure_ascii=False) and "https://evil" not in json.dumps(sent)


def test_custom_body_cannot_be_broken_or_refilled_by_repo_text():
    f = found()
    f.intel.title = '"}, {cve} {token} "'
    sent = notify.build("webhook", {"url": "https://u", "body": {"s": "{summary}"}}, notify.message(f))[1]["json"]
    assert sent == {"s": '"}, {cve} {token} "'}


async def test_custom_body_typo_and_missing_fields():
    release = notify.release_message("a/b", "v2", "https://github.com/a/b/releases")
    assert notify.build("webhook", {"url": "https://u", "body": {"s": "{title} {cve}"}}, release)[1]["json"] == {"s": "New release: a/b v2 "}
    why = await notify.send("webhook", {"url": "https://u", "body": {"s": "{haet}"}}, notify.test_message())
    assert why == "body uses {haet}, which is not a field"


async def test_file_channel(tmp_path):
    path = tmp_path / "alerts.jsonl"
    for msg in (notify.message(found()) | {"time": 0.5}, notify.test_message()):
        assert await notify.send("file", {"path": str(path)}, msg) is None
    rows = [json.loads(line) for line in path.read_text("utf-8").splitlines()]
    assert [r["kind"] for r in rows] == ["alert", "test"] and rows[0]["cve"] == C and rows[1]["time"].endswith("+00:00")
    assert await notify.send("file", {"path": str(tmp_path)}, notify.test_message())  # a folder: reported, not a crash


@pytest.mark.parametrize("url", ["not a url", "http://[broken", "ftp://x/y"])
async def test_a_bad_address_is_reported_and_does_not_stop_the_watch(url):
    assert await notify.send("webhook", {"url": url}, notify.test_message())


def test_settings(tmp_path, monkeypatch):
    p = tmp_path / "p.toml"
    monkeypatch.setenv("HEC", "t0k")
    p.write_text('[alerts.splunk]\nurl = "https://s:8088"\ntoken = "env:HEC"\nverify = false\n'
                 '[alerts.webhook-jira]\nurl = "https://j"\nheaders = { Authorization = "env:HEC" }\n'
                 '[alerts.webhook-pager]\nurl = "https://p"\n[alerts.webhook-pager.body]\nkey = "env:HEC"\nlist = [{ a = "env:HEC", n = 3 }]\n', "utf-8")
    ch = load(str(p)).channels
    assert ch["splunk"] == {"url": "https://s:8088", "token": "t0k", "verify": False}
    assert ch["webhook-jira"]["headers"] == {"Authorization": "t0k"}
    assert ch["webhook-pager"]["body"] == {"key": "t0k", "list": [{"a": "t0k", "n": 3}]}
    for bad, word in (('url = "x"', "token"), ('url = "x"\ntoken = "y"\nverify = "false"', "without quotes"),
                      ('url = "x"\ntoken = "y"\nca = "nope.pem"', "does not exist"), ('url = "x"\ntoken = "env:NOPE_Y"', "NOPE_Y")):
        p.write_text("[alerts.splunk]\n" + bad, "utf-8")
        with pytest.raises(ConfigError, match=word):
            load(str(p))


def test_example_file_matches_the_built_in_one():
    from pocturne.config import EXAMPLE
    assert Path(__file__).parents[1].joinpath("pocturne.example.toml").read_text("utf-8").strip() == EXAMPLE.strip()


def test_test_alert_command(tmp_path, capsys):
    """Over a real socket: one channel works, one is refused, and the exit code says so."""
    got = []

    class Hook(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append((self.path, self.headers.get("Authorization"), json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            bad = self.path.startswith("/services")
            out = json.dumps({"text": "Invalid token", "code": 4} if bad else {}).encode()
            self.send_response(403 if bad else 202)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Hook)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    here = f"http://127.0.0.1:{server.server_port}"
    p = tmp_path / "p.toml"
    try:
        p.write_text(f'[alerts.webhook]\nurl = "{here}/hook"\n', "utf-8")
        assert cli.main(["test-alert", "--no-banner", "--config", str(p)]) == 0
        p.write_text(f'[alerts.webhook]\nurl = "{here}/hook"\n[alerts.splunk]\nurl = "{here}"\ntoken = "t"\n', "utf-8")
        assert cli.main(["test-alert", "--no-banner", "--config", str(p)]) == 1
        p.write_text("", "utf-8")
        assert cli.main(["test-alert", "--no-banner", "--config", str(p)]) == 2
    finally:
        server.shutdown()
        server.server_close()
    assert "Invalid token (code 4)" in capsys.readouterr().out
    assert got[-1][:2] == ("/services/collector/event", "Splunk t") and got[-1][2]["event"]["kind"] == "test"
    assert got[0][2]["title"] == "Pocturne test alert"


GUIDE = Path(__file__).parents[1] / "docs" / "integrations.md"


def test_every_example_in_the_guide_works(tmp_path, monkeypatch):
    blocks = re.findall(r"```toml\n(.*?)```", GUIDE.read_text("utf-8"), re.S)
    assert len(blocks) == 8
    for block in blocks:
        for name in re.findall(r"env:(\w+)", block):
            monkeypatch.setenv(name, "https://from-env.example/x")
        p = tmp_path / "p.toml"
        p.write_text(block, "utf-8")
        for name, opts in load(str(p)).channels.items():
            if name == "file":
                continue
            for msg in (notify.message(found()), notify.test_message(), notify.release_message("a/b", "v1", "https://x")):
                url, kw = notify.build(name, opts, msg)
                httpx.Request("POST", url, **kw)
                assert "{" not in json.dumps(kw["json"]).replace('{"', "").replace("{}", "")


def test_the_guide_lists_the_real_fields():
    shown = json.loads(re.search(r"```json\n(.*?)```", GUIDE.read_text("utf-8"), re.S)[1])
    real = notify.record(notify.test_message())
    assert list(shown) == list(real) and list(shown["repos"][0]) == list(real["repos"][0])


def test_the_splunk_dashboard_uses_real_fields():
    root = ElementTree.parse(GUIDE.parents[1] / "integrations" / "splunk-dashboard.xml").getroot()
    first = root.find("search/query").text
    fields = first.split("| table _time ")[1].split()
    real = notify.record(notify.test_message())
    for name in fields:
        assert name.split("{}.")[-1] in (real["repos"][0] if "{}." in name else real), name
