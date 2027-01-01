# Connect Pocturne to your other tools

Pocturne can send its alerts to almost anything. This page shows how, with Splunk as the full example.

- [Pick your way](#pick-your-way)
- [What an alert contains](#what-an-alert-contains)
- [Splunk](#splunk)
- [Any tool with a webhook or an API](#any-tool-with-a-webhook-or-an-api)
- [Any tool that reads log files](#any-tool-that-reads-log-files)
- [Your own script](#your-own-script)
- [When something does not arrive](#when-something-does-not-arrive)

## Pick your way

| Your tool | Use | Section |
| --- | --- | --- |
| Splunk | `[alerts.splunk]` | [Splunk](#splunk) |
| Slack, Discord, Telegram, DingTalk, Feishu, ntfy | its own section | [README](../README.md#alerts) |
| Has a webhook or an API (Teams, Jira, PagerDuty, Elastic, n8n, Tines) | `[alerts.webhook]` | [Webhook](#any-tool-with-a-webhook-or-an-api) |
| Reads log files (Wazuh, Filebeat, Splunk forwarder, most SIEM agents) | `[alerts.file]` | [Log file](#any-tool-that-reads-log-files) |
| Anything else | `pocturne scan --json` | [Script](#your-own-script) |

Every way takes the same three steps:

1. Add a section to `pocturne.toml`. If you do not have the file, run `pocturne init`.
2. Run `pocturne test-alert`. It sends one made-up alert and tells you if it was accepted.
3. Leave `pocturne watch` running. It checks GitHub every 5 minutes and sends what it finds.

Write secrets as `env:NAME`. Pocturne then reads them from the environment variable `NAME`, so they never sit in the file.

You can use several at once. To have two of the same kind, add a dash and a name: `[alerts.webhook-jira]` and `[alerts.webhook-pagerduty]`.

## What an alert contains

Splunk, webhooks and the log file all receive the same fields:

```json
{
  "time": "2026-12-31T19:26:00+00:00",
  "title": "CVE-2026-0000",
  "text": "the same alert as readable text",
  "kind": "alert",
  "cve": "CVE-2026-0000",
  "summary": "Made-up bug in Example Server",
  "vendor": "Example",
  "product": "Example Server",
  "heat": 90,
  "heat_reasons": ["Known to be exploited", "CVSS 9.8 CRITICAL"],
  "exploited": true,
  "ransomware": false,
  "epss": 0.42,
  "cvss": 9.8,
  "severity": "CRITICAL",
  "published": "2026-12-30T08:00:00Z",
  "yours": "example server",
  "patch": "now",
  "patch_why": "attackers already use it",
  "fix": "1.2.3",
  "accounts": 3,
  "repo_count": 4,
  "repos": [
    {
      "name": "owner/repository",
      "url": "https://github.com/owner/repository",
      "stars": 2,
      "verdict": "likely bait",
      "bait": 75,
      "bait_reasons": ["Decodes hidden code and runs it"]
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `kind` | `alert`, `update` (bigger news about the same bug), `early warning`, `release` or `test` |
| `heat` | 0 to 100, how much the bug matters |
| `exploited` | `true` if it is on CISA's list, `false` if not, `null` if the list could not be read |
| `yours` | the product from your `[stack]` list that matched, empty if none did |
| `patch` | `now`, `this week`, `this month`, `in your normal cycle` or `unknown` |
| `accounts`, `repo_count` | how many people published something in the last 3 days, and how many repositories |
| `repos` | up to 10 repositories, hottest first |
| `verdict` | `likely bait`, `suspicious`, `no red flags` or `not inspected` |

A `release` has only `time`, `title`, `text`, `kind`, `tool`, `version` and `url`.

**Be careful with `repos.url`.** These are real links to code that may attack the person who runs it. They are there so you can match them against your proxy logs. Do not turn them into links that people can click.

## Splunk

Pocturne sends each alert to Splunk's HTTP Event Collector.

### 1. Make a token in Splunk

1. Open **Settings > Data inputs > HTTP Event Collector**.
2. Open **Global Settings** and make sure tokens are enabled.
3. Click **New Token**, name it `pocturne`, and choose the index it may write to.
4. Copy the token.

### 2. Tell Pocturne

```toml
[alerts.splunk]
url = "https://splunk.example.com:8088"
token = "env:SPLUNK_HEC_TOKEN"
index = "security"
```

- **Splunk Enterprise** uses port 8088 unless yours was changed.
- **Splunk Cloud** uses an address like `https://http-inputs-yourname.splunkcloud.com:443`.
- **`index`** is optional. Without it, the token's own index is used.

### 3. Check that it works

```bash
pocturne test-alert
```

```text
  ●  splunk     accepted the test alert
```

Then search in Splunk:

```text
index=security sourcetype="pocturne:alert"
```

### If Splunk uses its own certificate

A new Splunk server often has a certificate that your computer does not trust. Pocturne then says `its certificate is not trusted`. Point it at your company's certificate authority:

```text
[alerts.splunk]
url = "https://splunk.example.com:8088"
token = "env:SPLUNK_HEC_TOKEN"
ca = "company-ca.pem"
```

In a test lab, you can write `verify = false` instead. Do not do that anywhere else: anyone on the network path could then read your token.

### Searches to start with

Bugs in products you run, newest first. This needs your products in the `[stack]` section:

```text
index=security sourcetype="pocturne:alert" kind!=test yours=*
| table _time cve product patch fix patch_why
```

Bugs that are already being used in attacks:

```text
index=security sourcetype="pocturne:alert" kind!=test exploited=true
| stats latest(product) as product latest(fix) as fix by cve
```

**Did somebody here open one of these repositories?** Change `index=proxy` and `url` to match your own proxy logs:

```text
index=proxy
    [ search index=security sourcetype="pocturne:alert" kind!=test earliest=-30d
      | spath path=repos{}.name output=repo
      | mvexpand repo
      | dedup repo
      | eval url="*" . repo . "*"
      | fields url
      | format ]
| table _time user url
```

This only works if your proxy records full addresses. A proxy that does not open HTTPS traffic sees `github.com` and nothing after it.

Save any of these as a Splunk alert, and your team gets it the way it gets every other alert.

### A ready dashboard

[splunk-dashboard.xml](../integrations/splunk-dashboard.xml) shows what to patch first, what is under attack, what is yours, and the likely traps.

1. In Splunk, open **Dashboards > Create New Dashboard** and choose **Classic Dashboards**.
2. Click **Source**, replace everything with the content of the file, and save.
3. Type your index in the **Index** box.

## Any tool with a webhook or an API

Pocturne sends the fields above as a JSON POST request:

```toml
[alerts.webhook]
url = "env:POCTURNE_WEBHOOK"
```

This is all you need for tools that accept any JSON, such as n8n, Tines, Zapier, Power Automate or a Microsoft Sentinel playbook. Run `pocturne test-alert` once so the tool can learn the fields.

If the tool wants a key, add `headers`. Put the whole value in the variable, including words like `Bearer`:

```toml
[alerts.webhook]
url = "https://tool.example.com/api/events"
headers = { Authorization = "env:TOOL_AUTH" }
```

### If the tool wants its own format

Add a `body`. Write it the way the tool's manual shows it, and put field names in braces where you want values. `"{heat}"` alone stays a number. Inside a longer text, it becomes part of the text.

**PagerDuty.** One incident per bug, because `dedup_key` is the CVE:

```toml
[alerts.webhook-pagerduty]
url = "https://events.pagerduty.com/v2/enqueue"

[alerts.webhook-pagerduty.body]
routing_key = "env:PAGERDUTY_KEY"
event_action = "trigger"
dedup_key = "{cve}"

[alerts.webhook-pagerduty.body.payload]
summary = "{title}: {summary}"
source = "pocturne"
severity = "critical"
custom_details = { patch = "{patch}", fix = "{fix}", heat = "{heat}" }
```

**Jira.** `JIRA_AUTH` is the word `Basic`, a space, and `email:api-token` encoded as Base64. Every alert makes a ticket, updates included:

```toml
[alerts.webhook-jira]
url = "https://yourcompany.atlassian.net/rest/api/2/issue"
headers = { Authorization = "env:JIRA_AUTH" }

[alerts.webhook-jira.body.fields]
project = { key = "SEC" }
issuetype = { name = "Task" }
summary = "{title}: patch {product} {patch}"
description = "{text}"
```

**Microsoft Teams.** Create a workflow in the channel that starts when a webhook request is received, and use its address:

```toml
[alerts.webhook-teams]
url = "env:TEAMS_WEBHOOK"

[alerts.webhook-teams.body]
type = "message"

[[alerts.webhook-teams.body.attachments]]
contentType = "application/vnd.microsoft.card.adaptive"

[alerts.webhook-teams.body.attachments.content]
type = "AdaptiveCard"
version = "1.2"
body = [
  { type = "TextBlock", text = "{title}", weight = "Bolder", size = "Medium", wrap = true },
  { type = "TextBlock", text = "{summary}", wrap = true },
  { type = "TextBlock", text = "Patch {patch}: {patch_why}. Fix: {fix}", wrap = true },
]
```

**Elastic.** No `body` is needed, because it stores the fields as they are. `ELASTIC_AUTH` is the word `ApiKey`, a space, and the encoded key:

```toml
[alerts.webhook-elastic]
url = "https://elastic.example.com:9200/pocturne-alerts/_doc"
headers = { Authorization = "env:ELASTIC_AUTH" }
```

`ca` and `verify` work here the same way as for Splunk.

## Any tool that reads log files

```toml
[alerts.file]
path = "pocturne-alerts.jsonl"
```

Each alert is one line of JSON, added to the end of the file. Point your log collector at it and choose JSON as the format. Nothing leaves the computer, so this also works on a closed network with a collector.

Pocturne never shortens or deletes this file. It grows slowly, by about a kilobyte per alert.

## Your own script

`pocturne scan --json` prints everything from the last 24 hours, not only the alerts:

```bash
pocturne scan --json | jq -r '.findings[] | select(.intel.kev) | .cve' | sort -u
```

The findings have more detail than the alerts, so the field names are different. Check that `complete` is `true` before you trust an empty list.

## When something does not arrive

Run `pocturne test-alert`. It prints the reason for each tool:

| It says | Do this |
| --- | --- |
| `Invalid token (code 4)` | Copy the token from Splunk again |
| `Token disabled (code 1)` | Enable it in Splunk, also under **Global Settings** |
| `Incorrect index (code 7)` | Add the index to the token's allowed indexes, or remove `index` |
| `its certificate is not trusted` | Add `ca`, see [above](#if-splunk-uses-its-own-certificate) |
| `the answer is not from a Splunk event collector` | The address is wrong. Use port 8088, not the port of the Splunk website |
| `HTTP 401` or `HTTP 403` | Check the value of the header |
| `HTTP 400` | The tool did not like the `body`. Compare it with its manual |
| `ConnectError` or `ConnectTimeout` | The computer cannot reach that address. Check the port and the firewall |

If a tool is down while `pocturne watch` runs, nothing is lost. Alerts wait on your disk and are sent again, first after 30 seconds and then less and less often, up to once an hour. Splunk shows them at the time they were found, not the time they arrived.

I tested the Splunk connection against a stand-in that follows Splunk's published rules, and the PagerDuty, Jira, Teams and Elastic examples against their manuals. Run `pocturne test-alert` on your own system before you depend on any of them.
