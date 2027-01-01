# Pocturne

**A night watch for public exploit code.** Pocturne watches GitHub for new repositories that name a CVE and answers three questions about each one:

- **Heat:** does this bug matter?
- **Bait:** is this repository a trap for the person who runs it?
- **Fix:** what should you patch, to which version, and how soon?

It runs in your terminal on Windows, macOS and Linux. It only reads code. It never clones, installs or runs an exploit.

[![Watch the video, 2 minutes 36](docs/images/video.png)](https://abdulaziz-alzabin.github.io/pocturne/)

*Click the picture to watch the video (2:36) in your browser. You can jump to any chapter.*

**Contents:** [Install](#install) · [First five minutes](#first-five-minutes) · [How to use it](#how-to-use-it) · [How the scores work](#how-the-scores-work) · [Settings](#settings) · [Alerts](#alerts) · [Problems and fixes](#problems-and-fixes) · [Limits](#limits)

## Install

You need [Python 3.11 or newer](https://www.python.org/downloads/) and [Git](https://git-scm.com/downloads).

```
pip install git+https://github.com/Abdulaziz-AlZabin/pocturne
```

Check that it works:

```
pocturne doctor
```

![Five sources, five correct answers](docs/images/05-doctor.png)

Five green dots mean every source is answering correctly.

**Optional: a GitHub token.** Without one, GitHub allows 60 requests an hour, enough to look inside about 30 repositories. With one you get 5,000. Pocturne only reads public data, so create a token with no extra permissions and set it before you start:

| System | Command |
|---|---|
| Windows (PowerShell) | `$env:GITHUB_TOKEN = "your-token"` |
| macOS and Linux | `export GITHUB_TOKEN="your-token"` |

## First five minutes

```
pocturne inspect --sample     # see what a trap looks like (harmless, built in)
pocturne scan                 # what landed on GitHub in the last 24 hours
pocturne watch                # the live dashboard
```

To try the dashboard on recorded data instead, download this project and run the replay:

```
git clone https://github.com/Abdulaziz-AlZabin/pocturne
cd pocturne
pocturne watch --replay demo/night.json
```

## How to use it

### Watch GitHub live

```
pocturne watch
```

![The live dashboard](docs/images/01-dashboard.png)

New repositories appear on the left, hottest first. The panel on the right explains the score of the row you are on. It checks GitHub every 5 minutes.

| Key | Action |
|---|---|
| `↑` `↓` | Move through the list |
| `f` | Filter |
| `s` | Change the sort order |
| `r` | Sweep now |
| `m` | Hide account and repository names |
| `q` | Quit |

### Get one report

```
pocturne scan
pocturne scan --hours 72      # look further back
```

![One sweep as a table](docs/images/03-scan.png)

**How to read the WHY column:**

| Tag | Meaning |
|---|---|
| `KEV` | On CISA's list of bugs already used in real attacks |
| `RANSOM` | Used by ransomware crews |
| `CROWD 12` | 12 different accounts published something for this bug within 3 days |
| `NEW CVE` | Published in the last two weeks |
| `STACK` | Affects a product you told Pocturne you use |

### See what to patch first

```
pocturne patch
pocturne patch --mine         # only the products in your settings file
```

![What to patch first, and which version fixes it](docs/images/09-patch.png)

One line per bug, most urgent first. A star marks a product you told Pocturne you use. `pocturne cve <ID>` gives the full steps, any workaround, and the links.

| PATCH | When you see it |
|---|---|
| `now` | Attackers already use it (CISA's list) |
| `this week` | At least a 10% chance of attacks within 30 days, 5 accounts publishing for it, or CVSS 9 and up |
| `this month` | CVSS 7 and up |
| `normal cycle` | A lower score and no sign of attacks |

The fixed versions come from the public CVE record. Pocturne never guesses one: if the record does not name a fix, it says so and sends you to the vendor. The version shown is the first one that fixes *this* bug, so install the newest release of your branch when you can.

### Check a repository before you run it

```
pocturne inspect owner/repo
```

![The bait check on the harmless sample](docs/images/04-bait.png)

Every point comes with the reason and the line that caused it. This screenshot shows the built-in sample, not a real repository.

### Look up a CVE

```
pocturne cve CVE-2025-49113
```

![Everything public about one CVE](docs/images/06-cve.png)

You get the severity, the odds of exploitation, whether it is already exploited, what to do about it, and the public repositories that name it.

### Write a summary for your team

```
pocturne brief -o brief.md
```

This writes a Markdown page with what to patch first, the hottest findings and a list of repositories nobody should run.

### Use the results in a script

```
pocturne scan --json > results.json
pocturne scan --json | jq -r '.findings[] | select(.intel.kev) | [.cve, .intel.product] | @tsv'
```

The second line needs [jq](https://jqlang.org). It lists every bug found that is already being exploited.

### Share a screenshot safely

Add `--mask` to any command to hide account and repository names. A score is a hint, not proof, so please don't publish it next to someone's name.

## How the scores work

![One sweep, from start to finish](docs/images/07-pipeline.png)

Both scores are plain sums from 0 to 100, and Pocturne shows every point.

**Heat: should you care about this bug?**

| Points | Reason |
|---:|---|
| 40 | On CISA's list of exploited bugs, plus 5 if ransomware crews use it |
| up to 25 | EPSS, the odds of exploitation in the next 30 days |
| up to 20 | CVSS severity |
| 10, 20 or 30 | At least 3, 5 or 10 different accounts published something for it within 3 days |
| 25 | On your watchlist |
| 15 | Affects a product you use |
| 5 | Published in the last two weeks |
| 3 or 5 | The repository has at least 5 or 50 stars |

**Bait: is this repository a trap?** From 30 points it is *suspicious*. From 60 it is *likely bait*.

| Points | Sign |
|---:|---|
| 60 | Installs a package known to be malware |
| 45 | Decodes hidden code and runs it, pushes code off the edge of the screen, or runs something when you open or build the project |
| 40 | A download locked with a password |
| 25 to 35 | Acts during installation, ships a Windows program, downloads from a file host, is for sale, or depends on a brand-new or missing package |
| 10 to 25 | A very young account, no code, an archive, an unknown CVE, or one account with many CVE repositories |

## Settings

Everything works without a settings file. To change something, create one:

```
pocturne init
```

This writes `pocturne.toml` with a comment on every setting. The most useful one is the list of products you run:

```toml
[stack]
products = ["sonicwall", "roundcube", "splunk"]
```

Bugs in those products move up the list and get a green `STACK` tag:

![Bugs in your products move to the top](docs/images/08-stack.png)

You can also follow keywords, accounts and new tool releases under `[watchlist]`. See [pocturne.example.toml](pocturne.example.toml) for everything.

## Alerts

Pocturne can alert you in Slack, Discord, Telegram, DingTalk, Feishu, ntfy and Splunk, through any webhook, or in a log file. Add one section to `pocturne.toml`:

```toml
[alerts]
min_heat = 45
early_accounts = 3

[alerts.slack]
webhook = "env:SLACK_WEBHOOK"
```

`env:SLACK_WEBHOOK` means the secret is read from an environment variable, so it never sits in the file. You are alerted when a finding reaches `min_heat`, or when its bug is already being exploited. An alert stays in the queue until the service confirms it.

**You get one alert per bug, not one per repository.** If 12 accounts publish something for the same CVE, that is one message with the count and the top three repositories. You only hear about that bug again when:

- the number of accounts passes 3, 5, 10, 25, 50 or 100, or
- the bug turns out to be exploited in real attacks, or
- it had no public record at first, and now it has one.

Each alert also says how soon to patch and which version fixes the bug.

### Connect it to Splunk, or anything else

```toml
[alerts.splunk]
url = "https://splunk.example.com:8088"
token = "env:SPLUNK_HEC_TOKEN"
```

Then check it:

```bash
pocturne test-alert
```

It sends one made-up alert to every tool you set up, and tells you what each one answered.

**[The integration guide](docs/integrations.md)** has the full Splunk setup with searches and a ready dashboard. It also shows how to connect Jira, PagerDuty, Microsoft Teams, Elastic, and any tool that has an API or reads log files.

### Early warnings

On its first day, a bug has no EPSS score and is not on CISA's list, so its Heat stays low. The earliest sign is people working on it. Pocturne sends an **early warning** when:

- at least 3 separate accounts published something for the same bug within 3 days, and
- the bug was published less than a week ago, or has no public record yet.

Accounts that publish repositories for everything do not count, and neither does likely bait.

I replayed December 2026 to test this: 4,085 repositories, one check every 3 hours. It sent 19 early warnings. 12 were for bugs that would never have reached an alert, and the other 7 came 6 to 63 hours sooner.

Change `early_accounts` to 2 to hear sooner with more noise, or to 0 to turn it off. An early warning does not wait for `min_heat`. It also does not mean the code works: it only says that people are on it.

## Problems and fixes

| What you see | What to do |
|---|---|
| `pocturne` is not recognized | Run `python -m pocturne` instead |
| "Not inspected" next to many repositories | The hourly GitHub limit ran out. Wait, or set a token |
| A red dot in `pocturne doctor` | That source is down or has changed. The text next to it says what went wrong |
| The dashboard looks squeezed | Make the window wider. It needs about 140 columns |

## Limits

- **"No red flags" does not mean safe.** Bait is a text check on up to 8 files per repository. It can be wrong in both directions, and new tricks will get past it.
- **Never run a public exploit outside an isolated virtual machine,** and only test systems you are allowed to test.
- **Check the vendor's advisory before you patch.** In a test on 72 real CVE records, 14 named no fixed version. Also, Linux distributions use their own version numbers.
- It only sees GitHub repositories that name a CVE or match your watchlist.

## Privacy

Pocturne reads public data from GitHub, PyPI, the CVE Program, CISA and FIRST. Your GitHub token is only sent to GitHub. Alerts go only to the tools you set up. What it remembers stays on your computer, in a file called `pocturne.db`.

## Development

```
git clone https://github.com/Abdulaziz-AlZabin/pocturne
cd pocturne
pip install -e ".[dev]"
pytest
```

## Credit and license

Made by [Abdulaziz Al-Zabin](https://www.abdulazizalzabin.com). Inspired by [yhy0/github-cve-monitor](https://github.com/yhy0/github-cve-monitor), with no shared code.

Released under the [MIT License](LICENSE).
