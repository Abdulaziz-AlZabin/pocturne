"""Configuration: one TOML file, with secrets referenced as "env:NAME"."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

CONFIG_NAMES = ("pocturne.toml",)

EXAMPLE = '''\
# POCTURNE configuration. Everything here is optional.
# Secrets are read from environment variables: write "env:NAME", not the secret itself.

[github]
# Works without a token (60 API calls an hour). With one you get 5,000.
# A fine-grained token with no extra permissions is enough: only public data is read.
token = "env:GITHUB_TOKEN"

[watch]
interval = 300          # seconds between sweeps
lookback_hours = 24     # how far back the first sweep looks
overlap_minutes = 120   # re-read this much each time, because search indexing lags
inspect_per_sweep = 12  # repos to look inside per sweep (about 2 API calls each)

[stack]
# Vendors and products you run. Matches get extra heat.
products = []           # e.g. ["fortinet", "citrix", "confluence"]

[watchlist]
keywords = []           # new repos matching these words
users = []              # new repos from these accounts
tools = []              # new releases of these projects, e.g. "projectdiscovery/nuclei"
ignore_owners = []

[alerts]
min_heat = 45           # send when heat reaches this...
always_kev = true       # ...or when the CVE is known to be exploited
early_accounts = 3      # ...or when this many accounts are on a bug less than a week old (0 = off)
include_bait = true     # still send likely bait, clearly labelled

# Turn on any channel by filling it in.
# [alerts.slack]
# webhook = "env:SLACK_WEBHOOK"
# [alerts.discord]
# webhook = "env:DISCORD_WEBHOOK"
# [alerts.telegram]
# token = "env:TELEGRAM_TOKEN"
# chat_id = "123456"
# [alerts.dingtalk]
# webhook = "env:DINGTALK_WEBHOOK"
# secret = "env:DINGTALK_SECRET"
# [alerts.feishu]
# webhook = "env:FEISHU_WEBHOOK"
# [alerts.ntfy]
# url = "https://ntfy.sh/your-topic"
# [alerts.webhook]             # any other tool: Sentinel, Jira, n8n, Tines, your own script
# url = "env:POCTURNE_WEBHOOK"
# headers = { Authorization = "env:POCTURNE_WEBHOOK_AUTH" }
# [alerts.splunk]
# url = "https://splunk.example.com:8088"
# token = "env:SPLUNK_HEC_TOKEN"
# index = "security"           # optional, the token's own index is used without it
# [alerts.file]                # one JSON line per alert, for any log collector
# path = "pocturne-alerts.jsonl"
# Webhook and Splunk also take ca = "company-ca.pem", or verify = false for a lab.
'''

CHANNEL_FIELDS = {
    "slack": ("webhook",),
    "discord": ("webhook",),
    "telegram": ("token", "chat_id"),
    "dingtalk": ("webhook",),
    "feishu": ("webhook",),
    "ntfy": ("url",),
    "webhook": ("url",),
    "splunk": ("url", "token"),
    "file": ("path",),
}


class ConfigError(Exception):
    pass


@dataclass
class Config:
    token: str = ""
    interval: int = 300
    lookback_hours: float = 24
    overlap_minutes: int = 120
    inspect_per_sweep: int = 12
    products: list[str] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=list)
    ignore_owners: list[str] = field(default_factory=list)
    min_heat: int = 45
    always_kev: bool = True
    early_accounts: int = 3
    include_bait: bool = True
    channels: dict[str, dict] = field(default_factory=dict)
    path: str = ""


def _secret(value: str, where: str, required: bool = True) -> str:
    if isinstance(value, str) and value.startswith("env:"):
        found = os.environ.get(value[4:], "")
        if required and not found:
            raise ConfigError(f"{where} points at ${value[4:]}, which is not set")
        return found
    return str(value)


def _fill(value, where: str):
    """Resolve "env:NAME" at any depth, so a header or a body can hold a secret too."""
    if isinstance(value, dict):
        return {k: _fill(v, f"{where}.{k}") for k, v in value.items()}
    if isinstance(value, list):
        return [_fill(v, where) for v in value]
    return _secret(value, where) if isinstance(value, str) else value


def load(path: str | None = None) -> Config:
    file = Path(path) if path else next((Path(n) for n in CONFIG_NAMES if Path(n).is_file()), None)
    if path and not file.is_file():
        raise ConfigError(f"No config file at {path}")
    if not file:
        return Config(token=os.environ.get("GITHUB_TOKEN", ""))
    try:
        raw = tomllib.loads(file.read_text("utf-8"))
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{file} is not valid TOML: {e}") from e

    gh, watch, wl, alerts = (raw.get(k, {}) for k in ("github", "watch", "watchlist", "alerts"))
    cfg = Config(path=str(file))
    cfg.token = _secret(gh.get("token", "env:GITHUB_TOKEN"), "github.token", required=False)
    cfg.interval = max(60, int(watch.get("interval", cfg.interval)))
    cfg.lookback_hours = float(watch.get("lookback_hours", cfg.lookback_hours))
    cfg.overlap_minutes = int(watch.get("overlap_minutes", cfg.overlap_minutes))
    cfg.inspect_per_sweep = int(watch.get("inspect_per_sweep", cfg.inspect_per_sweep))
    cfg.products = list(raw.get("stack", {}).get("products", []))
    for name in ("keywords", "users", "tools", "ignore_owners"):
        setattr(cfg, name, list(wl.get(name, [])))
    cfg.min_heat = int(alerts.get("min_heat", cfg.min_heat))
    cfg.always_kev = bool(alerts.get("always_kev", True))
    cfg.early_accounts = max(0, int(alerts.get("early_accounts", cfg.early_accounts)))
    cfg.include_bait = bool(alerts.get("include_bait", True))
    for name, body in alerts.items():
        if not isinstance(body, dict):
            continue
        kind = name.split("-")[0]  # [alerts.webhook-jira] is a second webhook
        if kind not in CHANNEL_FIELDS:
            raise ConfigError(f"Unknown alert channel [alerts.{name}]. Known: {', '.join(CHANNEL_FIELDS)}")
        missing = [f for f in CHANNEL_FIELDS[kind] if f not in body]
        if missing:
            raise ConfigError(f"[alerts.{name}] needs {', '.join(missing)}")
        if not isinstance(body.get("verify", True), bool):
            raise ConfigError(f"[alerts.{name}] verify must be true or false, without quotes")
        if not isinstance(body.get("headers", {}), dict):
            raise ConfigError(f"[alerts.{name}] headers must look like {{ Name = \"value\" }}")
        opts = {k: _fill(v, f"alerts.{name}.{k}") for k, v in body.items()}
        if "ca" in opts and not Path(opts["ca"]).is_file():
            raise ConfigError(f"[alerts.{name}] ca points at {opts['ca']}, which does not exist")
        cfg.channels[name] = opts
    return cfg
