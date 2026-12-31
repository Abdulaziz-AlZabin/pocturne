"""Public vulnerability intelligence: CVE records, CISA KEV and FIRST EPSS."""

from __future__ import annotations

import asyncio
import json

from .fix import read_fixes
from .http import Http, SourceError
from .models import Intel, clean

CVE_API = "https://cveawg.mitre.org/api/cve/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
HOUR = 3600


class IntelSource:
    def __init__(self, http: Http, store):
        self.http, self.store = http, store
        self._kev: dict[str, dict] | None = None

    async def lookup(self, cves: list[str]) -> dict[str, Intel]:
        """Look up many CVEs. A source that fails leaves its fields as None, never as "no"."""
        cves = list(dict.fromkeys(cves))
        gate = asyncio.Semaphore(8)

        async def record(cve: str) -> Intel:
            async with gate:
                return await self._record(cve)

        kev, epss, *records = await asyncio.gather(self.kev(), self._epss(cves), *(record(c) for c in cves))
        for intel in records:
            if kev is not None:
                hit = kev.get(intel.cve)
                intel.kev = hit is not None
                if hit:
                    intel.kev_added, intel.kev_due = hit["added"], hit["due"]
                    intel.kev_ransomware = hit["ransomware"]
                    intel.vendor = intel.vendor or hit["vendor"]
                    intel.product = intel.product or hit["product"]
            if intel.cve in epss:
                intel.epss, intel.epss_pct = epss[intel.cve]
        return {i.cve: i for i in records}

    async def _record(self, cve: str) -> Intel:
        key = f"cve2:{cve}"  # the 2 skips answers cached before fixes were read
        cached = self.store.cache_get(key)
        if cached:
            return Intel(**json.loads(cached))
        try:
            status, data = await self.http.get_json("cve records", CVE_API + cve)
        except SourceError:
            return Intel(cve)  # state UNKNOWN, and not cached, so the next sweep asks again
        intel = parse_record(cve, data) if status == 200 else Intel(cve, state="NOT_FOUND")
        # Missing records are re-checked soon: many IDs go public hours after the first PoC.
        self.store.cache_put(key, json.dumps(intel.__dict__), HOUR if intel.state != "PUBLISHED" else 24 * HOUR)
        return intel

    async def kev(self) -> dict[str, dict] | None:
        cached = self.store.cache_get("kev")
        if cached:
            self._kev = self._kev or json.loads(cached)
            return self._kev
        try:
            status, data = await self.http.get_json("cisa kev", KEV_URL)
            rows = data["vulnerabilities"] if status == 200 else []
            if len(rows) < 1000:  # the catalog only grows: a short list means something broke
                self.http.fail("cisa kev", f"catalog looks wrong ({len(rows)} entries)")
                return None
            self._kev = {
                r["cveID"]: {
                    "added": r.get("dateAdded", ""),
                    "due": r.get("dueDate", ""),
                    "ransomware": r.get("knownRansomwareCampaignUse") == "Known",
                    "vendor": clean(r.get("vendorProject"), 80),
                    "product": clean(r.get("product"), 80),
                }
                for r in rows
            }
        except SourceError:
            return None
        except (KeyError, TypeError):
            self.http.fail("cisa kev", "catalog format changed")
            return None
        self.store.cache_put("kev", json.dumps(self._kev), 6 * HOUR)
        return self._kev

    async def _epss(self, cves: list[str]) -> dict[str, tuple[float, float]]:
        out: dict[str, tuple[float, float]] = {}
        need = []
        for cve in cves:
            cached = self.store.cache_get(f"epss:{cve}")
            if cached is None:
                need.append(cve)
            elif cached != "null":
                out[cve] = tuple(json.loads(cached))
        for i in range(0, len(need), 80):
            batch = need[i : i + 80]
            try:
                status, data = await self.http.get_json("epss", EPSS_URL, params={"cve": ",".join(batch), "limit": 100})
                got = {r["cve"]: (float(r["epss"]), float(r["percentile"])) for r in data["data"]} if status == 200 else {}
            except SourceError:
                break
            except (KeyError, TypeError, ValueError):
                self.http.fail("epss", "answer format changed")
                break
            out.update(got)
            for cve in batch:
                self.store.cache_put(f"epss:{cve}", json.dumps(got.get(cve)), 12 * HOUR)
        return out


def parse_record(cve: str, data: dict) -> Intel:
    """Turn a CVE JSON 5 record into Intel. Fields vary a lot between issuers."""
    intel = Intel(cve, state=data.get("cveMetadata", {}).get("state", "UNKNOWN"))
    intel.published = data.get("cveMetadata", {}).get("datePublished", "")
    boxes = data.get("containers", {})
    cna = boxes.get("cna", {})
    english = [d["value"] for d in cna.get("descriptions", []) + cna.get("rejectedReasons", [])
               if d.get("lang", "en").lower().startswith("en")]
    intel.description = clean(english[0] if english else "", 1200)
    intel.title = clean(cna.get("title"), 160)
    known = [a for a in cna.get("affected", []) if a.get("vendor", "n/a").lower() != "n/a"]
    if known:
        intel.vendor, intel.product = clean(known[0]["vendor"], 80), clean(known[0].get("product"), 80)
    everyone = [cna, *boxes.get("adp", [])]
    for box in everyone:
        scores = {k: v for m in box.get("metrics", []) for k, v in m.items() if k.startswith("cvssV")}
        best = next((scores[k] for k in ("cvssV3_1", "cvssV4_0", "cvssV3_0") if k in scores), None)
        if best and best.get("baseScore") is not None:
            intel.cvss = float(best["baseScore"])
            intel.severity = clean(best.get("baseSeverity"), 12).upper()
            intel.vector = clean(best.get("vectorString"), 160)
            break
    cwes = [d.get("cweId") for b in everyone for p in b.get("problemTypes", []) for d in p.get("descriptions", [])]
    intel.cwe = clean(next((c for c in cwes if c), ""), 20)
    for name, value in read_fixes(cna).items():
        setattr(intel, name, value)
    return intel
