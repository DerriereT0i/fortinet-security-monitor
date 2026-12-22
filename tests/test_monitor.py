"""Tests for monitor.py. All network calls are faked: no request leaves the machine.

All data below is fictitious (CVE-2099-*, FG-IR-99-*, example.invalid).
"""

import dataclasses
import html
import json
import os
import re
import time
from datetime import datetime, timezone

import pytest
import requests

import monitor
from monitor import Config, ConfigError, Vuln

NOW = datetime(2099, 1, 10, 12, 0, tzinfo=timezone.utc)


# ── Fake HTTP ─────────────────────────────────────────────────────────────────
class FakeResponse:
    def __init__(self, status=200, payload=None, content=b""):
        self.status_code = status
        self._payload = payload
        self.content = content
        self.text = content.decode() if content else ""

    def json(self):
        if self._payload is None:
            raise ValueError("no JSON")
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


class FakeSession:
    """Routes GET requests by URL prefix. A route value is a response, an exception, or a list of them."""

    def __init__(self, routes=None, post_responses=()):
        self.routes = {k: (list(v) if isinstance(v, list) else [v]) for k, v in (routes or {}).items()}
        self.post_responses = list(post_responses)
        self.gets, self.posts = [], []

    def get(self, url, params=None, headers=None, timeout=None):
        self.gets.append((url, params))
        for prefix, queue in self.routes.items():
            if url.startswith(prefix):
                resp = queue.pop(0) if len(queue) > 1 else queue[0]
                if isinstance(resp, Exception):
                    raise resp
                return resp
        raise requests.ConnectionError(f"unexpected URL {url}")

    def post(self, url, json=None, timeout=None, data=None, headers=None):
        self.posts.append(json if json is not None else {"url": url, "data": data})
        return self.post_responses.pop(0) if self.post_responses else FakeResponse(204)


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    """Never really wait in tests (back-off, rate limits)."""
    monkeypatch.setattr(monitor.time, "sleep", lambda s: None)


@pytest.fixture
def cfg(tmp_path):
    return Config(webhook_url="https://discord.invalid/webhook", seen_file=str(tmp_path / "seen.json"),
                  epss=False, send_ok_message=False)


# ── Sample data ───────────────────────────────────────────────────────────────
CSAF_URL = "https://filestore.example.invalid/csaf_fg-ir-99-001.json"


def rss(items):
    body = "".join(
        f"""<item><title>{title}</title><link>https://fortiguard.fortinet.com/psirt/{adv}</link>
        <description>&lt;p&gt;&lt;strong&gt;CVSSv3 Score:&lt;/strong&gt; 9.8&lt;/p&gt;
        &lt;p&gt;{desc}&lt;/p&gt;</description><pubDate>{date}</pubDate>
        {f'<csaf:link>{csaf}</csaf:link>' if csaf else ''}</item>"""
        for adv, title, desc, date, csaf in items
    )
    return (
        '<?xml version="1.0"?><rss version="2.0" xmlns:csaf="https://fortiguard.fortinet.com/rss/ns/csaf">'
        f"<channel><title>PSIRT</title>{body}</channel></rss>"
    ).encode()


RSS = rss([
    ("FG-IR-99-001", "Heap overflow in sslvpn", "A heap overflow in FortiOS SSL-VPN ...",
     "Thu, 08 Jan 2099 00:00:00 -0700", CSAF_URL),
    ("FG-IR-99-002", "Old issue", "CVE-2099-0002 in FortiWeb", "Mon, 01 Dec 2098 00:00:00 -0700", None),
    ("FG-IR-99-003", "XSS in FortiMail", "CVE-2099-0003 cross-site scripting in FortiMail",
     "Fri, 09 Jan 2099 00:00:00 -0700", None),
])

CSAF = {
    "document": {"title": "Heap overflow in sslvpn", "tracking": {"initial_release_date": "2099-01-08T00:00:00"}},
    "product_tree": {"branches": [{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
        {"category": "product", "name": "FortiOS", "branches": [
            {"category": "product_version_range", "name": "FortiOS/>=7.4.0|<=7.4.2",
             "product": {"product_id": "FortiOS >=7.4.0|<=7.4.2"}},
            {"category": "product_version", "name": "FortiOS/7.2.5", "product": {"product_id": "FortiOS 7.2.5"}},
        ]},
        {"category": "product", "name": "FortiSASE", "branches": [
            {"category": "product_version_range", "name": "FortiSASE/25.3 all versions",
             "product": {"product_id": "FortiSASE 25.3 all versions"}},
        ]},
    ]}]},
    "vulnerabilities": [{
        "cve": "CVE-2099-0001",
        "scores": [{"cvss_v3": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}],
        "product_status": {"known_affected": ["FortiOS >=7.4.0|<=7.4.2", "FortiOS 7.2.5",
                                              "FortiSASE 25.3 all versions"]},
        "references": [{"url": "https://fortiguard.fortinet.com/psirt/FG-IR-99-001",
                        "summary": "A heap-based buffer overflow in FortiOS SSL-VPN may allow ..."}],
    }],
}

CVE5 = {
    "cveMetadata": {"cveId": "CVE-2099-0009", "datePublished": "2098-06-01T00:00:00"},
    "containers": {"cna": {
        "descriptions": [{"lang": "en", "value": "An old FortiProxy flaw ..."}],
        "metrics": [{"cvssV3_1": {"baseScore": 7.2, "baseSeverity": "HIGH"}}],
        "affected": [{"vendor": "Fortinet", "product": "FortiProxy", "versions": [
            {"version": "7.0.0", "lessThanOrEqual": "7.0.15", "status": "affected"},
            {"version": "7.2.0", "lessThan": "7.2.9", "status": "affected"},
        ]}],
        "references": [{"url": "https://fortiguard.com/psirt/FG-IR-98-050"}],
    }},
}


def kev_feed(*entries):
    return {"vulnerabilities": [
        {"cveID": cve, "vendorProject": vendor, "dateAdded": added, "dueDate": "2099-02-01",
         "vulnerabilityName": "Fortinet test vuln", "shortDescription": "Exploited flaw"}
        for cve, vendor, added in entries
    ]}


def routes(kev=None, csaf=CSAF, rss_content=RSS, cve5=None, epss=None):
    r = {
        monitor.FORTIGUARD_RSS_URL: FakeResponse(content=rss_content),
        CSAF_URL: FakeResponse(payload=csaf) if csaf else FakeResponse(404),
        monitor.KEV_URL: FakeResponse(payload=kev if kev is not None else kev_feed()),
        "https://cveawg.mitre.org/": FakeResponse(payload=cve5) if cve5 else FakeResponse(404),
    }
    if epss is not None:
        r[monitor.EPSS_URL] = FakeResponse(payload=epss)
    return r


def make_nvd_item(cve_id="CVE-2099-0101", desc="A flaw in FortiOS allows...", severity="CRITICAL", score=9.8,
                  matches=None, kev=None):
    return {"cve": {
        "id": cve_id,
        "published": "2099-01-01T00:00:00.000",
        "descriptions": [{"lang": "en", "value": desc}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score,
                                                                       "baseSeverity": severity}}]}
        if severity else {},
        "configurations": [{"nodes": [{"cpeMatch": matches or []}]}],
        "references": [{"url": "https://fortiguard.com/psirt/FG-IR-99-101"}],
        **({"cisaExploitAdd": kev, "cisaActionDue": "2099-02-01"} if kev else {}),
    }}


# ── Config ────────────────────────────────────────────────────────────────────
def test_config_requires_a_channel():
    with pytest.raises(ConfigError):
        Config.from_env({})


def test_config_dry_run_without_channel():
    assert Config.from_env({"DRY_RUN": "true"}).dry_run is True


def test_config_parses_values():
    cfg = Config.from_env({
        "DISCORD_WEBHOOK": "https://discord.invalid/x",
        "WATCHED_PRODUCTS": "FortiOS, FortiWeb",
        "MIN_SEVERITY": "high",
        "DAYS_BACK": "7",
        "SEND_OK_MESSAGE": "false",
        "SOURCES": "fortiguard, nvd",
        "INSTALLED_VERSIONS": "FortiGate=7.4.3",
    })
    assert cfg.products == ["FortiOS", "FortiWeb"]
    assert cfg.min_severity == "HIGH" and cfg.days_back == 7 and cfg.send_ok_message is False
    assert cfg.sources == ["fortiguard", "nvd"]
    assert cfg.installed_versions == {"fortios": "7.4.3"}  # FortiGate is an alias of FortiOS


@pytest.mark.parametrize("env", [
    {"MIN_SEVERITY": "SEVERE"}, {"DAYS_BACK": "abc"}, {"DAYS_BACK": "500"}, {"DRY_RUN": "maybe"},
    {"SOURCES": "twitter"}, {"INSTALLED_VERSIONS": "FortiOS"},
])
def test_config_rejects_bad_values(env):
    with pytest.raises(ConfigError):
        Config.from_env({"DISCORD_WEBHOOK": "https://discord.invalid/x", **env})


def test_config_notify_urls_without_discord():
    cfg = Config.from_env({"NOTIFY_URLS": "json://example.invalid", "DRY_RUN": "true"})
    assert cfg.notify_urls == ["json://example.invalid"] and cfg.webhook_url == ""


# ── Version ranges ────────────────────────────────────────────────────────────
@pytest.mark.parametrize("text,version,expected", [
    ("FortiOS/>=7.4.0|<=7.4.2", "7.4.2", True),
    (">=7.4.0|<=7.4.2", "7.4.3", False),
    (">=7.4.0|<=7.4.2", "7.2.9", False),
    ("7.2.5", "7.2.5", True),
    ("7.2.5", "7.2.6", False),
    ("25.3 all versions", "25.3.7", True),
    ("25.3 all versions", "25.4.0", False),
    ("all versions", "1.0", True),
    ("vers:fortios/>=7.0.0|<7.0.5", "7.0.5", False),
])
def test_csaf_ranges(text, version, expected):
    assert monitor.in_range(version, monitor.parse_csaf_range(text)) is expected


def test_version_compare_pads_components():
    assert monitor.in_range("7.4", {"exact": "7.4.0"})


def test_huge_version_numbers_do_not_raise():
    # More than 4300 digits used to raise ValueError and stop the whole run.
    huge = "9" * 5000
    rng = monitor.parse_csaf_range(f">=7.4.0|<={huge}")
    assert monitor.in_range("7.4.1", rng)
    assert not monitor.in_range(huge, {"end_incl": "7.4.2"})
    assert monitor.in_range("0" * 5000 + "7.4", {"exact": "7.4"})


def test_version_status():
    v = Vuln(id="X", affected=[("fortios", {"start_incl": "7.4.0", "end_incl": "7.4.2"})])
    assert monitor.version_status(v, {"fortios": "7.4.1"}) == "affected"
    assert monitor.version_status(v, {"fortios": "7.4.3"}) == "not_affected"
    assert monitor.version_status(v, {"fortiweb": "7.0.0"}) == "unknown"
    assert monitor.version_status(v, {}) == "unknown"


# ── FortiGuard ────────────────────────────────────────────────────────────────
def test_vuln_from_csaf():
    v = monitor.vuln_from_csaf(CSAF)
    assert v.cves == ["CVE-2099-0001"]
    assert (v.severity, v.score) == ("CRITICAL", 9.8)
    assert v.products == ["FortiOS", "FortiSASE"]
    assert ("fortios", {"start_incl": "7.4.0", "end_incl": "7.4.2"}) in v.affected
    assert ("fortisase", {"prefix": "25.3"}) in v.affected
    assert v.description.startswith("A heap-based buffer overflow")


def test_fetch_fortiguard_window_csaf_and_rss_fallback(cfg):
    vulns = monitor.fetch_fortiguard(cfg, now=NOW, session=FakeSession(routes()))
    by_id = {v.id: v for v in vulns}
    assert set(by_id) == {"FG-IR-99-001", "FG-IR-99-003"}  # FG-IR-99-002 is too old
    assert by_id["FG-IR-99-001"].affected  # from CSAF
    rss_only = by_id["FG-IR-99-003"]
    assert rss_only.cves == ["CVE-2099-0003"] and rss_only.score == 9.8 and rss_only.severity == "CRITICAL"
    assert rss_only.advisory == ("FG-IR-99-003", "https://fortiguard.fortinet.com/psirt/FG-IR-99-003")


def test_fetch_fortiguard_bad_csaf_falls_back_to_rss(cfg):
    vulns = monitor.fetch_fortiguard(cfg, now=NOW, session=FakeSession(routes(csaf=None)))
    v = next(v for v in vulns if v.id == "FG-IR-99-001")
    assert v.description.startswith("A heap overflow in FortiOS") and v.score == 9.8


def test_fetch_fortiguard_invalid_xml(cfg):
    with pytest.raises(monitor.SourceError):
        monitor.fetch_fortiguard(cfg, now=NOW, session=FakeSession(routes(rss_content=b"<rss><oops")))


# ── CVE.org / NVD ─────────────────────────────────────────────────────────────
def test_vuln_from_cve5():
    v = monitor.vuln_from_cve5(CVE5)
    assert v.id == "CVE-2099-0009" and (v.severity, v.score) == ("HIGH", 7.2)
    assert monitor.version_status(v, {"fortiproxy": "7.0.15"}) == "affected"
    assert monitor.version_status(v, {"fortiproxy": "7.2.9"}) == "not_affected"
    assert v.advisory[0] == "FG-IR-98-050"


def test_vuln_from_nvd_reads_cpe_ranges():
    item = make_nvd_item(matches=[{"criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", "vulnerable": True,
                                   "versionStartIncluding": "7.4.0", "versionEndExcluding": "7.4.4"}])
    v = monitor.vuln_from_nvd(item)
    assert v.products == ["Fortios"] and v.advisory[0] == "FG-IR-99-101"
    assert monitor.version_status(v, {"fortios": "7.4.3"}) == "affected"
    assert monitor.version_status(v, {"fortios": "7.4.4"}) == "not_affected"


def test_nvd_paginates_and_uses_last_modified(cfg):
    session = FakeSession({monitor.NVD_URL: [
        FakeResponse(payload={"totalResults": 2, "vulnerabilities": [make_nvd_item("CVE-2099-0101")]}),
        FakeResponse(payload={"totalResults": 2, "vulnerabilities": [make_nvd_item("CVE-2099-0102")]}),
    ]})
    items = monitor.fetch_fortinet_cves(cfg, now=NOW, session=session)
    assert [i["cve"]["id"] for i in items] == ["CVE-2099-0101", "CVE-2099-0102"]
    assert "lastModStartDate" in session.gets[0][1] and session.gets[1][1]["startIndex"] == 1


# ── HTTP retries ──────────────────────────────────────────────────────────────
def test_http_get_retries_then_succeeds():
    waits = []
    session = FakeSession({"https://x.invalid": [requests.Timeout("slow"), FakeResponse(503), FakeResponse(200)]})
    assert monitor.http_get(session, "https://x.invalid", sleep=waits.append).status_code == 200
    assert waits == [monitor.BACKOFF_SECONDS, 2 * monitor.BACKOFF_SECONDS]


def test_http_get_gives_up_and_does_not_retry_client_errors():
    with pytest.raises(monitor.SourceError, match="after 3 attempts"):
        monitor.http_get(FakeSession({"https://x.invalid": requests.Timeout("slow")}), "https://x.invalid")
    session = FakeSession({"https://x.invalid": FakeResponse(404)})
    with pytest.raises(monitor.SourceError, match="HTTP 404"):
        monitor.http_get(session, "https://x.invalid")
    assert len(session.gets) == 1


# ── Collection ────────────────────────────────────────────────────────────────
def test_collect_falls_back_to_nvd_when_fortiguard_fails(cfg):
    session = FakeSession({
        monitor.FORTIGUARD_RSS_URL: requests.ConnectionError("down"),
        monitor.NVD_URL: FakeResponse(payload={"totalResults": 1, "vulnerabilities": [make_nvd_item()]}),
    })
    vulns = monitor.collect(cfg, now=NOW, session=session)
    assert [v.id for v in vulns] == ["CVE-2099-0101"]


def test_collect_raises_when_every_source_fails(cfg):
    session = FakeSession({monitor.FORTIGUARD_RSS_URL: requests.ConnectionError("down"),
                           monitor.NVD_URL: requests.ConnectionError("down")})
    with pytest.raises(monitor.SourceError):
        monitor.collect(cfg, now=NOW, session=session)


def test_collect_deduplicates_nvd_against_fortiguard(cfg):
    cfg.sources = ["fortiguard", "nvd"]
    r = routes()
    r[monitor.NVD_URL] = FakeResponse(payload={"totalResults": 1,
                                               "vulnerabilities": [make_nvd_item("CVE-2099-0001")]})
    ids = [v.id for v in monitor.collect(cfg, now=NOW, session=FakeSession(r))]
    assert ids == ["FG-IR-99-001", "FG-IR-99-003"]


# ── Alerts ────────────────────────────────────────────────────────────────────
def advisory_vuln():
    v = monitor.vuln_from_csaf(CSAF_WITH_FIX)
    v.id, v.source = "FG-IR-99-001", "fortiguard"
    v.advisory = ("FG-IR-99-001", "https://fortiguard.fortinet.com/psirt/FG-IR-99-001")
    return v


CSAF_WITH_FIX = json.loads(json.dumps(CSAF))
CSAF_WITH_FIX["vulnerabilities"][0]["remediations"] = [{
    "category": "vendor_fix",
    "details": "FortiOS 7.4: Upgrade to 7.4.3 or above\nFortiOS 7.2: Upgrade to upcoming  7.2.6 or above\n"
               "FortiSASE 25.3: Fixed by Fortinet",
}]


def test_parse_remediation():
    fixes = monitor.vuln_from_csaf(CSAF_WITH_FIX).fixes
    assert fixes[0] == {"product": "fortios", "name": "FortiOS", "branch": "7.4", "fixed": "7.4.3",
                        "upcoming": False, "text": "Upgrade to 7.4.3 or above"}
    assert fixes[1]["upcoming"] is True and fixes[1]["fixed"] == "7.2.6"
    assert fixes[2]["fixed"] is None


@pytest.mark.parametrize("installed,lang,expected", [
    ({"fortios": "7.4.1"}, "en", "Upgrade FortiOS 7.4.1 → **7.4.3** or later"),
    ({"fortios": "7.4.1"}, "fr", "Mettre à jour FortiOS 7.4.1 → **7.4.3** ou plus récent"),
    ({"fortios": "7.2.5"}, "en", "Fix announced in FortiOS 7.2.6 (not released yet)"),
    ({}, "en", "FortiOS 7.4 → 7.4.3; FortiOS 7.2 → 7.2.6 (upcoming)"),
])
def test_advice(installed, lang, expected):
    assert monitor.advice(advisory_vuln(), installed, lang).startswith(expected)


def test_advice_other_branch_and_fallbacks():
    v = advisory_vuln()
    v.affected.append(("fortios", {"exact": "7.0.9"}))
    expected = "No fix listed for your branch FortiOS 7.0.9: move to 7.4.3"
    assert monitor.advice(v, {"fortios": "7.0.9"}).startswith(expected)
    assert monitor.advice(Vuln(id="X")) == "Read the advisory for fixes and workarounds"
    nvd = monitor.vuln_from_cve5(CVE5)  # fixed version derived from "lessThan"
    assert monitor.advice(nvd, {"fortiproxy": "7.2.3"}).startswith("Upgrade FortiProxy 7.2.3 → **7.2.9**")


def test_build_alert_layout():
    v = advisory_vuln()
    v.kev = {"added": "2099-01-09", "due": "2099-01-30"}
    alert = monitor.build_alert(v, epss=(0.5, 0.99), version="affected", now=NOW, installed={"fortios": "7.4.1"})
    embed = alert.embed
    fields = {f["name"]: f["value"] for f in embed["fields"]}
    assert alert.title == "\U0001f534 CRITICAL · FortiOS — Heap overflow in sslvpn"
    assert embed["author"]["name"] == "FortiGuard PSIRT · FG-IR-99-001"
    assert embed["description"].startswith(f"{monitor.WARNING} **ACTIVELY EXPLOITED (CISA KEV)**")
    assert "👉 **What to do**: Upgrade FortiOS 7.4.1 → **7.4.3** or later" in embed["description"]
    assert fields["EPSS"] == "**50.0%**" and fields["CVE"] == "CVE-2099-0001"
    assert "FortiOS 7.4.1 affected" in fields["Your version"]
    assert embed["color"] == 0x8B0000 and embed["timestamp"] == "2099-01-10T12:00:00Z"
    assert "[FortiGuard advisory](https://fortiguard.fortinet.com/psirt/FG-IR-99-001)" in fields["Links"]


def test_build_alert_in_french():
    alert = monitor.build_alert(advisory_vuln(), now=NOW, lang="fr", installed={"fortios": "7.4.1"})
    assert alert.title.startswith("\U0001f534 CRITIQUE · FortiOS")
    assert "**Que faire** : Mettre à jour" in alert.body
    assert "Publié le 2099-01-08" in alert.body


def test_build_alert_kev_update_and_truncation():
    v = Vuln(id="CVE-2099-0001", cves=["CVE-2099-0001"], description="x" * 2000, severity="HIGH", score=7.5)
    alert = monitor.build_alert(v, kev_update=True, now=NOW)
    assert alert.title.startswith(f"{monitor.WARNING} NOW EXPLOITED · \U0001f7e0 HIGH")
    assert "x" * 297 + "..." in alert.embed["description"] and "x" * 301 not in alert.embed["description"]
    assert alert.embed["url"] == "https://nvd.nist.gov/vuln/detail/CVE-2099-0001"


def test_whatsapp_text_uses_whatsapp_markup():
    text = monitor.whatsapp_text(monitor.build_alert(advisory_vuln(), now=NOW, installed={"fortios": "7.4.1"}))
    assert text.startswith("*\U0001f534 CRITICAL · FortiOS")
    assert "*7.4.3*" in text and "**" not in text and "](" not in text


def test_build_digest_sorted_and_limited():
    items = [(Vuln(id=f"FG-IR-99-{i:03d}", severity=sev, score=score, title="t", products=["FortiOS"]), "unknown")
             for i, (sev, score) in enumerate([("LOW", 3.1), ("CRITICAL", 9.8), ("HIGH", 7.5)] * 9)]
    alert = monitor.build_digest(items, now=NOW, limit=20)
    lines = alert.embed["description"].split("\n")
    assert alert.title == "📋 27 new Fortinet advisories"
    assert "CRITICAL" in lines[0] and lines[-1] == "… and 7 more"
    assert monitor.build_digest(items, lang="fr", now=NOW).title == "📋 27 nouveaux avis Fortinet"


def test_post_discord_retries_on_rate_limit(cfg):
    waits = []
    session = FakeSession(post_responses=[FakeResponse(429, {"retry_after": 0.5}), FakeResponse(204)])
    monitor.post_discord(cfg, {"content": "x"}, session=session, sleep=waits.append)
    assert waits == [0.5] and len(session.posts) == 2


def test_post_discord_error_hides_webhook_url(cfg):
    session = FakeSession(post_responses=[FakeResponse(404)])
    with pytest.raises(requests.HTTPError) as exc:
        monitor.post_discord(cfg, {"content": "x"}, session=session)
    assert "discord.invalid" not in str(exc.value)


def test_send_alert_uses_apprise(cfg, monkeypatch):
    sent = []
    cfg.webhook_url, cfg.notify_urls = "", ["json://example.invalid"]
    monkeypatch.setattr(monitor, "post_apprise", lambda c, a: sent.append(a.title))
    monitor.send_alert(cfg, monitor.Alert(title="t", body="b"))
    assert sent == ["t"]


def test_fetch_epss():
    ok = FakeSession({monitor.EPSS_URL: FakeResponse(payload={"data": [
        {"cve": "CVE-2099-0001", "epss": "0.25", "percentile": "0.9"}]})})
    assert monitor.fetch_epss(["CVE-2099-0001"], session=ok) == {"CVE-2099-0001": (0.25, 0.9)}
    down = FakeSession({monitor.EPSS_URL: requests.ConnectionError("down")})
    assert monitor.fetch_epss(["CVE-2099-0001"], session=down) == {}


# ── Seen store ────────────────────────────────────────────────────────────────
def test_load_seen_accepts_old_list_format(tmp_path):
    path = tmp_path / "seen.json"
    path.write_text('["CVE-2099-0001"]', encoding="utf-8")
    assert monitor.load_seen(str(path)) == {"CVE-2099-0001": {"notified": None, "kev": False}}


# ── run() ─────────────────────────────────────────────────────────────────────
def test_run_every_source_down_sends_nothing(cfg):
    cfg.send_ok_message = True
    session = FakeSession({monitor.FORTIGUARD_RSS_URL: requests.ConnectionError("down"),
                           monitor.NVD_URL: requests.ConnectionError("down")})
    assert monitor.run(cfg, session=session, now=NOW) == 1
    assert session.posts == []


def test_run_notifies_once_and_remembers_advisory_and_cves(cfg):
    assert monitor.run(cfg, session=FakeSession(routes()), now=NOW) == 0
    seen = monitor.load_seen(cfg.seen_file)
    assert {"FG-IR-99-001", "CVE-2099-0001", "FG-IR-99-003", "CVE-2099-0003"} <= set(seen)

    cfg.send_ok_message = True
    session = FakeSession(routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    assert len(session.posts) == 1 and "content" in session.posts[0]  # only "scan OK"


def test_run_filters_products_severity_and_versions(cfg):
    cfg.products = ["FortiOS"]
    cfg.installed_versions = {"fortios": "7.4.3"}  # not in the 7.4.0-7.4.2 range of FG-IR-99-001
    session = FakeSession(routes())
    monitor.run(cfg, session=session, now=NOW)
    assert session.posts == []  # FG-IR-99-003 is FortiMail, FG-IR-99-001 does not affect 7.4.3

    cfg.installed_versions = {"fortios": "7.4.1"}
    session = FakeSession(routes())
    monitor.run(cfg, session=session, now=NOW)
    titles = [json.dumps(p["embeds"][0], ensure_ascii=False) for p in session.posts]
    assert len(titles) == 1 and "FG-IR-99-001" in titles[0]


def test_run_kev_recent_addition_is_alerted_even_when_old(cfg):
    cfg.min_severity = "CRITICAL"  # KEV entries bypass the severity threshold
    kev = kev_feed(("CVE-2099-0009", "Fortinet", "2099-01-09"), ("CVE-2099-0777", "Other", "2099-01-09"))
    session = FakeSession(routes(kev=kev, cve5=CVE5, rss_content=rss([])))
    assert monitor.run(cfg, session=session, now=NOW) == 0
    titles = [json.dumps(p["embeds"][0], ensure_ascii=False) for p in session.posts]
    assert len(titles) == 1 and "CVE-2099-0009" in titles[0]
    assert monitor.load_seen(cfg.seen_file)["CVE-2099-0009"]["kev"] is True


def test_run_realerts_when_seen_cve_becomes_kev(cfg):
    monitor.save_seen(cfg.seen_file, {"CVE-2099-0001": {"notified": "2099-01-01", "kev": False}})
    session = FakeSession(routes(kev=kev_feed(("CVE-2099-0001", "Fortinet", "2099-01-09"))))
    monitor.run(cfg, session=session, now=NOW)
    titles = [json.dumps(p["embeds"][0], ensure_ascii=False) for p in session.posts]
    assert any("NOW EXPLOITED" in t and "FG-IR-99-001" in t for t in titles)


def test_run_old_kev_entry_is_recorded_silently(cfg):
    monitor.save_seen(cfg.seen_file, {"CVE-2099-0001": {"notified": None, "kev": False}})
    session = FakeSession(routes(kev=kev_feed(("CVE-2099-0001", "Fortinet", "2090-01-01"))))
    monitor.run(cfg, session=session, now=NOW)
    assert not any("FG-IR-99-001" in json.dumps(p["embeds"][0], ensure_ascii=False) for p in session.posts)
    assert monitor.load_seen(cfg.seen_file)["CVE-2099-0001"]["kev"] is True


def test_run_adds_epss(cfg):
    cfg.epss = True
    session = FakeSession(routes(epss={"data": [{"cve": "CVE-2099-0001", "epss": "0.9", "percentile": "0.999"}]}))
    monitor.run(cfg, session=session, now=NOW)
    post = next(p for p in session.posts if "FG-IR-99-001" in json.dumps(p["embeds"][0], ensure_ascii=False))
    fields = {f["name"]: f["value"] for f in post["embeds"][0]["fields"]}
    assert "90.0%" in fields["EPSS"]


def test_run_seen_file_is_valid_json(cfg):
    monitor.run(cfg, session=FakeSession(routes()), now=NOW)
    with open(cfg.seen_file, encoding="utf-8") as f:
        assert isinstance(json.load(f), dict)


def test_quiet_by_default():
    assert Config.from_env({"DRY_RUN": "true"}).send_ok_message is False
    assert Config().send_ok_message is False


# ── WhatsApp (CallMeBot) ──────────────────────────────────────────────────────
def test_config_callmebot_needs_both_values_and_valid_number():
    cfg = Config.from_env({"CALLMEBOT_PHONE": "+33 639980000", "CALLMEBOT_APIKEY": "000000"})
    assert cfg.callmebot_phone == "+33639980000"
    with pytest.raises(ConfigError):
        Config.from_env({"CALLMEBOT_PHONE": "+33639980000"})
    with pytest.raises(ConfigError):
        Config.from_env({"CALLMEBOT_PHONE": "not-a-number", "CALLMEBOT_APIKEY": "000000"})


def test_send_alert_whatsapp(cfg):
    cfg.webhook_url, cfg.callmebot_phone, cfg.callmebot_apikey = "", "+33639980000", "000000"
    session = FakeSession({monitor.CALLMEBOT_URL: FakeResponse(content=b"Message queued. You will receive it soon.")})
    monitor.send_alert(cfg, monitor.Alert(title="T", body="B" * 3000), session=session)
    url, params = session.gets[0]
    assert params["phone"] == "+33639980000" and params["text"].startswith("*T*")
    assert len(params["text"]) == monitor.WHATSAPP_MAX_CHARS


def test_whatsapp_error_hides_phone_and_key(cfg):
    cfg.callmebot_phone, cfg.callmebot_apikey = "+33639980000", "123456"
    session = FakeSession({monitor.CALLMEBOT_URL: FakeResponse(content=b"APIKey is invalid")})
    with pytest.raises(requests.HTTPError) as exc:
        monitor.post_callmebot(cfg, monitor.Alert(title="T", body="B"), session=session)
    assert "33639980000" not in str(exc.value) and "123456" not in str(exc.value)


def test_config_language_and_digest():
    cfg = Config.from_env({"DRY_RUN": "true", "ALERT_LANGUAGE": "FR", "DIGEST_THRESHOLD": "0"})
    assert cfg.language == "fr" and cfg.digest_threshold == 0
    with pytest.raises(ConfigError):
        Config.from_env({"DRY_RUN": "true", "ALERT_LANGUAGE": "de"})


def test_run_sends_one_digest_but_keeps_kev_alerts_separate(cfg):
    cfg.digest_threshold = 1
    kev = kev_feed(("CVE-2099-0003", "Fortinet", "2099-01-09"))
    extra = rss([
        ("FG-IR-99-001", "Heap overflow in sslvpn", "A heap overflow in FortiOS ...", "Thu, 08 Jan 2099 00:00:00 -0700",
         CSAF_URL),
        ("FG-IR-99-004", "Path traversal", "CVE-2099-0004 in FortiOS", "Fri, 09 Jan 2099 00:00:00 -0700", None),
        ("FG-IR-99-003", "XSS in FortiMail", "CVE-2099-0003 in FortiMail", "Fri, 09 Jan 2099 00:00:00 -0700", None),
    ])
    session = FakeSession(routes(kev=kev, rss_content=extra))
    assert monitor.run(cfg, session=session, now=NOW) == 0
    titles = [p["embeds"][0]["title"] for p in session.posts]
    assert titles[0] == "📋 2 new Fortinet advisories"
    assert len(titles) == 2 and "XSS in FortiMail" in titles[1]  # the KEV one has its own alert
    assert {"FG-IR-99-001", "FG-IR-99-004", "FG-IR-99-003"} <= set(monitor.load_seen(cfg.seen_file))


# ── Vendors (a fictitious second vendor proves the multi-vendor mechanics) ────
ACME_FEED_URL = "https://acme.example.invalid/advisories.json"


def fetch_acme(cfg, now=None, session=requests, sleep=None):
    data = monitor.http_get(session, ACME_FEED_URL, sleep=sleep, what="Acme feed").json()
    return [Vuln(id=a["id"], cves=a["cves"], title=a["title"], severity="HIGH", score=7.5, products=a["products"],
                 advisory=(a["id"], f"https://acme.example.invalid/{a['id']}"), source="acme-psirt")
            for a in data]


ACME = monitor.Vendor(
    key="acme", name="Acme", advisory_source="acme-psirt", fetch_advisories=fetch_acme, source_name="Acme PSIRT",
    advisory_label={"en": "Acme advisory", "fr": "Avis Acme"}, nvd_keyword="acme", kev_vendor="Acme",
    product_hint=lambda name: name.startswith("acme"),
    advisory_url_re=re.compile(r"https://acme\.example\.invalid/(ACME-[0-9]+)"),
    default_products=("AcmeOS",), aliases={"acmebox": "acmeos"},
)

ACME_FEED = [{"id": "ACME-1", "cves": ["CVE-2099-0501"], "title": "Overflow in AcmeOS", "products": ["AcmeOS"]}]


@pytest.fixture
def acme(monkeypatch):
    monkeypatch.setitem(monitor.VENDORS_REGISTRY, "acme", ACME)
    return ACME


class VendorSession(FakeSession):
    """FakeSession that answers NVD per keywordSearch: {keyword: response or exception}."""

    def __init__(self, routes=None, nvd=None):
        super().__init__(routes)
        self.nvd = nvd or {}

    def get(self, url, params=None, headers=None, timeout=None):
        if url.startswith(monitor.NVD_URL):
            self.gets.append((url, params))
            resp = self.nvd.get(params["keywordSearch"], requests.ConnectionError("down"))
            if isinstance(resp, Exception):
                raise resp
            return resp
        return super().get(url, params, headers, timeout)


def nvd_page(*items):
    return FakeResponse(payload={"totalResults": len(items), "vulnerabilities": list(items)})


def test_config_vendors(acme):
    assert Config.from_env({"DRY_RUN": "true"}).vendors == ["fortinet"]
    cfg = Config.from_env({"DRY_RUN": "true", "VENDORS": "Fortinet, ACME, fortinet"})
    assert cfg.vendors == ["fortinet", "acme"]
    with pytest.raises(ConfigError, match="VENDORS"):
        Config.from_env({"DRY_RUN": "true", "VENDORS": "fortinet, nobody"})


@pytest.mark.parametrize("raw,expected", [
    ("vendor", ["vendor"]), ("FortiGuard", ["fortiguard"]), ("nvd", ["nvd"]), ("vendor, nvd", ["vendor", "nvd"]),
])
def test_config_sources_accepts_vendor_alias_and_nvd(raw, expected):
    assert Config.from_env({"DRY_RUN": "true", "SOURCES": raw}).sources == expected
    assert Config().sources == ["vendor"]


def test_config_sources_rejects_unknown():
    with pytest.raises(ConfigError, match="SOURCES"):
        Config.from_env({"DRY_RUN": "true", "SOURCES": "vendor, bogus"})


@pytest.mark.parametrize("sources", [["vendor"], ["fortiguard"]])
def test_collect_fortiguard_is_an_alias_of_vendor(cfg, sources):
    cfg.sources = sources
    vulns = monitor.collect(cfg, now=NOW, session=FakeSession(routes()))
    assert [v.id for v in vulns] == ["FG-IR-99-001", "FG-IR-99-003"]
    assert {v.vendor for v in vulns} == {"fortinet"}


def test_products_for_attaches_entries_to_vendors(acme):
    cfg = Config()
    assert monitor.products_for(cfg, "fortinet") == monitor.DEFAULT_PRODUCTS
    assert monitor.products_for(cfg, "acme") == ["AcmeOS"]  # no Acme entry: its defaults
    cfg.products = ["FortiOS", "AcmeBox", "SSL-VPN"]  # SSL-VPN matches no vendor: applies to all
    assert monitor.products_for(cfg, "fortinet") == ["FortiOS", "SSL-VPN"]
    assert monitor.products_for(cfg, "acme") == ["AcmeBox", "SSL-VPN"]
    cfg.products = ["FortiGate"]
    assert monitor.products_for(cfg, "acme") == ["AcmeOS"]
    assert monitor.products_for(cfg, "fortinet") == ["FortiGate"]


def test_products_for_empty_defaults_means_every_product(monkeypatch):
    monkeypatch.setitem(monitor.VENDORS_REGISTRY, "acme",
                        dataclasses.replace(ACME, default_products=()))
    cfg = Config()
    assert monitor.products_for(cfg, "acme") == []
    assert monitor.is_watched(Vuln(id="X", products=["AcmeRouter"]), monitor.products_for(cfg, "acme"))


def test_norm_product_uses_every_vendor_alias(acme):
    assert monitor.norm_product("FortiGate") == "fortios"
    assert monitor.norm_product("Acme Box") == "acmeos"
    aliases = [k for v in monitor.VENDORS_REGISTRY.values() for k in v.aliases]
    assert len(aliases) == len(set(aliases))


def test_collect_two_vendors(cfg, acme):
    cfg.vendors = ["fortinet", "acme"]
    r = routes()
    r[ACME_FEED_URL] = FakeResponse(payload=ACME_FEED)
    vulns = monitor.collect(cfg, now=NOW, session=VendorSession(r))
    assert [(v.id, v.vendor) for v in vulns] == [
        ("FG-IR-99-001", "fortinet"), ("FG-IR-99-003", "fortinet"), ("ACME-1", "acme")]


def test_collect_falls_back_to_nvd_per_vendor(cfg, acme):
    cfg.vendors = ["fortinet", "acme"]
    r = routes()
    r[ACME_FEED_URL] = requests.ConnectionError("down")
    acme_item = make_nvd_item("CVE-2099-0502", "A flaw in AcmeOS")
    acme_item["cve"]["references"] = [{"url": "https://acme.example.invalid/ACME-2"}]
    session = VendorSession(r, nvd={"acme": nvd_page(acme_item)})
    vulns = monitor.collect(cfg, now=NOW, session=session)
    by_id = {v.id: v for v in vulns}
    assert set(by_id) == {"FG-IR-99-001", "FG-IR-99-003", "CVE-2099-0502"}
    acme_vuln = by_id["CVE-2099-0502"]
    assert acme_vuln.vendor == "acme" and acme_vuln.advisory == ("ACME-2", "https://acme.example.invalid/ACME-2")
    assert [p["keywordSearch"] for u, p in session.gets if u == monitor.NVD_URL] == ["acme"]  # Fortinet did not fail


def test_collect_one_vendor_failing_is_not_an_error(cfg, acme):
    cfg.vendors = ["fortinet", "acme"]
    r = routes()
    r[ACME_FEED_URL] = requests.ConnectionError("down")
    vulns = monitor.collect(cfg, now=NOW, session=VendorSession(r))  # Acme feed and Acme NVD both down
    assert {v.vendor for v in vulns} == {"fortinet"}


def test_collect_raises_when_every_vendor_fails(cfg, acme):
    cfg.vendors = ["fortinet", "acme"]
    session = VendorSession({monitor.FORTIGUARD_RSS_URL: requests.ConnectionError("down"),
                             ACME_FEED_URL: requests.ConnectionError("down")})
    with pytest.raises(monitor.SourceError, match="Fortinet: .*Acme: "):
        monitor.collect(cfg, now=NOW, session=session)


def test_fetch_nvd_cves_uses_vendor_keyword(cfg, acme):
    session = VendorSession(nvd={"acme": nvd_page(make_nvd_item())})
    assert len(monitor.fetch_nvd_cves(cfg, acme, now=NOW, session=session)) == 1
    assert session.gets[0][1]["keywordSearch"] == "acme"


def test_fetch_kev_filters_by_vendor(acme):
    feed = kev_feed(("CVE-2099-0001", "Fortinet", "2099-01-09"), ("CVE-2099-0501", "ACME", "2099-01-09"),
                    ("CVE-2099-0777", "Other", "2099-01-09"))
    session = FakeSession({monitor.KEV_URL: FakeResponse(payload=feed)})
    default = monitor.fetch_kev(session=session)
    assert set(default) == {"CVE-2099-0001"} and default["CVE-2099-0001"]["vendor"] == "fortinet"
    both = monitor.fetch_kev(session=session, vendors=["fortinet", "acme"])
    assert {k: v["vendor"] for k, v in both.items()} == {"CVE-2099-0001": "fortinet", "CVE-2099-0501": "acme"}


def test_build_alert_names_the_vendor_source(acme):
    v = Vuln(id="ACME-1", cves=["CVE-2099-0501"], source="acme-psirt", vendor="acme",
             advisory=("ACME-1", "https://acme.example.invalid/ACME-1"))
    embed = monitor.build_alert(v, now=NOW).embed
    links = {f["name"]: f["value"] for f in embed["fields"]}["Links"]
    assert embed["author"]["name"] == "Acme PSIRT · ACME-1"
    assert "[Acme advisory](https://acme.example.invalid/ACME-1)" in links
    assert embed["footer"]["text"] == "Acme Security Monitor"
    fr = monitor.build_alert(v, now=NOW, lang="fr").embed
    assert "[Avis Acme](" in {f["name"]: f["value"] for f in fr["fields"]}["Liens"]


def test_build_alert_fortinet_texts_unchanged():
    fr = monitor.build_alert(advisory_vuln(), now=NOW, lang="fr").embed
    assert "[Avis FortiGuard](https://fortiguard.fortinet.com/psirt/FG-IR-99-001)" in fr["fields"][-1]["value"]
    nvd = monitor.build_alert(Vuln(id="CVE-2099-0001", cves=["CVE-2099-0001"], source="nvd"), now=NOW).embed
    assert nvd["author"]["name"] == "NVD · CVE-2099-0001"


def test_build_digest_titles_per_vendor(acme):
    fortinet = (Vuln(id="FG-IR-99-001", severity="HIGH"), "unknown")
    other = (Vuln(id="ACME-1", severity="HIGH", vendor="acme"), "unknown")
    assert monitor.build_digest([fortinet], now=NOW).title == "📋 1 new Fortinet advisories"
    assert monitor.build_digest([other], now=NOW).title == "📋 1 new Acme advisories"
    assert monitor.build_digest([fortinet, other], now=NOW).title == "📋 2 new security advisories (Fortinet & Acme)"
    assert (monitor.build_digest([fortinet, other], lang="fr", now=NOW).title
            == "📋 2 nouveaux avis de sécurité (Fortinet & Acme)")
    assert monitor.build_digest([fortinet], lang="fr", now=NOW).title == "📋 1 nouveaux avis Fortinet"
    # The signature names the vendor(s) of the advisories.
    assert monitor.build_digest([fortinet], now=NOW).embed["footer"]["text"] == "Fortinet Security Monitor"
    assert monitor.build_digest([other], now=NOW).embed["footer"]["text"] == "Acme Security Monitor"
    assert (monitor.build_digest([fortinet, other], now=NOW).embed["footer"]["text"]
            == "Fortinet & Acme Security Monitor")
    assert monitor.build_alert(fortinet[0], now=NOW).embed["footer"]["text"] == "Fortinet Security Monitor"


@pytest.mark.parametrize("vendors,lang,expected", [
    (["fortinet"], "en", "✅ Fortinet scan OK: nothing new in the last 3 day(s) (0 IDs tracked)."),
    (["fortinet"], "fr", "✅ Analyse Fortinet OK : rien de nouveau ces 3 dernier(s) jour(s) (0 identifiants suivis)."),
    (["fortinet", "acme"], "en", "✅ Fortinet & Acme scan OK: nothing new in the last 3 day(s) (0 IDs tracked)."),
    (["fortinet", "acme"], "fr",
     "✅ Analyse Fortinet & Acme OK : rien de nouveau ces 3 dernier(s) jour(s) (0 identifiants suivis)."),
])
def test_scan_ok_names_the_vendors(cfg, acme, vendors, lang, expected):
    cfg.vendors, cfg.language, cfg.send_ok_message = vendors, lang, True
    r = routes(rss_content=rss([]))
    r[ACME_FEED_URL] = FakeResponse(payload=[])
    session = VendorSession(r)
    assert monitor.run(cfg, session=session, now=NOW) == 0
    assert session.posts == [{"content": expected}]


def test_vendor_names():
    assert monitor.vendor_names(["fortinet"]) == "Fortinet"
    assert monitor.vendor_names(["fortinet", "b", "c"]) == "Fortinet, b & c"


RSS_ITEMS_FORTIMAIL = ("FG-IR-99-003", "XSS in FortiMail", "CVE-2099-0003 cross-site scripting in FortiMail",
                       "Fri, 09 Jan 2099 00:00:00 -0700", None)


def test_run_two_vendors_filters_each_with_its_products_and_kev(cfg, acme):
    cfg.vendors = ["fortinet", "acme"]
    cfg.products = ["FortiMail"]  # Acme has no entry: its default products (AcmeOS) apply
    feed = ACME_FEED + [{"id": "ACME-3", "cves": ["CVE-2099-0503"], "title": "Bug in AcmeRouter",
                         "products": ["AcmeRouter"]}]
    kev = kev_feed(("CVE-2099-0504", "Acme", "2099-01-09"), ("CVE-2099-0777", "Other", "2099-01-09"))
    kev["vulnerabilities"][0]["vulnerabilityName"] = "AcmeOS command injection"  # no CVE.org record: KEV text
    r = routes(rss_content=rss([RSS_ITEMS_FORTIMAIL]), kev=kev)
    r[ACME_FEED_URL] = FakeResponse(payload=feed)
    session = VendorSession(r)
    assert monitor.run(cfg, session=session, now=NOW) == 0
    sent = {p["embeds"][0]["author"]["name"] for p in session.posts}
    assert sent == {"FortiGuard PSIRT · FG-IR-99-003", "Acme PSIRT · ACME-1", "CISA KEV · CVE-2099-0504"}


# ── Ubiquiti UniFi (fictitious bulletins 999/998/997, CVE-2099-*, example.invalid) ──
def para(*lines):
    return "<p>" + "<br>".join(lines) + "</p>"


def impact(score, vector, cve):
    return para("<strong>Impact:</strong>") + para("CVSS v3.1 Severity and Metrics:", f"Base Score: {score}",
                                                 "Vector:&nbsp;", f"CVSS: {vector}", f"CVE: {cve} (Example Researcher)")


NETWORK_AFFECTED = para("Official Release: UniFi Network application (Version 10.1.85 and earlier)",
                     "Release Candidate: UniFi Network application (Version 10.2.93 and earlier)",
                     "UniFi Express (UX): UniFi Network application (Version 9.0.114 and earlier)")
NETWORK_MITIGATION = para("Official Release: Update UniFi Network application to Version 10.1.89 or later.",
                       "Release Candidate: Update UniFi Network application to Version 10.2.97 or later.",
                       "UniFi Express (UX): Update UniFi Express firmware to 4.0.13 or later, which updates the "
                       "UniFi Network application to Version 9.0.118 or later.")
VECTOR_CRIT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
VECTOR_HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"

UNIFI_999 = (
    "<h2>Overview</h2>" + para("Published: January 9, 2099", "Version: 1.0", "Revision: 1.0") + "<p>&nbsp;</p>"
    + "<p><strong>Summary 1 of 3</strong></p><p>\xa0</p>"
    + para("A malicious actor could exploit a Command Injection vulnerability found in UniFi Network application.")
    + para("<strong>Affected Products:</strong>") + "<p>\xa0</p>" + NETWORK_AFFECTED
    + para("<strong>Mitigation:</strong>") + NETWORK_MITIGATION
    + impact("10.0 (Critical)", VECTOR_CRIT, "CVE-2099-1001")
    + "<p><strong>Summary 2 of 3</strong></p>"
    + para("A malicious actor could exploit an Out-of-bounds Write vulnerability found in certain devices.")
    + para("<strong>Affected Products:</strong>")
    + "<ul><li>UDM, UDM-Pro, UDM-SE and UCG-Max (Version 5.1.15 and earlier)</li>"
      "<li>UniFi Protect Floodlight(Version 1.13.4 and earlier)</li>"
      "<li>UniFi Protect Application (Version 7.1.87 and earlier)</li></ul>"
    + para("<strong>Mitigation:</strong>")
    + para("Update your UDM, UDM-Pro, UDM-SE and UCG-Max to Version 5.1.19 or later.",
        "Update UniFi Protect Floodlight to Version 1.13.6 or later",
        "Update the UniFi Protect Application to Version 7.2.105 or later .")
    + impact("7.5 High", VECTOR_HIGH, "CVE-2099-1002")
    + "<p><strong>Summary 3 of 3</strong></p>"
    + para("A second flaw in UniFi Network application.")
    + para("<strong>Affected Products:</strong>") + NETWORK_AFFECTED
    + para("<strong>Mitigation:</strong>") + NETWORK_MITIGATION
    + impact("9.1 Critical", "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", "CVE-2099-1003")
    + para("Note: This CVE can be chained with CVE-2099-1009.")
    + para("<strong>Reference Links:</strong>", "https://community.example.invalid/releases/UniFi-Network-10-1-89")
)

UNIFI_998 = (
    "<h2>Overview</h2>" + para("Published: January 8, 2099", "Version: 1.0")
    + para("An Improper Access Control vulnerability in UniFi Access Application could allow privilege escalation.")
    + para("<strong>Affected Products:</strong>", "UniFi Access Application (Version 3.3.22 through 3.4.31).")
    + para("<strong>Mitigation:</strong>", "Update your UniFi Access Application to Version 4.0.21 or later.")
    + impact("8.8 High", VECTOR_HIGH, "CVE-2099-1004")
)

UNIFI_LINK = "https://community.example.invalid/releases/Security-Advisory-Bulletin-{}/00000000"


def unifi_rss(items):
    body = "".join(
        f"<item><title><![CDATA[{title}]]></title><link>{link}</link>"
        f"<description><![CDATA[{desc}]]></description><pubDate>{date}</pubDate></item>"
        for title, link, desc, date in items
    )
    return f'<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>{body}</channel></rss>'.encode()


UNIFI_RSS = unifi_rss([
    ("Security Advisory Bulletin 999", UNIFI_LINK.format(999), UNIFI_999, "Fri, 09 Jan 2099 10:00:00 GMT"),
    ("Security Advisory Bulletin 998", UNIFI_LINK.format(998), UNIFI_998, "Thu, 08 Jan 2099 10:00:00 GMT"),
    ("Security Advisory Bulletin 997", UNIFI_LINK.format(997), UNIFI_998, "Mon, 01 Dec 2098 10:00:00 GMT"),
    ("Security Advisory Bulletin 996", UNIFI_LINK.format(996), UNIFI_998, "not a date"),
    ("Release notes", "https://community.example.invalid/x", "<p>Nothing</p>", "Fri, 09 Jan 2099 11:00:00 GMT"),
])


def unifi_vulns():
    return {v.id: v for v in monitor.vulns_from_unifi_item(
        "Security Advisory Bulletin 999", UNIFI_LINK.format(999), UNIFI_999, "2099-01-09")}


def test_unifi_text_keeps_lines():
    text = monitor.unifi_text("<h2>Overview</h2><p>A&amp;B<br/>C\xa0D</p><p>&nbsp;</p><ul><li>E</li><li>F</li></ul>")
    assert text == "Overview\nA&B\nC D\nE\nF"


@pytest.mark.parametrize("line,expected", [
    ("UniFi Access Application (Version 4.3.22 and earlier)",
     ("UniFi Access Application", ["UniFi Access Application"], {"end_incl": "4.3.22"})),
    ("UniFi Access Application (Version 3.3.22 through 3.4.31).",
     ("UniFi Access Application", ["UniFi Access Application"], {"start_incl": "3.3.22", "end_incl": "3.4.31"})),
    ("UniFi Protect Floodlight(Version 1.13.4 and earlier)",
     ("UniFi Protect Floodlight", ["UniFi Protect Floodlight"], {"end_incl": "1.13.4"})),
    ("Official Release: UniFi Network application (Version 10.1.85 and earlier)",
     ("UniFi Network application", ["UniFi Network application"], {"end_incl": "10.1.85"})),
    ("UniFi Express (UX): UniFi Network application (Version 9.0.114 and earlier)",
     ("UniFi Network application", ["UniFi Network application"], {"end_incl": "9.0.114"})),
    ("UDM, UDM-Pro, UDM-SE, EFG and UCG-Fiber (Version 5.1.15 and earlier)",
     ("UDM, UDM-Pro, UDM-SE, EFG and UCG-Fiber", ["UDM", "UDM-Pro", "UDM-SE", "EFG", "UCG-Fiber"],
      {"end_incl": "5.1.15"})),
    ("Dream Machines, Cloud Gateways, and Dream Wall (Version 5.1.26 and earlier)",
     ("Dream Machines, Cloud Gateways, and Dream Wall",
      ["Dream Machines", "Cloud Gateways", "Dream Wall", *monitor.UNIFI_FAMILIES["dreammachines"],
       *monitor.UNIFI_FAMILIES["cloudgateways"], "UDW"],
      {"end_incl": "5.1.26"})),
    ("UDB-Pro/UDB-Pro-Sector (Version 1.4.1 and earlier)",
     ("UDB-Pro/UDB-Pro-Sector", ["UDB-Pro", "UDB-Pro-Sector"], {"end_incl": "1.4.1"})),
    ("SolarPoint / SolarSwitch (Version 2.0.2 and earlier)",
     ("SolarPoint / SolarSwitch", ["SolarPoint", "SolarSwitch"], {"end_incl": "2.0.2"})),
    ("UniFi Enterprise Audio/Video Bridge (Version 1.0.10 and earlier)",
     ("UniFi Enterprise Audio/Video Bridge", ["UniFi Enterprise Audio/Video Bridge"], {"end_incl": "1.0.10"})),
])
def test_parse_unifi_affected(line, expected):
    assert monitor.parse_unifi_affected(line) == expected


@pytest.mark.parametrize("line", ["", "UniFi Access Application", "(Version 1.2.3 and earlier)", "\xa0"])
def test_parse_unifi_affected_rejects_lines_without_product_or_version(line):
    assert monitor.parse_unifi_affected(line) is None


@pytest.mark.parametrize("line,expected", [
    ("Update your UniFi Access Application to Version 4.3.24 or later.",
     ("UniFi Access Application", ["UniFi Access Application"], "4.3.24")),
    ("Update UniFi Protect Floodlight to Version 1.13.6 or later",
     ("UniFi Protect Floodlight", ["UniFi Protect Floodlight"], "1.13.6")),
    ("Update the UniFi Protect Application to Version 7.2.105 or later .",
     ("UniFi Protect Application", ["UniFi Protect Application"], "7.2.105")),
    ("Official Release: Update UniFi Network application to Version 10.1.89 or later.",
     ("UniFi Network application", ["UniFi Network application"], "10.1.89")),
    ("UniFi Express (UX): Update UniFi Express firmware to 4.0.13 or later, which updates the UniFi Network "
     "application to Version 9.0.118 or later.", ("UniFi Express firmware", ["UniFi Express firmware"], "9.0.118")),
    ("Update your Express 7 to Version 5.1.31 or later.", ("Express 7", ["Express 7"], "5.1.31")),
    ("Update your UDM-Beast 5.1.11 or later.", ("UDM-Beast", ["UDM-Beast"], "5.1.11")),
])
def test_parse_unifi_mitigation(line, expected):
    assert monitor.parse_unifi_mitigation(line) == expected


def test_parse_unifi_mitigation_without_version():
    assert monitor.parse_unifi_mitigation("Contact support.") is None


def test_parse_unifi_bulletin_blocks_scores_and_cves():
    blocks = monitor.parse_unifi_bulletin(monitor.unifi_text(UNIFI_999))
    assert len(blocks) == 3
    first, second, third = blocks
    assert first["summary"].startswith("A malicious actor could exploit a Command Injection")
    assert (first["score"], first["severity"], first["vector"]) == (10.0, "CRITICAL", VECTOR_CRIT)
    assert (second["score"], second["severity"], second["vector"]) == (7.5, "HIGH", VECTOR_HIGH)
    assert first["cves"] == ["CVE-2099-1001"] and third["cves"] == ["CVE-2099-1003"]  # not the CVE of the note
    assert [len(b["affected"]) for b in blocks] == [3, 3, 3] and all(not b["unparsed"] for b in blocks)


def test_parse_unifi_bulletin_without_summary_marker():
    blocks = monitor.parse_unifi_bulletin(monitor.unifi_text(UNIFI_998))
    assert len(blocks) == 1
    assert blocks[0]["summary"].startswith("An Improper Access Control")  # overview lines dropped
    assert blocks[0]["affected"] == [("UniFi Access Application", ["UniFi Access Application"],
                                      {"start_incl": "3.3.22", "end_incl": "3.4.31"})]
    assert blocks[0]["fixes"][0]["fixed"] == "4.0.21" and blocks[0]["fixes"][0]["branch"] == "3.4"


def test_parse_unifi_bulletin_matches_mitigations_by_name_and_reports_unknown_lines():
    text = "\n".join([
        "Affected Products:",
        "UniFi OS Server (Version 5.1.21 and earlier)",
        "Cloud Keys, Network Attached Storage and Express 7 (Version 5.1.26 and earlier)",
        "Something odd without a version",
        "Mitigation:",
        "Update your UniFi OS Server to Version 5.1.37 or later.",
        "Update your Cloud Keys and Express 7 to Version 5.1.31 or later.",
        "Update your Network Attached Storage to Version 5.1.32 or later.",
        "Update your UDM-Beast 5.1.11 or later.",
        "Impact:",
        "Base Score: 9.9 Critical",
        "CVE: CVE-2099-1010",
    ])
    block = monitor.parse_unifi_bulletin(text)[0]
    fixed = {f["product"]: f["fixed"] for f in block["fixes"]}
    cloud_keys = {monitor.norm_product(m): "5.1.31" for m in monitor.UNIFI_FAMILIES["cloudkeys"]}
    assert fixed == {"unifiosserver": "5.1.37", "cloudkeys": "5.1.31", "networkattachedstorage": "5.1.32",
                     "express7": "5.1.31", **cloud_keys}
    assert block["unparsed"] == ["Something odd without a version"]


def test_parse_unifi_bulletin_single_unmatched_mitigation_applies_to_every_product():
    text = "Affected Products:\nUDM (Version 5.1.15 and earlier)\nEF-Core (Version 5.1.18 and earlier)\n" \
           "Mitigation:\nUpdate every gateway to Version 5.1.19 or later.\nImpact:\nBase Score: 9.0 Critical"
    block = monitor.parse_unifi_bulletin(text)[0]
    assert [(f["product"], f["branch"], f["fixed"]) for f in block["fixes"]] == [
        ("udm", "5.1", "5.1.19"), ("efcore", "5.1", "5.1.19")]


def test_vulns_from_unifi_item_groups_issues_by_products():
    by_id = unifi_vulns()
    assert set(by_id) == {"UI-SAB-999/CVE-2099-1001", "UI-SAB-999/CVE-2099-1002"}
    network = by_id["UI-SAB-999/CVE-2099-1001"]
    assert network.cves == ["CVE-2099-1001", "CVE-2099-1003"]
    assert (network.score, network.severity, network.cvss_vector) == (10.0, "CRITICAL", VECTOR_CRIT)
    assert network.description.startswith("A malicious actor could exploit a Command Injection")
    assert network.title == "Command Injection (Bulletin 999)"
    assert network.products == ["UniFi Network application"] and len(network.affected) == 3
    assert len(network.fixes) == 3  # the two blocks share the same fixes
    assert network.advisory == ("UI-SAB-999", UNIFI_LINK.format(999))
    assert (network.published, network.source, network.vendor) == ("2099-01-09", "ubiquiti", "unifi")
    devices = by_id["UI-SAB-999/CVE-2099-1002"]
    assert devices.products == ["UDM, UDM-Pro, UDM-SE and UCG-Max", "UniFi Protect Floodlight",
                                "UniFi Protect Application"]
    assert ("udmpro", {"end_incl": "5.1.15"}) in devices.affected
    assert ("unifiprotectfloodlight", {"end_incl": "1.13.4"}) in devices.affected
    assert (devices.score, devices.severity) == (7.5, "HIGH")


def test_vulns_from_unifi_item_ids_are_stable_and_single_group_uses_bulletin_id():
    blocks = UNIFI_999.split("<p><strong>Summary ")
    reordered = blocks[0] + "<p><strong>Summary " + "<p><strong>Summary ".join([blocks[2], blocks[1], blocks[3]])
    ids = {v.id for v in monitor.vulns_from_unifi_item("Security Advisory Bulletin 999", "", reordered)}
    assert ids == set(unifi_vulns())
    single = monitor.vulns_from_unifi_item("Security Advisory Bulletin 998", UNIFI_LINK.format(998), UNIFI_998)
    assert [v.id for v in single] == ["UI-SAB-998"] and single[0].cves == ["CVE-2099-1004"]
    assert monitor.vulns_from_unifi_item("Release notes", "", UNIFI_998) == []


def test_vulns_from_unifi_item_block_without_cve_gets_a_product_suffix():
    no_cve = UNIFI_998.replace("CVE: CVE-2099-1004 (Example Researcher)", "")
    raw = UNIFI_999 + "<p><strong>Summary 4 of 4</strong></p>" + no_cve
    ids = [v.id for v in monitor.vulns_from_unifi_item("Security Advisory Bulletin 997", "", raw)]
    assert ids == ["UI-SAB-997/CVE-2099-1001", "UI-SAB-997/CVE-2099-1002", "UI-SAB-997/unifiaccessapplication"]


def test_fetch_unifi_window_and_malformed_items(cfg, capsys):
    session = FakeSession({monitor.UBIQUITI_RSS_URL: FakeResponse(content=UNIFI_RSS)})
    vulns = monitor.fetch_unifi(cfg, now=NOW, session=session)
    assert [v.id for v in vulns] == ["UI-SAB-999/CVE-2099-1001", "UI-SAB-999/CVE-2099-1002", "UI-SAB-998"]
    out = capsys.readouterr().out
    assert "[WARN] Ubiquiti RSS: item 'Security Advisory Bulletin 996' has no valid pubDate" in out
    assert "[WARN] Ubiquiti RSS: item 'Release notes' is not a readable bulletin" in out
    assert session.gets[0][0] == monitor.UBIQUITI_RSS_URL


def test_fetch_unifi_invalid_xml(cfg):
    session = FakeSession({monitor.UBIQUITI_RSS_URL: FakeResponse(content=b"<rss><oops")})
    with pytest.raises(monitor.SourceError, match="Ubiquiti RSS is not valid XML"):
        monitor.fetch_unifi(cfg, now=NOW, session=session)


@pytest.mark.parametrize("installed,lang,expected", [
    ({"unifinetworkapplication": "9.0.114"}, "en", "Upgrade UniFi Network application 9.0.114 → **9.0.118** or later"),
    ({"unifinetworkapplication": "10.1.80"}, "en", "Upgrade UniFi Network application 10.1.80 → **10.1.89** or later"),
    ({"unifinetworkapplication": "10.2.50"}, "en", "Upgrade UniFi Network application 10.2.50 → **10.2.97** or later"),
    ({"unifinetworkapplication": "10.2.50"}, "fr",
     "Mettre à jour UniFi Network application 10.2.50 → **10.2.97** ou plus récent"),
    ({}, "en", "UniFi Network application 10.1 → 10.1.89; UniFi Network application 10.2 → 10.2.97; "
               "UniFi Network application 9.0 → 9.0.118"),
])
def test_unifi_advice_network_application(installed, lang, expected):
    assert monitor.advice(unifi_vulns()["UI-SAB-999/CVE-2099-1001"], installed, lang) == expected


@pytest.mark.parametrize("installed,lang,expected", [
    ({"unifiprotectapplication": "7.1.50"}, "en", "Upgrade UniFi Protect Application 7.1.50 → **7.2.105** or later"),
    ({"unifiprotectapplication": "7.1.50"}, "fr",
     "Mettre à jour UniFi Protect Application 7.1.50 → **7.2.105** ou plus récent"),
    ({"udmpro": "5.1.15"}, "en", "Upgrade UDM-Pro 5.1.15 → **5.1.19** or later"),
])
def test_unifi_advice_devices(installed, lang, expected):
    assert monitor.advice(unifi_vulns()["UI-SAB-999/CVE-2099-1002"], installed, lang) == expected


def test_unifi_installed_versions_and_version_status():
    installed = "UniFi Network Application=9.0.114, UDM-Pro=5.1.15"
    cfg = Config.from_env({"DRY_RUN": "true", "INSTALLED_VERSIONS": installed})
    assert cfg.installed_versions == {"unifinetworkapplication": "9.0.114", "udmpro": "5.1.15"}
    by_id = unifi_vulns()
    network, devices = by_id["UI-SAB-999/CVE-2099-1001"], by_id["UI-SAB-999/CVE-2099-1002"]
    assert monitor.version_status(network, cfg.installed_versions) == "affected"
    assert monitor.version_status(devices, cfg.installed_versions) == "affected"
    assert monitor.version_status(network, {"unifinetworkapplication": "10.2.90"}) == "affected"  # second range
    assert monitor.version_status(network, {"unifinetworkapplication": "10.2.97"}) == "not_affected"
    assert monitor.version_status(network, {monitor.norm_product("UniFi Network"): "10.2.97"}) == "not_affected"
    # '10.1.85 and earlier' (official release) also covers 9.0.118: channel ranges have no lower bound.
    assert monitor.version_status(network, {"unifinetworkapplication": "9.0.118"}) == "affected"
    assert monitor.version_status(devices, {"udmpro": "5.1.19"}) == "not_affected"


def test_unifi_product_hint_and_owner():
    for name in ["UniFi Network Application", "UDM-Pro", "UCG-Max", "UX", "Express 7", "EF-Core", "UNVR",
                 "airMAX M", "EdgeMAX EdgeSwitch", "WiFiman Desktop", "UID Enterprise Agent", "SolarPoint", "UCRM"]:
        assert monitor.product_owner(name) == "unifi", name
    for name in ["FortiGate", "FortiOS", "FortiUnifiedThing", "SSL-VPN"]:
        assert monitor.product_owner(name) != "unifi", name
    assert not monitor.unifi_product_hint("fortiunifi")


def test_unifi_aliases():
    assert monitor.norm_product("UniFi Network") == "unifinetworkapplication"
    assert monitor.norm_product("UniFi Protect") == "unifiprotectapplication"
    assert monitor.norm_product("FortiGate") == "fortios"
    aliases = [k for v in monitor.VENDORS_REGISTRY.values() for k in v.aliases]
    assert len(aliases) == len(set(aliases))


def test_products_for_and_is_watched_with_fortinet_and_unifi():
    cfg = Config(vendors=["fortinet", "unifi"], products=["FortiGate", "UniFi Network Application"])
    assert monitor.products_for(cfg, "fortinet") == ["FortiGate"]
    assert monitor.products_for(cfg, "unifi") == ["UniFi Network Application"]
    by_id = unifi_vulns()
    assert monitor.is_watched(by_id["UI-SAB-999/CVE-2099-1001"], monitor.products_for(cfg, "unifi"))
    assert not monitor.is_watched(by_id["UI-SAB-999/CVE-2099-1002"], monitor.products_for(cfg, "unifi"))
    assert not monitor.is_watched(by_id["UI-SAB-999/CVE-2099-1001"], monitor.products_for(cfg, "fortinet"))
    assert monitor.products_for(Config(), "unifi") == []  # no UniFi entry: every Ubiquiti product


@pytest.mark.parametrize("raw,expected", [
    ("unifi", ["unifi"]), ("Ubiquiti", ["unifi"]), ("fortinet,unifi", ["fortinet", "unifi"]),
    ("ubiquiti, unifi, fortinet", ["unifi", "fortinet"]),
])
def test_config_vendors_unifi(raw, expected):
    assert Config.from_env({"DRY_RUN": "true", "VENDORS": raw}).vendors == expected


def unifi_routes(**kwargs):
    r = routes(**kwargs)
    r[monitor.UBIQUITI_RSS_URL] = FakeResponse(content=UNIFI_RSS)
    return r


def test_collect_fortinet_and_unifi(cfg):
    cfg.vendors = ["fortinet", "unifi"]
    vulns = monitor.collect(cfg, now=NOW, session=VendorSession(unifi_routes()))
    assert [(v.id, v.vendor) for v in vulns] == [
        ("FG-IR-99-001", "fortinet"), ("FG-IR-99-003", "fortinet"), ("UI-SAB-999/CVE-2099-1001", "unifi"),
        ("UI-SAB-999/CVE-2099-1002", "unifi"), ("UI-SAB-998", "unifi")]


UNIFI_NVD_DESC = ("An Improper Input Validation vulnerability found in UniFi Network Application (Version 9.0.114 "
                  "and earlier) and UniFi OS Server (Version 5.1.21 through 5.1.30) could allow a malicious actor "
                  "to take over UniFi OS devices.")


def unifi_nvd_item(matches=None):
    item = make_nvd_item("CVE-2099-1020", UNIFI_NVD_DESC, matches=matches)
    item["cve"]["references"] = [
        {"url": "https://hackerone.example.invalid/reports/1"},
        {"url": "https://community.ui.com/releases/Security-Advisory-Bulletin-999-999/00000000-0000-0000-0000"}]
    return item


def test_vuln_from_nvd_unifi_without_cpe_reads_the_description():
    v = monitor.vuln_from_nvd(unifi_nvd_item(), monitor.VENDORS_REGISTRY["unifi"])
    assert v.vendor == "unifi"
    assert v.products == ["UniFi Network Application", "UniFi OS Server", "UniFi OS"]
    assert v.affected == [("unifinetworkapplication", {"end_incl": "9.0.114"}),
                          ("unifiosserver", {"start_incl": "5.1.21", "end_incl": "5.1.30"})]
    assert v.advisory == ("UI-SAB-999", "https://community.ui.com/releases/Security-Advisory-Bulletin-999-999/"
                                        "00000000-0000-0000-0000")
    assert monitor.version_status(v, {"unifinetworkapplication": "9.0.114"}) == "affected"
    assert monitor.version_status(v, {"unifiosserver": "5.1.31"}) == "not_affected"
    assert monitor.is_watched(v, ["UniFi Network Application"])


def test_vuln_from_nvd_unifi_keeps_cpe_data():
    match = {"criteria": "cpe:2.3:a:ui:unifi_network_application:*:*:*:*:*:*:*:*", "vulnerable": True,
             "versionEndExcluding": "9.0.118"}
    v = monitor.vuln_from_nvd(unifi_nvd_item([match]), monitor.VENDORS_REGISTRY["unifi"])
    assert v.products == ["Unifi Network Application"]
    assert v.affected == [("unifinetworkapplication", {"end_excl": "9.0.118"})]
    fortinet = monitor.vuln_from_nvd(make_nvd_item(desc=UNIFI_NVD_DESC))  # no hook for Fortinet
    assert fortinet.products == [] and fortinet.advisory[0] == "FG-IR-99-101"


def test_collect_unifi_falls_back_to_nvd(cfg):
    cfg.vendors = ["fortinet", "unifi"]
    r = routes()
    r[monitor.UBIQUITI_RSS_URL] = requests.ConnectionError("down")
    session = VendorSession(r, nvd={"ubiquiti": nvd_page(unifi_nvd_item())})
    by_id = {v.id: v for v in monitor.collect(cfg, now=NOW, session=session)}
    assert set(by_id) == {"FG-IR-99-001", "FG-IR-99-003", "CVE-2099-1020"}
    unifi = by_id["CVE-2099-1020"]
    assert unifi.vendor == "unifi" and unifi.advisory[0] == "UI-SAB-999" and unifi.affected
    assert [p["keywordSearch"] for u, p in session.gets if u == monitor.NVD_URL] == ["ubiquiti"]


def test_fetch_kev_ubiquiti():
    feed = kev_feed(("CVE-2099-0001", "Fortinet", "2099-01-09"), ("CVE-2099-1030", "Ubiquiti", "2099-01-09"),
                    ("CVE-2099-0777", "Other", "2099-01-09"))
    session = FakeSession({monitor.KEV_URL: FakeResponse(payload=feed)})
    assert set(monitor.fetch_kev(session=session)) == {"CVE-2099-0001"}
    both = monitor.fetch_kev(session=session, vendors=["fortinet", "unifi"])
    assert {k: v["vendor"] for k, v in both.items()} == {"CVE-2099-0001": "fortinet", "CVE-2099-1030": "unifi"}


def test_build_alert_unifi():
    v = unifi_vulns()["UI-SAB-999/CVE-2099-1001"]
    alert = monitor.build_alert(v, now=NOW, version="affected", installed={"unifinetworkapplication": "9.0.114"})
    embed = alert.embed
    fields = {f["name"]: f["value"] for f in embed["fields"]}
    assert embed["author"]["name"] == "Ubiquiti Security Advisories · UI-SAB-999/CVE-2099-1001"
    assert f"[Ubiquiti bulletin]({UNIFI_LINK.format(999)})" in fields["Links"]
    assert embed["footer"]["text"] == "Ubiquiti Security Monitor"
    assert alert.title == "\U0001f534 CRITICAL · UniFi Network application — Command Injection (Bulletin 999)"
    assert "Upgrade UniFi Network application 9.0.114 → **9.0.118** or later" in embed["description"]
    assert fields["CVE"] == "CVE-2099-1001, CVE-2099-1003"
    assert "UniFi Network application 9.0.114 affected" in fields["Your version"]
    fr = monitor.build_alert(v, now=NOW, lang="fr").embed
    assert f"[Bulletin Ubiquiti]({UNIFI_LINK.format(999)})" in {f["name"]: f["value"] for f in fr["fields"]}["Liens"]


def test_build_alert_fortinet_unchanged_by_cvss_vector():
    assert Vuln(id="X").cvss_vector == ""
    v = advisory_vuln()
    before = monitor.build_alert(v, now=NOW)
    v.cvss_vector = VECTOR_CRIT
    assert monitor.build_alert(v, now=NOW) == before


def test_run_fortinet_and_unifi_digest(cfg):
    cfg.vendors, cfg.digest_threshold = ["fortinet", "unifi"], 2
    session = VendorSession(unifi_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    assert [p["embeds"][0]["title"] for p in session.posts] == ["📋 5 new security advisories (Fortinet & Ubiquiti)"]
    digest = session.posts[0]["embeds"][0]["description"]
    assert "[UI-SAB-999/CVE-2099-1001](" in digest and "[FG-IR-99-001](" in digest
    seen = monitor.load_seen(cfg.seen_file)
    assert {"UI-SAB-999/CVE-2099-1001", "CVE-2099-1003", "UI-SAB-998", "FG-IR-99-003"} <= set(seen)


def test_run_unifi_filters_on_installed_versions(cfg):
    cfg.vendors, cfg.products = ["unifi"], ["UniFi Network Application"]
    cfg.installed_versions = monitor.parse_installed_versions("UniFi Network Application=10.2.97")
    session = VendorSession(unifi_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    assert session.posts == []  # the Network application group does not affect 10.2.97, the others are not watched


# ── UniFi parsers: deterministic mini-fuzz (Atheris cannot run here; see fuzz/fuzz_parsers.py) ──
def _check_unifi_parsers(raw, version):
    text = monitor.unifi_text(raw)
    assert isinstance(text, str)
    for source in (text, raw):
        blocks = monitor.parse_unifi_bulletin(source)
        assert isinstance(blocks, list)
        for block in blocks:
            assert isinstance(block["score"], float) and isinstance(block["cves"], list)
            assert block["severity"] in (*monitor.SEVERITY_ORDER, "UNKNOWN")
            for label, models, rng in block["affected"]:
                assert isinstance(label, str) and isinstance(models, list)
                assert isinstance(monitor.in_range(version, rng), bool)
    for line in text.splitlines()[:50]:
        affected = monitor.parse_unifi_affected(line)
        assert affected is None or isinstance(monitor.in_range(version, affected[2]), bool)
        mitigation = monitor.parse_unifi_mitigation(line)
        assert mitigation is None or isinstance(mitigation[2], str)
    for v in monitor.vulns_from_unifi_item("Security Advisory Bulletin 999", "", raw):
        assert isinstance(v, Vuln) and v.id.startswith("UI-SAB-999")
    nvd = Vuln(id="CVE-2099-1099", description=text)
    monitor.enrich_unifi_nvd(nvd)
    assert all(isinstance(monitor.in_range(version, rng), bool) for _p, rng in nvd.affected)


def test_unifi_parsers_mini_fuzz():
    import random
    rng = random.Random(20991231)
    alphabet = list("abcUDM-Pro ()<>/,.:;&#\n\xa0\t0123456789") + [
        "Version ", " and earlier", " through ", "Summary 1 of 2", "Affected Products:", "Mitigation:", "Impact:",
        "Base Score: ", "CVSS:3.1/", "CVE-2099-", "Update your ", " to Version ", "<br>", "</p>", "&nbsp;", "9" * 30]
    seed = UNIFI_999 + UNIFI_998
    for _ in range(1000):
        raw = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 300)))
        _check_unifi_parsers(raw, rng.choice(["", "1.2.3", "9" * 40, "x"]))
    for _ in range(1000):
        raw = list(seed)
        for _ in range(rng.randint(1, 20)):
            i, j = sorted(rng.randrange(len(raw) + 1) for _ in range(2))
            action = rng.random()
            if action < 0.4:
                del raw[i:j]
            elif action < 0.7:
                raw[i:i] = raw[i:j]
            else:
                raw[i:i] = rng.choice(alphabet)
        _check_unifi_parsers("".join(raw), "10.2.50")


def test_unifi_families_cover_their_models():
    """A bulletin naming 'Dream Machines' must reach a UDM-Pro owner (filter, version and advice)."""
    line = ("Dream Machines, Enterprise Firewalls, Dream Routers, Cloud Gateways, and Dream Wall "
            "(Version 5.1.26 and earlier)")
    text = "\n".join(["Affected Products:", line, "Mitigation:",
                      "Update your Dream Machines, Enterprise Firewalls, Dream Routers, Cloud Gateways, and Dream Wall "
                      "to Version 5.1.31 or later.", "Impact:", "Base Score: 7.5 High", "CVE: CVE-2099-1201"])
    v = monitor.vulns_from_unifi_item("Security Advisory Bulletin 995", "", text.replace("\n", "<br>"))[0]
    assert monitor.is_watched(v, ["UDM-Pro"])
    assert monitor.version_status(v, {"udmpro": "5.1.20"}) == "affected"
    assert monitor.version_status(v, {"udmpro": "5.1.31"}) == "not_affected"
    assert "UDM-Pro 5.1.20 → **5.1.31**" in monitor.advice(v, {"udmpro": "5.1.20"})


@pytest.mark.parametrize("summary, title", [
    ("A malicious actor with access to the network could exploit an Out-of-bounds Write vulnerability found in "
     "certain gateways.", "Out-of-bounds Write (Bulletin 994)"),
    ("A malicious actor could exploit a series of authenticated SQL Injection vulnerabilities found in X.",
     "SQL Injection (Bulletin 994)"),
    ("Some text without the usual wording.", "Security Advisory Bulletin 994"),
])
def test_unifi_title_names_the_flaw(summary, title):
    text = "<br>".join([summary, "Affected Products:", "UniFi Talk Application (Version 5.2.7 and earlier)",
                        "Impact:", "Base Score: 5.0 Medium", "CVE: CVE-2099-1301"])
    assert monitor.vulns_from_unifi_item("Security Advisory Bulletin 994", "", text)[0].title == title


# ── Robustness: partial delivery, damaged state file, malformed feeds, loop mode ────────────────
def embeds(session):
    return [json.dumps(p["embeds"][0], ensure_ascii=False) for p in session.posts if "embeds" in p]


def test_run_partial_delivery_retries_only_the_failed_channel(cfg, monkeypatch):
    cfg.notify_urls = ["json://example.invalid"]
    sent = []

    def apprise_down(c, alert):
        raise requests.RequestException("Apprise could not deliver the notification to every service")

    monkeypatch.setattr(monitor, "post_apprise", apprise_down)
    session = FakeSession(routes())
    assert monitor.run(cfg, session=session, now=NOW) == 1
    assert len(embeds(session)) == 2  # Discord received both advisories
    seen = monitor.load_seen(cfg.seen_file)
    assert seen["FG-IR-99-001"]["pending"] == ["apprise"] and seen["CVE-2099-0003"]["pending"] == ["apprise"]

    monkeypatch.setattr(monitor, "post_apprise", lambda c, alert: sent.append(alert.title))
    session = FakeSession(routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    assert session.posts == []  # nothing sent twice to Discord
    assert len(sent) == 2
    assert all("pending" not in entry for entry in monitor.load_seen(cfg.seen_file).values())

    session = FakeSession(routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    assert session.posts == [] and len(sent) == 2


def test_run_total_delivery_failure_is_not_remembered(cfg):
    session = FakeSession(routes(), post_responses=[FakeResponse(404), FakeResponse(404)])
    assert monitor.run(cfg, session=session, now=NOW) == 1
    assert monitor.load_seen(cfg.seen_file) == {}


def test_run_digest_partial_delivery_retries_as_one_summary(cfg, monkeypatch):
    cfg.notify_urls, cfg.digest_threshold = ["json://example.invalid"], 1
    sent = []

    def apprise_down(c, alert):
        raise requests.RequestException("down")

    monkeypatch.setattr(monitor, "post_apprise", apprise_down)
    session = FakeSession(routes())
    assert monitor.run(cfg, session=session, now=NOW) == 1
    assert len(session.posts) == 1  # one summary on Discord

    monkeypatch.setattr(monitor, "post_apprise", lambda c, alert: sent.append(alert.body))
    session = FakeSession(routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    assert session.posts == [] and len(sent) == 1
    assert "FG-IR-99-001" in sent[0] and "FG-IR-99-003" in sent[0]


def test_send_alert_tries_every_channel_and_reports_which_failed(cfg, monkeypatch):
    cfg.notify_urls = ["json://example.invalid"]
    sent = []
    monkeypatch.setattr(monitor, "post_apprise", lambda c, a: sent.append(a.title))
    session = FakeSession(post_responses=[FakeResponse(404)])
    with pytest.raises(monitor.DeliveryError) as exc:
        monitor.send_alert(cfg, monitor.Alert(title="t", body="b"), session=session)
    assert exc.value.failed == ["discord"] and exc.value.delivered == ["apprise"] and sent == ["t"]
    assert "discord.invalid" not in str(exc.value)

    session = FakeSession()
    monitor.send_alert(cfg, monitor.Alert(title="t", body="b"), session=session, only=["apprise"])
    assert session.posts == [] and sent == ["t", "t"]


def test_save_seen_is_atomic(cfg, monkeypatch, tmp_path):
    monitor.save_seen(cfg.seen_file, {"CVE-2099-0001": {"notified": "2099-01-01", "kev": False}})

    def boom(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(monitor.json, "dump", boom)
    with pytest.raises(OSError):
        monitor.save_seen(cfg.seen_file, {"CVE-2099-0002": {"notified": "2099-01-02", "kev": False}})
    monkeypatch.undo()
    assert list(monitor.load_seen(cfg.seen_file)) == ["CVE-2099-0001"]  # the old content is intact
    assert [p.name for p in tmp_path.iterdir()] == ["seen.json"]  # no temporary file left behind


@pytest.mark.skipif(os.name == "nt", reason="POSIX file rights")
def test_save_seen_keeps_the_usual_file_rights(cfg):
    umask = os.umask(0o022)
    try:
        monitor.save_seen(cfg.seen_file, {})
    finally:
        os.umask(umask)
    assert os.stat(cfg.seen_file).st_mode & 0o777 == 0o644  # not the owner-only rights of a temporary file


@pytest.mark.parametrize("content", ['{"CVE-2099-0001": {"notif', "", "42", "\ufffd\x00"])
def test_load_seen_damaged_file_is_set_aside(tmp_path, capsys, content):
    path = tmp_path / "seen.json"
    path.write_text(content, encoding="utf-8")
    assert monitor.load_seen(str(path)) == {}
    assert not path.exists() and (tmp_path / "seen.json.corrupt").read_text(encoding="utf-8") == content
    assert "[WARN]" in capsys.readouterr().out


def test_load_seen_repairs_entries_that_are_not_objects(tmp_path):
    path = tmp_path / "seen.json"
    path.write_text('{"CVE-2099-0001": true, "CVE-2099-0002": {"notified": "2099-01-01", "kev": true}}',
                    encoding="utf-8")
    assert monitor.load_seen(str(path)) == {"CVE-2099-0001": {"notified": None, "kev": False},
                                            "CVE-2099-0002": {"notified": "2099-01-01", "kev": True}}


def test_run_recovers_from_a_damaged_seen_file(cfg):
    with open(cfg.seen_file, "w", encoding="utf-8") as f:
        f.write("{not json")
    assert monitor.run(cfg, session=FakeSession(routes()), now=NOW) == 0
    assert "FG-IR-99-001" in monitor.load_seen(cfg.seen_file)


def test_main_loop_survives_an_unexpected_error(monkeypatch, capsys):
    monkeypatch.setenv("DRY_RUN", "true")
    monkeypatch.setenv("INTERVAL_MINUTES", "5")
    calls = []
    message = "https://discord.invalid/webhook/" + "secret-token"

    def fake_run(cfg):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError(message)
        raise KeyboardInterrupt

    monkeypatch.setattr(monitor, "run", fake_run)
    assert monitor.main([]) == 0
    out = capsys.readouterr().out
    assert len(calls) == 2 and "unexpected error (RuntimeError)" in out
    assert "secret-token" not in out


@pytest.mark.parametrize("value,expected", [
    (9.8, 9.8), ("7.5", 7.5), ("abc", 0.0), (None, 0.0), ([], 0.0), (float("nan"), 0.0), (11, 0.0), (-1, 0.0)])
def test_score_accepts_only_valid_cvss_values(value, expected):
    assert monitor._score(value) == expected


def test_vuln_from_csaf_ignores_a_malformed_score():
    doc = json.loads(json.dumps(CSAF))
    doc["vulnerabilities"][0]["scores"] = [{"cvss_v3": {"baseScore": "n/a"}}]
    v = monitor.vuln_from_csaf(doc)
    assert v.score == 0.0 and v.severity == "UNKNOWN" and v.cves == ["CVE-2099-0001"]


@pytest.mark.parametrize("payload", [[], {"vulnerabilities": "none"}, "text", 3])
def test_fetch_kev_unexpected_format_is_ignored(payload):
    session = FakeSession({monitor.KEV_URL: FakeResponse(payload=payload)})
    assert monitor.fetch_kev(session=session) is None


def test_fetch_kev_skips_malformed_entries():
    feed = kev_feed(("CVE-2099-0001", "Fortinet", "2099-01-09"))
    feed["vulnerabilities"] += ["text", None, {"vendorProject": "Fortinet"}, {"vendorProject": "Fortinet", "cveID": 7},
                                {"vendorProject": "Fortinet", "cveID": "CVE-2099-0002", "dateAdded": 20990109}]
    kev = monitor.fetch_kev(session=FakeSession({monitor.KEV_URL: FakeResponse(payload=feed)}))
    assert set(kev) == {"CVE-2099-0001", "CVE-2099-0002"} and kev["CVE-2099-0002"]["added"] == ""


@pytest.mark.parametrize("record", [
    {"cveMetadata": {"cveId": "CVE-2099-0009"}, "containers": []},
    {"cveMetadata": "text", "containers": {}},
    {"cveMetadata": {"cveId": "CVE-2099-0009"}, "containers": {"cna": {"affected": [None]}}},
    {"cveMetadata": {"cveId": "CVE-2099-0009"}, "containers": {"cna": {"metrics": [{"cvssV3_1": {"baseScore": "x"}}]}}},
    ["not", "an", "object"],
    {},
])
def test_run_kev_addition_survives_a_malformed_cve_record(cfg, record):
    cfg.products = []  # the KEV entry alone names no product
    kev = kev_feed(("CVE-2099-0009", "Fortinet", "2099-01-09"))
    session = FakeSession(routes(kev=kev, cve5=record or None, rss_content=rss([])))
    if not record:
        session.routes["https://cveawg.mitre.org/"] = [FakeResponse(payload={})]
    assert monitor.run(cfg, session=session, now=NOW) == 0
    titles = embeds(session)
    assert len(titles) == 1 and "CVE-2099-0009" in titles[0]
    assert monitor.load_seen(cfg.seen_file)["CVE-2099-0009"]["kev"] is True


def test_collect_skips_a_malformed_nvd_item(cfg, capsys):
    cfg.sources = ["nvd"]
    page = {"totalResults": "two", "vulnerabilities": [{"cve": "text"}, {"cve": {"id": "CVE-2099-0102", "metrics": []}},
                                                       make_nvd_item()]}
    vulns = monitor.collect(cfg, now=NOW, session=FakeSession({monitor.NVD_URL: FakeResponse(payload=page)}))
    assert [v.id for v in vulns] == ["CVE-2099-0101"]
    assert capsys.readouterr().out.count("NVD item unusable") == 2


@pytest.mark.parametrize("payload", [[], {"vulnerabilities": {}}, "text"])
def test_nvd_unexpected_format_is_a_source_error(cfg, payload):
    session = FakeSession({monitor.NVD_URL: FakeResponse(payload=payload)})
    with pytest.raises(monitor.SourceError):
        monitor.fetch_nvd_cves(cfg, monitor.VENDORS_REGISTRY["fortinet"], now=NOW, session=session)


def test_post_discord_retries_on_server_errors(cfg):
    waits = []
    session = FakeSession(post_responses=[FakeResponse(502), FakeResponse(503), FakeResponse(204)])
    monitor.post_discord(cfg, {"content": "x"}, session=session, sleep=waits.append)
    assert waits == [2.0, 4.0] and len(session.posts) == 3

    session = FakeSession(post_responses=[FakeResponse(500)] * 10)
    with pytest.raises(requests.HTTPError, match="HTTP 500"):
        monitor.post_discord(cfg, {"content": "x"}, session=session, sleep=waits.append)
    assert len(session.posts) == monitor.DISCORD_MAX_RETRIES + 1


def test_post_discord_rate_limit_with_unexpected_body(cfg):
    waits = []
    session = FakeSession(post_responses=[FakeResponse(429, ["x"]), FakeResponse(429, {"retry_after": "soon"}),
                                          FakeResponse(204)])
    monitor.post_discord(cfg, {"content": "x"}, session=session, sleep=waits.append)
    assert waits == [1.0, 1.0]


def test_fetch_epss_retries_and_tolerates_bad_data():
    good = FakeResponse(payload={"data": [{"cve": "CVE-2099-0001", "epss": "0.25", "percentile": "0.9"}]})
    session = FakeSession({monitor.EPSS_URL: [FakeResponse(503), good]})
    assert monitor.fetch_epss(["CVE-2099-0001"], session=session) == {"CVE-2099-0001": (0.25, 0.9)}
    for payload in ([], {"data": [None]}, {"data": [{"cve": "CVE-2099-0001", "epss": "high"}]}):
        session = FakeSession({monitor.EPSS_URL: FakeResponse(payload=payload)})
        assert monitor.fetch_epss(["CVE-2099-0001"], session=session) == {}


# ── State retention, --version and --check ──────────────────────────────────────────────────────
def test_prune_seen_forgets_old_ids_and_dates_undated_ones():
    seen = {
        "CVE-2097-0001": {"notified": "2097-12-31", "kev": False},  # older than 365 days
        "CVE-2098-0001": {"notified": "2098-01-10", "kev": True},   # exactly 365 days: kept
        "CVE-2099-0001": {"notified": "2099-01-09", "kev": False},
        "CVE-2090-0001": {"notified": None, "kev": False},          # old file format: no date
        "CVE-2090-0002": {"notified": "yesterday"},
    }
    assert monitor.prune_seen(seen, 365, NOW) == 1
    assert set(seen) == {"CVE-2098-0001", "CVE-2099-0001", "CVE-2090-0001", "CVE-2090-0002"}
    assert seen["CVE-2090-0001"]["notified"] == seen["CVE-2090-0002"]["notified"] == "2099-01-10"
    assert monitor.prune_seen(seen, 0, NOW) == 0 and len(seen) == 4


def test_run_prunes_the_seen_file(cfg, capsys):
    monitor.save_seen(cfg.seen_file, {"CVE-2090-0001": {"notified": "2090-01-01", "kev": False}})
    assert monitor.run(cfg, session=FakeSession(routes()), now=NOW) == 0
    seen = monitor.load_seen(cfg.seen_file)
    assert "CVE-2090-0001" not in seen and "FG-IR-99-001" in seen
    assert "1 ID(s) notified more than 365 days ago removed" in capsys.readouterr().out

    cfg.seen_retention_days = 0
    monitor.save_seen(cfg.seen_file, {"CVE-2090-0001": {"notified": "2090-01-01", "kev": False}})
    monitor.run(cfg, session=FakeSession(routes()), now=NOW)
    assert "CVE-2090-0001" in monitor.load_seen(cfg.seen_file)


def test_config_seen_retention():
    assert Config.from_env({"DRY_RUN": "true"}).seen_retention_days == 365
    assert Config.from_env({"DRY_RUN": "true", "SEEN_RETENTION_DAYS": "0"}).seen_retention_days == 0
    assert Config.from_env({"DRY_RUN": "true", "SEEN_RETENTION_DAYS": "4"}).seen_retention_days == 4
    for env in ({"SEEN_RETENTION_DAYS": "3"}, {"SEEN_RETENTION_DAYS": "30", "DAYS_BACK": "30"},
                {"SEEN_RETENTION_DAYS": "-1"}, {"SEEN_RETENTION_DAYS": "a year"}):
        with pytest.raises(ConfigError):
            Config.from_env({"DRY_RUN": "true", **env})


def test_main_version(capsys):
    with pytest.raises(SystemExit) as exc:
        monitor.main(["--version"])
    assert exc.value.code == 0 and monitor.__version__ in capsys.readouterr().out


CHECK_ENV = {
    "DISCORD_WEBHOOK": "https://discord.invalid/api/webhooks/1/secret-token",
    "NOTIFY_URLS": "", "CALLMEBOT_PHONE": "+33639980000", "CALLMEBOT_APIKEY": "654321", "NVD_API_KEY": "nvd-secret",
    "VENDORS": "fortinet,unifi", "INSTALLED_VERSIONS": "FortiGate=7.4.3", "MIN_SEVERITY": "high",
    "WATCHED_PRODUCTS": "FortiOS,UDM-Pro", "DRY_RUN": "", "INTERVAL_MINUTES": "", "SEEN_RETENTION_DAYS": "",
    "DAYS_BACK": "", "SOURCES": "fortiguard", "ALERT_LANGUAGE": "", "DIGEST_THRESHOLD": "", "SEEN_FILE": "",
    "EPSS": "", "NOTIFY_UNSCORED": "", "SEND_OK_MESSAGE": "",
}


def test_main_check_prints_the_configuration_without_secrets(monkeypatch, capsys):
    for name, value in CHECK_ENV.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(monitor, "run", lambda cfg: pytest.fail("--check must not scan"))
    assert monitor.main(["--check"]) == 0
    out = capsys.readouterr().out
    for expected in ("Vendors: Fortinet & Ubiquiti", "Sources: vendor", "Watched products (Fortinet): FortiOS",
                     "Watched products (Ubiquiti): UDM-Pro", "Installed versions: fortios 7.4.3",
                     "Minimum severity: HIGH", "Channels: Discord, WhatsApp (CallMeBot)", "NVD API key: set",
                     "IDs kept 365 days", "Mode: one scan", "[OK] Configuration is valid."):
        assert expected in out
    for secret in ("secret-token", "discord.invalid", "33639980000", "654321", "nvd-secret"):
        assert secret not in out


def test_main_check_reports_an_invalid_configuration(monkeypatch, capsys):
    for name, value in {**CHECK_ENV, "MIN_SEVERITY": "urgent"}.items():
        monkeypatch.setenv(name, value)
    assert monitor.main(["--check"]) == 2
    out = capsys.readouterr().out
    assert "[CONFIG] MIN_SEVERITY" in out and "Configuration is valid" not in out


# ── Synology ────────────────────────────────────────────────────────────────────────────────────
def synology_page(rows, details=()):
    """An advisory page: rows = (product, severity, fix cell); details = (cve, score, vector)."""
    table = "".join(f"<tr>\n<td>{p}</td>\n<td>{sev}</td>\n<td>{fix}</td>\n</tr>" for p, sev, fix in rows)
    detail = "".join(
        f"<li><p>{cve}</p><ul><li>Severity: Important</li><li>CVSS3 Base Score: {score}</li>"
        f'<li>CVSS3 Vector: <a href="https://www.first.org/cvss/calculator/3.1#{vector}">{vector}</a></li></ul></li>'
        for cve, score, vector in details)
    return (f"<html><body><p><strong>Abstract</strong></p><p><strong>Affected Products</strong>\n<table><thead><tr>"
            f"<th>Product</th><th>Severity</th><th>Fixed Release Availability</th></tr></thead><tbody>{table}"
            f"</tbody></table></p><p><strong>Detail</strong></p><ul>{detail}</ul><p><strong>Revision</strong>"
            f"<table><tr><td>1</td><td>2099-01-08</td><td>Initial public release.</td></tr></table></p></body></html>")


def synology_rss(items):
    body = "".join(
        f"<item><title>{title}</title><link>https://www.synology.com/en-global/support/security/{slug}</link>"
        f"<description><![CDATA[{desc}\n\n]]></description><pubDate>{date}</pubDate></item>"
        for title, slug, desc, date in items)
    return f'<?xml version="1.0" encoding="utf-8" ?><rss version="2.0"><channel>{body}</channel></rss>'.encode()


SYN_DSM_PAGE = synology_page([
    ("APM 1.2", "Not affected", "N/A"),
    ("DSM 7.3", "Critical", "Upgrade to 7.3.2-86009-6 or above."),
    ("DSM 7.2.2", "Critical",
     "Upgrade to 7.2.2-72806-11 or above.(Upgrading to 7.3.2-86009-6 or above is recommended)."),
    ("DSM 7.2.1", "Critical", "Upgrade to 7.2.1-69057-14 or above."),
    ("DSM 7.1", "Critical", "Ongoing"),
    ("DSM 6.2", "Not affected", "N/A"),
    ("SRM 1.3", "Not affected", "N/A"),
], [("CVE-2099-0501", "9.8", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    ("CVE-2099-0502", "6.5", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")])

SYN_PACKAGE_PAGE = synology_page([
    ("Example Backup for DSM 7.3", "Important", "Upgrade to 3.2.1-1259 or above."),
    ("Example Backup for DSM 7.2", "Important", "Upgrade to 3.2.1-1259 or above."),
    ("Example Backup for DSM 7.1", "Important", "Upgrade to 3.1.2-1025 or above."),
    ("Example Backup for DSM 6.2", "Important", "Upgrade to 2.1.5-0744 or above."),
    ("Example Backup for SRM 1.3", "Not affected", "N/A"),
])

SYN_NOT_AFFECTED_PAGE = synology_page([("DSM 7.3", "Not affected", "N/A"), ("SRM 1.3", "Not affected", "N/A")],
                                      [("CVE-2099-0520", "8.1", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H")])

SYN_RSS = synology_rss([
    ("Synology-SA-99:03 DSM", "Synology_SA_99_03",
     "Synology has released a security update to address vulnerabilities:\n\nCVE-2099-0501 allows remote attackers "
     "to execute arbitrary code.", "Fri, 09 Jan 2099 10:00:00 +0800"),
    ("Synology-SA-99:02 Example Backup", "Synology_SA_99_02",
     "A vulnerability allows remote authenticated users to read arbitrary files via Example Backup.",
     "Thu, 08 Jan 2099 10:00:00 +0800"),
    ("Synology-SA-99:01 OpenSSH (example)", "Synology_SA_99_01", "CVE-2099-0520 does not affect Synology products.",
     "Thu, 08 Jan 2099 09:00:00 +0800"),
    ("Synology-SA-98:40 DSM", "Synology_SA_98_40", "Old advisory.", "Mon, 01 Dec 2098 10:00:00 +0800"),
    ("Important Information Regarding Example Vulnerability", "Important_Information", "No number.",
     "Fri, 09 Jan 2099 11:00:00 +0800"),
    ("Synology-SA-99:04 Broken date", "Synology_SA_99_04", "No date.", "not a date"),
])


def synology_routes(**kwargs):
    r = routes(**kwargs)
    r[monitor.SYNOLOGY_RSS_URL] = FakeResponse(content=SYN_RSS)
    for number, page in (("03", SYN_DSM_PAGE), ("02", SYN_PACKAGE_PAGE), ("01", SYN_NOT_AFFECTED_PAGE)):
        r[monitor.SYNOLOGY_ADVISORY_URL.format("99", number)] = FakeResponse(content=page.encode())
    return r


def synology_vulns(cfg):
    cfg.vendors = ["synology"]
    return {v.id: v for v in monitor.fetch_synology(cfg, now=NOW, session=FakeSession(synology_routes()))}


@pytest.mark.parametrize("name,expected", [
    ("DSM 7.2.2", ("DSM", "7.2.2")),
    ("DSM Enterprise 1.0", ("DSM Enterprise", "1.0")),
    ("BeeStation OS 1.5", ("BeeStation OS", "1.5")),
    ("DSM 7.2[1]", ("DSM", "7.2")),
    ("Node.js v22", ("Node.js", "22")),
    ("Synology Photos for DSM 7.2", ("Synology Photos", "")),
    ("Active Backup for Business for DSM 7.2.2", ("Active Backup for Business", "")),
    ("Safe Access for SRM 1.3", ("Safe Access", "")),
    ("BeeDrive for desktop", ("BeeDrive for desktop", "")),
    ("  Hyper   Backup ", ("Hyper Backup", "")),
    ("", ("", "")),
])
def test_parse_synology_product(name, expected):
    assert monitor.parse_synology_product(name) == expected


def test_synology_rows_reads_the_affected_products_table():
    rows = monitor.synology_rows(SYN_DSM_PAGE)
    assert [(r["name"], r["affected"], r["severity"], r["fixed"]) for r in rows] == [
        ("APM 1.2", False, "UNKNOWN", []),
        ("DSM 7.3", True, "CRITICAL", ["7.3.2-86009-6"]),
        ("DSM 7.2.2", True, "CRITICAL", ["7.2.2-72806-11"]),  # the recommended upgrade is not the fix
        ("DSM 7.2.1", True, "CRITICAL", ["7.2.1-69057-14"]),
        ("DSM 7.1", True, "CRITICAL", []),
        ("DSM 6.2", False, "UNKNOWN", []),
        ("SRM 1.3", False, "UNKNOWN", []),
    ]
    assert monitor.synology_rows("") == [] and monitor.synology_rows("<table><tr><td>x</td></tr></table>") == []
    # The revision table that follows is never read as products.
    assert all(r["name"] != "1" for r in rows)


@pytest.mark.parametrize("cell,expected", [
    ("Upgrade to 7.2-64570-4 or above.", ["7.2-64570-4"]),
    ("Upgrade to DSM 7.2-64561 or above.", ["7.2-64561"]),
    ("Upgrade to 7.2.1-69057-6 or 7.2.2-72806-1 or above.", ["7.2.1-69057-6", "7.2.2-72806-1"]),
    ("Upgrade to 3.2.1-1259 or above. (DSM 7.2 or above) Upgrade to 3.1.2-1025 or above. (DSM 7.1)",
     ["3.2.1-1259", "3.1.2-1025"]),
    ("Will not fix", []), ("Ongoing", []), ("N/A", []),
    ("No fix will be provided as this version has reached end of life.", []),
])
def test_synology_rows_fixed_versions(cell, expected):
    rows = monitor.synology_rows(synology_page([("DSM 7.2", "Important", cell)]))
    assert rows[0]["fixed"] == expected


def test_synology_affected_system_rows(cfg):
    v = synology_vulns(cfg)["Synology-SA-99:03"]
    assert v.products == ["DSM"] and v.title == ""  # the advisory name is the product: not repeated
    assert v.score == 9.8 and v.severity == "CRITICAL"
    assert v.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert v.cves == ["CVE-2099-0501", "CVE-2099-0502"]
    assert v.advisory == ("Synology-SA-99:03", monitor.SYNOLOGY_ADVISORY_URL.format("99", "03"))
    for version, expected in [
        ("7.3.2-86009-5", "affected"), ("7.3.2-86009-6", "not_affected"), ("7.3.1-80000", "affected"),
        ("7.2.2-72806-10", "affected"), ("7.2.2-72806-11", "not_affected"),
        ("7.2.1-69057-13", "affected"), ("7.2.1-69057-14", "not_affected"),
        ("7.1.1-42962-9", "affected"),       # no fix yet for this branch: every 7.1 version
        ("6.2.4-25556-8", "not_affected"),   # stated as not affected, and nothing older is assumed affected
        ("7.4.1-90080", "not_affected"),     # newer than every listed branch
    ]:
        assert monitor.version_status(v, {"dsm": version}) == expected, version
    assert monitor.version_status(v, {"srm": "1.3.1-9346"}) == "unknown"  # SRM is not affected: no range for it


def test_synology_affected_versions_older_than_every_listed_branch():
    rows = monitor.synology_rows(synology_page([("DSM 7.3", "Important", "Upgrade to 7.3.2-86009-6 or above.")]))
    _products, affected, _fixes = monitor.synology_affected(rows)
    v = Vuln(id="x", affected=affected)
    assert monitor.version_status(v, {"dsm": "7.1.1-42962-9"}) == "affected"
    assert monitor.version_status(v, {"dsm": "7.3.2-86009-6"}) == "not_affected"


def test_synology_affected_package_rows(cfg):
    v = synology_vulns(cfg)["Synology-SA-99:02"]
    assert v.products == ["Example Backup"] and v.title == ""
    assert v.score == 0.0 and v.severity == "HIGH"  # no CVSS on the page: Synology's "Important"
    for version, expected in [
        ("3.2.1-1258", "affected"), ("3.2.1-1259", "not_affected"), ("3.2.0-1200", "affected"),
        ("3.1.2-1024", "affected"), ("3.1.2-1025", "not_affected"), ("3.1.9-2000", "not_affected"),
        ("2.1.5-0743", "affected"), ("2.1.5-0744", "not_affected"), ("1.0.0-0001", "affected"),
        ("3.0.4-0900", "affected"),   # a branch with no fix of its own: below the next fix
        ("4.0.0-2000", "not_affected"),
    ]:
        assert monitor.version_status(v, {"examplebackup": version}) == expected, version
    assert [(f["branch"], f["fixed"]) for f in v.fixes] == [("2.1", "2.1.5-0744"), ("3.1", "3.1.2-1025"),
                                                            ("3.2", "3.2.1-1259")]


def test_synology_package_without_any_fix_affects_every_version():
    rows = monitor.synology_rows(synology_page([("Example Backup for DSM 7.2", "Moderate", "Will not fix")]))
    products, affected, fixes = monitor.synology_affected(rows)
    assert products == ["Example Backup"] and affected == [("examplebackup", {"all": True})]
    assert fixes[0]["fixed"] is None


def test_fetch_synology_window_skips_and_page_address(cfg, capsys):
    cfg.vendors = ["synology"]
    session = FakeSession(synology_routes())
    vulns = monitor.fetch_synology(cfg, now=NOW, session=session)
    assert [v.id for v in vulns] == ["Synology-SA-99:03", "Synology-SA-99:02"]
    out = capsys.readouterr().out
    assert "[SKIP] Synology-SA-99:01: Synology states that none of its products is affected" in out
    assert "has no advisory number, skipped" in out
    fetched = [url for url, _ in session.gets]
    assert monitor.SYNOLOGY_ADVISORY_URL.format("98", "40") not in fetched  # outside the window: page not read
    assert all(u == monitor.SYNOLOGY_RSS_URL or u.startswith("https://www.synology.com/en-global/support/security/")
               for u in fetched)


def test_fetch_synology_never_fetches_an_address_taken_from_the_feed(cfg):
    feed = synology_rss([("Synology-SA-99:03 DSM", "Synology_SA_99_03", "x", "Fri, 09 Jan 2099 10:00:00 +0800")])
    feed = feed.replace(b"https://www.synology.com/en-global/support/security/Synology_SA_99_03",
                        b"https://attacker.example.invalid/Synology_SA_99_03")
    r = synology_routes()
    r[monitor.SYNOLOGY_RSS_URL] = FakeResponse(content=feed)
    session = FakeSession(r)
    vulns = monitor.fetch_synology(cfg, now=NOW, session=session)
    assert not any("attacker" in url for url, _ in session.gets)
    assert vulns[0].advisory[1] == monitor.SYNOLOGY_ADVISORY_URL.format("99", "03")


def test_fetch_synology_page_unavailable_keeps_the_rss_text_and_no_severity(cfg, capsys):
    r = synology_routes()
    r[monitor.SYNOLOGY_ADVISORY_URL.format("99", "03")] = FakeResponse(404)
    vulns = {v.id: v for v in monitor.fetch_synology(cfg, now=NOW, session=FakeSession(r))}
    v = vulns["Synology-SA-99:03"]
    assert v.severity == "UNKNOWN" and v.products == ["DSM"] and v.cves == ["CVE-2099-0501"] and v.affected == []
    assert "using the RSS text" in capsys.readouterr().out


def test_fetch_synology_invalid_xml(cfg):
    session = FakeSession({monitor.SYNOLOGY_RSS_URL: FakeResponse(content=b"<rss><channel>")})
    with pytest.raises(monitor.SourceError, match="Synology RSS is not valid XML"):
        monitor.fetch_synology(cfg, now=NOW, session=session)


def test_synology_title_kept_when_it_says_more_than_the_products():
    page = synology_page([("DSM 7.3", "Important", "Upgrade to 7.3.2-86009-6 or above.")])
    v = monitor.vuln_from_synology("Synology-SA-99:05", "Example2Root", "https://x.invalid", "text", "2099-01-09",
                                   page)
    assert v.title == "Example2Root"
    v = monitor.vuln_from_synology("Synology-SA-99:06", "DSM (EXAMPLE 2099)", "https://x.invalid", "t", "2099-01-09",
                                   page)
    assert v.title == ""


def test_synology_installed_versions_aliases_and_owner():
    assert monitor.parse_installed_versions("DSM=7.2.2-72806-3, DiskStation Manager=7.3, SRM=1.3.1-9346") == {
        "dsm": "7.3", "srm": "1.3.1-9346"}
    with pytest.raises(ConfigError):
        monitor.parse_installed_versions("DSM=7.2.2-72806 Update 3")
    assert monitor.product_owner("DSM") == "synology" and monitor.product_owner("Synology Photos") == "synology"
    assert monitor.product_owner("Hyper Backup") == "synology" and monitor.product_owner("FortiOS") == "fortinet"
    assert monitor.product_owner("UniFi OS Server") == "unifi" and monitor.product_owner("Mail Station") is None
    assert monitor.norm_product("DiskStation Manager (DSM)") == "dsm"
    assert Config.from_env({"DRY_RUN": "true", "VENDORS": "Fortinet, Synology"}).vendors == ["fortinet", "synology"]


@pytest.mark.parametrize("installed,lang,expected", [
    ({"dsm": "7.2.2-72806-10"}, "en", "Upgrade DSM 7.2.2-72806-10 → **7.2.2-72806-11** or later"),
    ({"dsm": "7.2.2-72806-10"}, "fr", "Mettre à jour DSM 7.2.2-72806-10 → **7.2.2-72806-11** ou plus récent"),
    ({}, "en", "DSM 7.3 → 7.3.2-86009-6; DSM 7.2.2 → 7.2.2-72806-11; DSM 7.2.1 → 7.2.1-69057-14"),
])
def test_synology_advice(cfg, installed, lang, expected):
    assert monitor.advice(synology_vulns(cfg)["Synology-SA-99:03"], installed, lang) == expected


def test_build_alert_synology(cfg):
    v = synology_vulns(cfg)["Synology-SA-99:03"]
    alert = monitor.build_alert(v, version="affected", now=NOW, lang="fr", installed={"dsm": "7.2.1-69057-2"})
    assert alert.title == "🔴 CRITIQUE · DSM — Synology-SA-99:03"
    assert alert.embed["author"]["name"] == "Synology Security Advisories · Synology-SA-99:03"
    assert alert.embed["footer"]["text"] == "Synology Security Monitor"
    assert "[Avis Synology](https://www.synology.com/en-global/support/security/Synology_SA_99_03)" in \
        alert.embed["fields"][-1]["value"]
    assert "DSM 7.2.1-69057-2 touchée" in alert.body and "**7.2.1-69057-14**" in alert.body


def test_run_synology_filters_on_installed_versions_and_products(cfg):
    cfg.vendors = ["synology"]
    cfg.installed_versions = {"dsm": "7.3.2-86009-6", "examplebackup": "3.2.0-1200"}
    session = FakeSession(synology_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    titles = embeds(session)
    assert len(titles) == 1 and "Synology-SA-99:02" in titles[0]  # DSM is up to date, the package is not

    cfg.installed_versions, cfg.products = {}, ["Example Backup"]
    cfg.seen_file += ".2"
    session = FakeSession(synology_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    titles = embeds(session)
    assert len(titles) == 1 and "Synology-SA-99:02" in titles[0]


def test_collect_fortinet_unifi_and_synology(cfg):
    cfg.vendors = ["fortinet", "unifi", "synology"]
    r = synology_routes()
    r[monitor.UBIQUITI_RSS_URL] = FakeResponse(content=unifi_rss([]))
    vulns = monitor.collect(cfg, now=NOW, session=FakeSession(r))
    assert {v.vendor for v in vulns} == {"fortinet", "synology"}
    assert {v.source for v in vulns if v.vendor == "synology"} == {"synology"}


def test_collect_synology_falls_back_to_nvd(cfg):
    cfg.vendors = ["synology"]
    item = make_nvd_item(cve_id="CVE-2099-0530", desc="A flaw in Synology DiskStation Manager (DSM) before 7.3.2.")
    item["cve"]["references"] = [{"url": "https://www.synology.com/en-global/security/advisory/Synology_SA_99_07"}]
    session = FakeSession({monitor.SYNOLOGY_RSS_URL: requests.ConnectionError("down"),
                           monitor.NVD_URL: FakeResponse(payload={"totalResults": 1, "vulnerabilities": [item]})})
    vulns = monitor.collect(cfg, now=NOW, session=session)
    assert [(v.id, v.vendor, v.source) for v in vulns] == [("CVE-2099-0530", "synology", "nvd")]
    assert vulns[0].advisory[1] == "https://www.synology.com/en-global/security/advisory/Synology_SA_99_07"
    assert session.gets[-1][1]["keywordSearch"] == "synology"


def test_fetch_kev_synology():
    feed = kev_feed(("CVE-2099-0540", "Synology", "2099-01-09"), ("CVE-2099-0001", "Fortinet", "2099-01-09"))
    kev = monitor.fetch_kev(session=FakeSession({monitor.KEV_URL: FakeResponse(payload=feed)}), vendors=["synology"])
    assert list(kev) == ["CVE-2099-0540"] and kev["CVE-2099-0540"]["vendor"] == "synology"


def test_synology_parsers_mini_fuzz():
    import random
    rng = random.Random(2099)
    pieces = ["<table>", "</table>", "<tr>", "</tr>", "<td>", "</td>", "Affected Products", "DSM 7.2", " for DSM 7.",
              "Upgrade to ", "7.2.2-72806-3", " or above.", " or ", "Not affected", "Critical", "9" * 40, ".", "-",
              "CVSS3 Base Score: ", "99.9", "CVE-2099-0001", "\x00", "é", "<", ">", "&amp;", "[1]", "v"]
    for _ in range(400):
        page = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 60)))
        v = monitor.vuln_from_synology("Synology-SA-99:99", page[:30], "https://x.invalid", page, "2099-01-09", page)
        assert 0.0 <= v.score <= 10.0
        for _product, rng_ in v.affected:
            assert isinstance(monitor.in_range("7.2.2-72806-3", rng_), bool)
        assert isinstance(monitor.advice(v, {"dsm": "7.2.2-72806-3"}), str)


# ── Synology: cases found by the independent review ─────────────────────────────────────────────
def synology_status(rows, product, version):
    products, affected, fixes = monitor.synology_affected(monitor.synology_rows(synology_page(rows)))
    return monitor.version_status(Vuln(id="x", products=products, affected=affected, fixes=fixes), {product: version})


@pytest.mark.parametrize("older,newer", [
    ("7.2-64570-3", "7.2.1-69057"), ("7.2-64570-4", "7.2.2-72806-1"), ("7.4-90075", "7.4.1-90080-2"),
    ("7.3-81180", "7.3.2-86009-6"), ("1.1-65374", "1.1.1-65400"), ("7.2-64570", "7.2-64570-1"),
    ("7.2", "7.2-64570"), ("7.4.2", "7.4.3"), ("7.4", "7.4.1"),
])
def test_first_release_of_a_branch_sorts_before_its_later_releases(older, newer):
    assert monitor._cmp(monitor._vtuple(older), monitor._vtuple(newer)) < 0
    assert monitor.in_range(older, {"end_excl": newer}) and not monitor.in_range(newer, {"end_excl": older})


def test_synology_fix_written_without_a_third_number():
    rows = [("DSM 7.4", "Critical", "Upgrade to 7.4-90075 or above."),
            ("DSM 7.3", "Critical", "Upgrade to 7.3-81180 or above."),
            ("DSM 7.2", "Critical", "Upgrade to 7.2-64570-4 or above.")]
    for version, expected in [
        ("7.4.1-90080-2", "not_affected"), ("7.4-90075", "not_affected"), ("7.4-90070", "affected"),
        ("7.3.2-86009-6", "not_affected"), ("7.3-81100", "affected"),
        ("7.2.2-72806-1", "not_affected"), ("7.2.1-69057-6", "not_affected"), ("7.2-64570-3", "affected"),
    ]:
        assert synology_status(rows, "dsm", version) == expected, version


def test_synology_first_release_is_older_than_the_listed_branches():
    rows = [("DSM 7.2.2", "Important", "Upgrade to 7.2.2-72806-3 or above."),
            ("DSM 7.2.1", "Important", "Upgrade to 7.2.1-69057-7 or above.")]
    assert synology_status(rows, "dsm", "7.2-64570-3") == "affected"


def test_synology_branch_missing_between_two_listed_branches():
    rows = [("DSM 7.2", "Critical", "Upgrade to 7.2.2-72806-1 or above."),
            ("DSM 7.1", "Critical", "Upgrade to 7.1.1-42962-7 or above."),
            ("DSM 6.2", "Critical", "Upgrade to 6.2.4-25556-8 or above.")]
    assert synology_status(rows, "dsm", "7.0.1-42218-6") == "affected"   # 7.0 is not listed: no fix for it
    assert synology_status(rows, "dsm", "6.2.4-25556-8") == "not_affected"
    assert synology_status(rows, "dsm", "7.1.1-42962-7") == "not_affected"
    assert synology_status(rows, "dsm", "7.3.2-86009") == "not_affected"  # newer than every listed branch
    rows[1] = ("DSM 7.1", "Not affected", "N/A")
    assert synology_status(rows, "dsm", "7.0.1-42218-6") == "not_affected"  # the next listed branch is not affected
    assert synology_status(rows, "dsm", "7.1.1-42962-1") == "not_affected"


def test_synology_two_fixes_in_one_cell():
    rows = [("DSM 7.2", "Critical", "Upgrade to 7.2.2-72806-10 or above. Upgrade to 7.2.1-69057-13 or above."),
            ("DSM Enterprise 1.0", "Important", "Upgrade to 1.0.1-101205-1 or 1.0.1-101795-1 or above."),
            ("PHP 7.4", "Important", "Upgrade to 7.4.33-0010 or above. Upgrade to 7.4.33-0122 or above.")]
    products, affected, fixes = monitor.synology_affected(monitor.synology_rows(synology_page(rows)))
    v = Vuln(id="x", products=products, affected=affected, fixes=fixes)
    for product, version, status, fixed in [
        ("dsm", "7.2.2-72806-5", "affected", "7.2.2-72806-10"),   # never a downgrade to 7.2.1
        ("dsm", "7.2.1-69057-2", "affected", "7.2.1-69057-13"),
        ("dsm", "7.2.2-72806-10", "not_affected", None), ("dsm", "7.2.1-69057-13", "not_affected", None),
        ("dsmenterprise", "1.0.1-101205-1", "not_affected", None),  # the first build line is fixed
        ("dsmenterprise", "1.0.1-101795", "affected", "1.0.1-101795-1"),
        ("dsmenterprise", "1.0.1-101205", "affected", "1.0.1-101205-1"),
        ("php", "7.4.33-0005", "affected", "7.4.33-0010"), ("php", "7.4.33-0010", "not_affected", None),
    ]:
        assert monitor.version_status(v, {product: version}) == status, version
        if fixed:
            assert f"**{fixed}**" in monitor.advice(v, {product: version}), version


def test_advice_picks_the_smallest_fix_above_the_installed_version():
    v = Vuln(id="FG-IR-99-900", products=["FortiOS"],
             affected=[("fortios", {"start_incl": "7.4.0", "end_excl": "7.4.9"})],
             fixes=[{"product": "fortios", "name": "FortiOS", "branch": "7.4", "fixed": "7.4.9", "upcoming": False,
                     "text": ""},
                    {"product": "fortios", "name": "FortiOS", "branch": "7.4", "fixed": "7.4.5", "upcoming": False,
                     "text": ""}])
    assert "**7.4.5**" in monitor.advice(v, {"fortios": "7.4.3"})
    assert "**7.4.9**" in monitor.advice(v, {"fortios": "7.4.6"})


SYN_SHARED_RSS = synology_rss([
    ("Synology-SA-99:11 BeeStation", "Synology_SA_99_11", "CVE-2099-0600 allows remote attackers to run code.",
     "Fri, 09 Jan 2099 11:00:00 +0800"),
    ("Synology-SA-99:10 DSM", "Synology_SA_99_10", "CVE-2099-0600 allows remote attackers to run code.",
     "Fri, 09 Jan 2099 10:00:00 +0800"),
])


def synology_shared_routes(items=SYN_SHARED_RSS):
    r = routes(rss_content=rss([]))
    r[monitor.SYNOLOGY_RSS_URL] = FakeResponse(content=items)
    r[monitor.SYNOLOGY_ADVISORY_URL.format("99", "10")] = FakeResponse(content=synology_page(
        [("DSM 7.3", "Critical", "Upgrade to 7.3.2-86009-6 or above.")]).encode())
    r[monitor.SYNOLOGY_ADVISORY_URL.format("99", "11")] = FakeResponse(content=synology_page(
        [("BeeStation OS 1.5", "Critical", "Upgrade to 1.5.6-68000 or above.")]).encode())
    return r


def test_run_two_synology_advisories_sharing_a_cve_are_both_sent(cfg):
    cfg.vendors, cfg.products = ["synology"], ["DSM"]
    session = FakeSession(synology_shared_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    titles = embeds(session)
    assert len(titles) == 1 and "Synology-SA-99:10" in titles[0]  # the BeeStation advisory does not hide DSM's

    cfg.products = []
    session = FakeSession(synology_shared_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    titles = embeds(session)
    assert len(titles) == 1 and "Synology-SA-99:11" in titles[0]  # new advisory, same CVE: sent once
    session = FakeSession(synology_shared_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0 and session.posts == []


def test_run_second_advisory_for_a_known_cve_arrives_on_a_later_run(cfg):
    cfg.vendors = ["synology"]
    first = synology_rss([("Synology-SA-99:10 DSM", "Synology_SA_99_10", "CVE-2099-0600 allows code execution.",
                           "Fri, 09 Jan 2099 10:00:00 +0800")])
    session = FakeSession(synology_shared_routes(first))
    assert monitor.run(cfg, session=session, now=NOW) == 0 and len(session.posts) == 1
    assert monitor.load_seen(cfg.seen_file)["CVE-2099-0600"]["via"] == "Synology-SA-99:10"
    session = FakeSession(synology_shared_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    titles = embeds(session)
    assert len(titles) == 1 and "Synology-SA-99:11" in titles[0]


def test_run_retry_of_one_advisory_does_not_resend_another_sharing_its_cve(cfg, monkeypatch):
    cfg.vendors, cfg.notify_urls = ["synology"], ["json://example.invalid"]
    sent = []
    monkeypatch.setattr(monitor, "post_apprise", lambda c, alert: sent.append(alert.title))
    first = synology_rss([("Synology-SA-99:10 DSM", "Synology_SA_99_10", "CVE-2099-0600 allows code execution.",
                           "Fri, 09 Jan 2099 10:00:00 +0800")])
    assert monitor.run(cfg, session=FakeSession(synology_shared_routes(first)), now=NOW) == 0
    assert len(sent) == 1 and "Synology-SA-99:10" in sent[0]  # delivered to both channels

    def apprise_down(c, alert):
        raise requests.RequestException("down")

    monkeypatch.setattr(monitor, "post_apprise", apprise_down)
    session = FakeSession(synology_shared_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 1
    assert len(session.posts) == 1  # the second advisory reached Discord only

    monkeypatch.setattr(monitor, "post_apprise", lambda c, alert: sent.append(alert.title))
    session = FakeSession(synology_shared_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    assert session.posts == []
    assert len(sent) == 2 and "Synology-SA-99:11" in sent[1]  # only the advisory that failed is retried
    assert all("pending" not in entry for entry in monitor.load_seen(cfg.seen_file).values())


def test_run_advisory_for_a_cve_announced_from_nvd_is_not_sent_again(cfg):
    # Seen through NVD (or an older version of the bot): the vendor advisory for the same CVE stays silent.
    monitor.save_seen(cfg.seen_file, {"CVE-2099-0001": {"notified": "2099-01-09", "kev": False},
                                      "CVE-2099-0003": {"notified": "2099-01-09", "kev": False,
                                                        "via": "CVE-2099-0003"}})
    session = FakeSession(routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0 and session.posts == []


def test_products_for_keeps_defaults_when_the_list_names_another_vendor():
    cfg = Config(vendors=["fortinet", "synology"], products=["DSM", "Media Server"])
    assert monitor.products_for(cfg, "fortinet") == monitor.DEFAULT_PRODUCTS + ["Media Server"]
    assert monitor.products_for(cfg, "synology") == ["DSM", "Media Server"]
    cfg.products = ["FortiOS", "Media Server"]
    assert monitor.products_for(cfg, "fortinet") == ["FortiOS", "Media Server"]
    assert monitor.products_for(cfg, "synology") == ["Media Server"]
    cfg.products = ["SSL-VPN"]  # names no vendor at all: still applies to every vendor
    assert monitor.products_for(cfg, "fortinet") == ["SSL-VPN"]
    assert monitor.product_owner("APM") == "synology" and monitor.product_owner("ActiveProtect Manager") == "synology"


@pytest.mark.parametrize("name,expected", [
    ("Synology Active Backup for Microsoft 365", ("Synology Active Backup for Microsoft 365", "")),
    ("Active Backup for Microsoft 365 for DSM 7.2", ("Active Backup for Microsoft 365", "")),
    ("Audio Station 6", ("Audio Station 6", "")),
    ("VS960HD 2.3", ("VS960HD", "2.3")),
])
def test_parse_synology_product_number_that_is_part_of_the_name(name, expected):
    assert monitor.parse_synology_product(name) == expected


@pytest.mark.parametrize("raw", ["FortiOS=7.2.0-7.2.4", "DSM=7.2.2-72806-3-1", "DSM=7.2.2-", "DSM=-7.2", "DSM=7.2.2-a"])
def test_installed_versions_reject_ranges_and_malformed_builds(raw):
    with pytest.raises(ConfigError):
        monitor.parse_installed_versions(raw)


@pytest.mark.parametrize("page", [
    "Affected Products <table>" + "<tr>" * 150_000,
    "Affected Products <table>" + "<tr><td>" * 80_000,
    "<" * 500_000,
    "Affected Products " * 30_000,
    "Affected Products <table>" + "".join(
        f"<tr><td>Product{i} 1.{i}</td><td>Critical</td><td>Upgrade to 1.{i}.1-{i} or above.</td></tr>"
        for i in range(5000)),
    "CVSS3 Base Score: 9.8 " * 30_000,
])
def test_synology_page_parsing_stays_fast_on_a_malformed_page(page):
    started = time.perf_counter()
    v = monitor.vuln_from_synology("Synology-SA-99:98", "DSM", "https://x.invalid", "text", "2099-01-09", page)
    assert time.perf_counter() - started < 3.0
    assert len(v.products) <= monitor.SYNOLOGY_MAX_ROWS


def test_html_to_text_is_linear_on_unclosed_tags():
    started = time.perf_counter()
    assert monitor._html_to_text("<" * 300_000 + "<b>text</b>") .endswith("text")
    assert time.perf_counter() - started < 3.0


# ── Palo Alto Networks ───────────────────────────────────────────────────────────────────────────
def pan_item(adv_id, title, date, versions=(), severity="HIGH", score=8.6, products=("PAN-OS",), problem=""):
    """One advisory of the security.paloaltonetworks.com JSON list (fictitious data)."""
    return {
        "ID": adv_id, "title": title, "date": f"{date}T22:20:00.000Z", "updated": f"{date}T22:20:00.000Z",
        "baseSeverity": severity, "baseScore": score, "threatSeverity": "MEDIUM", "product": list(products),
        "version": [v[0] for v in versions] or None, "affected": [v[1] for v in versions] or None,
        "fixed": [v[2] for v in versions] or None,
        "problem": [{"lang": "en", "value": problem or f"A flaw in {products[0]} ({adv_id})."}],
    }


PAN_PANOS = pan_item("CVE-2099-0701", "PAN-OS: Authenticated Remote Code Execution (RCE)", "2099-01-09", [
    ("Cloud NGFW", "None", "All"),
    ("PAN-OS 12.1", "< 12.1.4-h16, < 12.1.7-h16, < 12.1.11-h1", ">= 12.1.4-h16, >= 12.1.7-h16, >= 12.1.11-h1"),
    ("PAN-OS 11.2", ">= 11.2.8, < 11.2.10-h19", "< 11.2.8, >= 11.2.10-h19"),
    ("PAN-OS 10.2", "None", "All"),
    ("Prisma Access", "None", "All"),
], products=("Cloud NGFW", "PAN-OS", "Prisma Access"))
PAN_GLOBALPROTECT = pan_item("CVE-2099-0702", "GlobalProtect App: Local Privilege Escalation", "2099-01-08", [
    ("GlobalProtect App 6.3", "< 6.3.3-h15 (6.3.3-c63) on Linux, < 6.3.3-h16 (6.3.3-1199) on Windows",
     ">= 6.3.3-h15 (6.3.3-c63) on Linux, >= 6.3.3-h16 (6.3.3-1199) on Windows"),
    ("GlobalProtect App 6.0", "< 6.0.15 on Windows (ETA: 1/29)", ">= 6.0.15 on Windows (ETA: 1/29)"),
    ("GlobalProtect App", "None on iOS, None on Android", "All on iOS, All on Android"),
], severity="MEDIUM", score=5.7, products=("GlobalProtect App",))
PAN_IDIRA = pan_item("CVE-2099-0703", "Idira PAM Self-Hosted: Authenticated Remote Code Execution", "2099-01-09", [
    ("Idira PAM Self-Hosted - Digital Vault 15.2", "< 15.2.5", ">= 15.2.5"),
    ("Idira PAM Self-Hosted - Digital Vault 15.0", "All", "None"),
], products=("Idira PAM Self-Hosted",))
PAN_BULLETIN = pan_item("PAN-SA-2099-0005", "Informational Bulletin: OSS CVEs in PAN-OS", "2099-01-09",
                        severity="INFORMATIONAL", score=0)
PAN_PORTFOLIO = pan_item("CVE-2099-0704", "Portfolio Status: Impact of Example Library Vulnerability", "2099-01-09", [
    ("PAN-OS 12.1", "None", "All"), ("Prisma Access", "None", "All")], severity="CRITICAL", score=9.2)
PAN_BROWSER = pan_item("PAN-SA-2099-0006", "Chromium: Monthly Vulnerability Update (January 2099)", "2099-01-07", [
    ("Prisma Browser", "< 140.1.2.3", ">= 140.1.2.3")], severity="CRITICAL", score=9.4, products=("Prisma Browser",),
    problem="Fixes CVE-2099-0710 and CVE-2099-0711 in Chromium.")
PAN_OLD = pan_item("CVE-2099-0600", "PAN-OS: Old issue", "2098-12-01", [("PAN-OS 12.1", "< 12.1.2", ">= 12.1.2")])
PAN_LIST = [PAN_PANOS, PAN_GLOBALPROTECT, PAN_IDIRA, PAN_BULLETIN, PAN_PORTFOLIO, PAN_BROWSER, PAN_OLD,
            {"ID": "CVE-2099-0705", "date": "not a date"}, "not an advisory",
            {"ID": "<script>", "date": "2099-01-09T00:00:00.000Z"}]


def pan_routes(items=None, **kwargs):
    r = routes(rss_content=rss([]), **kwargs)
    r[monitor.PALOALTO_JSON_URL] = FakeResponse(payload=PAN_LIST if items is None else items)
    return r


def pan_vulns(cfg, items=None):
    cfg.vendors = ["paloalto"]
    return {v.id: v for v in monitor.fetch_paloalto(cfg, now=NOW, session=FakeSession(pan_routes(items)))}


@pytest.mark.parametrize("name,expected", [
    ("PAN-OS 11.2", ("PAN-OS", "11.2")), ("Cortex XDR Agent 8.3-CE", ("Cortex XDR Agent", "8.3")),
    ("Idira PAM Self-Hosted - Digital Vault 15.2", ("Idira PAM Self-Hosted - Digital Vault", "15.2")),
    ("WildFire WF-500 and WF-500-B 11.1", ("WildFire WF-500 and WF-500-B", "11.1")),
    ("Prisma Access", ("Prisma Access", "")), ("  Cloud   NGFW ", ("Cloud NGFW", "")), ("", ("", "")),
])
def test_parse_paloalto_row(name, expected):
    assert monitor.parse_paloalto_row(name) == expected


@pytest.mark.parametrize("cell,expected", [
    ("< 12.1.4-h16, < 12.1.7-h16", [("", [("<", "12.1.4-h16"), ("<", "12.1.7-h16")], False)]),
    (">= 11.2.8, < 11.2.10-h19", [("", [(">=", "11.2.8"), ("<", "11.2.10-h19")], False)]),
    ("All", [("", [("All", "")], False)]), ("None*", [("", [("None", "")], False)]),
    ("< 6.3.3-h15 (6.3.3-c63) on Linux, < 6.3.3-h16 on macOS",
     [("Linux", [("<", "6.3.3-h15")], False), ("macOS", [("<", "6.3.3-h16")], False)]),
    (">= 6.0.15 on Windows (ETA: 1/29)", [("Windows", [(">=", "6.0.15")], True)]),
    ("< 8.7.101-CE without CU-2120  on Windows", [("Windows", [("<", "8.7.101")], False)]),
    ("All without CU-2120 on Chrome OS", [("Chrome OS", [("All", "")], False)]),
    ("<  10.2.7-h3*", [("", [("<", "10.2.7-h3")], False)]),
    ("", [("", [], False)]),
])
def test_parse_paloalto_cell(cell, expected):
    assert monitor.parse_paloalto_cell(cell) == expected


@pytest.mark.parametrize("version,expected", [
    ("12.1.0", "affected"), ("12.1.4-h15", "affected"), ("12.1.4-h16", "not_affected"),
    ("12.1.4-h20", "not_affected"),   # a later hotfix of the fixed release
    ("12.1.5", "affected"), ("12.1.7-h15", "affected"), ("12.1.7-h16", "not_affected"),
    ("12.1.8", "affected"),           # between two trains: affected until the next listed fix
    ("12.1.11", "affected"), ("12.1.11-h1", "not_affected"), ("12.1.12", "not_affected"),
    ("11.2.7-h3", "not_affected"),    # '>= 11.2.8': older releases of the branch are not affected
    ("11.2.8", "affected"), ("11.2.10-h18", "affected"), ("11.2.10-h19", "not_affected"),
    ("10.2.18-h1", "not_affected"),   # 'None'
])
def test_paloalto_hotfix_trains(cfg, version, expected):
    v = pan_vulns(cfg)["CVE-2099-0701"]
    assert monitor.version_status(v, {"panos": version}) == expected


def test_paloalto_advisory_fields(cfg):
    v = pan_vulns(cfg)["CVE-2099-0701"]
    assert v.products == ["PAN-OS"]  # Cloud NGFW and Prisma Access are listed as not affected
    assert v.title == "Authenticated Remote Code Execution (RCE)"  # the alert title already names PAN-OS
    assert (v.score, v.severity, v.published, v.cves) == (8.6, "HIGH", "2099-01-09", ["CVE-2099-0701"])
    assert v.advisory == ("CVE-2099-0701", "https://security.paloaltonetworks.com/CVE-2099-0701")
    assert v.vendor == "paloalto" and v.source == "paloalto"
    browser = pan_vulns(cfg)["PAN-SA-2099-0006"]
    assert browser.cves == ["CVE-2099-0710", "CVE-2099-0711"] and browser.products == ["Prisma Browser"]
    assert monitor.version_status(browser, {"prismabrowser": "139.9.9.9"}) == "affected"
    assert monitor.advice(browser, {}) == "Prisma Browser → 140.1.2.3"


def test_paloalto_platforms_and_upcoming_fixes(cfg):
    v = pan_vulns(cfg)["CVE-2099-0702"]
    assert v.products == ["GlobalProtect App"] and v.title == "Local Privilege Escalation"
    assert monitor.version_status(v, {"globalprotectapp": "6.3.3-h14"}) == "affected"
    assert monitor.version_status(v, {"globalprotectapp": "6.3.3-h16"}) == "not_affected"
    assert monitor.version_status(v, {"globalprotectapp": "6.0.14"}) == "affected"
    assert monitor.advice(v, {}) == ("GlobalProtect App (Linux) 6.3 → 6.3.3-h15; GlobalProtect App (Windows) 6.3 → "
                                     "6.3.3-h16; GlobalProtect App (Windows) 6.0 → 6.0.15 (upcoming)")
    assert "6.0.15 (pas encore sorti)" in monitor.advice(v, {"globalprotectapp": "6.0.14"}, "fr")
    # 'GlobalProtect' (what people call the app) is the advisory product 'GlobalProtect App'.
    assert monitor.parse_installed_versions("GlobalProtect=6.3.3-h14") == {"globalprotectapp": "6.3.3-h14"}


def test_paloalto_skips_informational_and_unaffected_advisories(cfg, capsys):
    vulns = pan_vulns(cfg)
    assert set(vulns) == {"CVE-2099-0701", "CVE-2099-0702", "CVE-2099-0703", "PAN-SA-2099-0006"}
    out = capsys.readouterr().out
    assert "[SKIP] PAN-SA-2099-0005: informational" in out and "[SKIP] CVE-2099-0704: informational" in out
    assert "'CVE-2099-0705' has no valid date, skipped" in out and "'<script>' unusable" in out


@pytest.mark.parametrize("installed,lang,expected", [
    ({"panos": "12.1.6"}, "en", "Upgrade PAN-OS 12.1.6 → **12.1.7-h16** or later"),
    ({"panos": "12.1.4-h3"}, "fr", "Mettre à jour PAN-OS 12.1.4-h3 → **12.1.4-h16** ou plus récent"),
    # One line per branch, with the latest fix of the branch.
    ({}, "en", "PAN-OS 12.1 → 12.1.11-h1; PAN-OS 11.2 → 11.2.10-h19"),
    # An installed version outside every affected range never gets an upgrade advice.
    ({"panos": "12.1.4-h16"}, "en", "PAN-OS 12.1 → 12.1.11-h1; PAN-OS 11.2 → 11.2.10-h19"),
])
def test_paloalto_advice(cfg, installed, lang, expected):
    assert monitor.advice(pan_vulns(cfg)["CVE-2099-0701"], installed, lang) == expected


def test_paloalto_installed_versions_aliases_and_owner():
    assert monitor.parse_installed_versions("PAN-OS=11.1.4-H7, Panorama=12.1.4-h16, Prisma Browser=140.1.2.3") == {
        "panos": "12.1.4-h16", "prismabrowser": "140.1.2.3"}
    with pytest.raises(ConfigError):
        monitor.parse_installed_versions("PAN-OS=11.1.4-h")
    assert monitor.product_owner("PAN-OS") == "paloalto" and monitor.product_owner("GlobalProtect") == "paloalto"
    assert monitor.product_owner("Idira PAM Self-Hosted") == "paloalto"
    assert monitor.product_owner("Cortex XDR") == "paloalto" and monitor.product_owner("SSL-VPN") is None
    for name in ("paloalto", "Palo Alto", "palo-alto", "Palo Alto Networks"):
        assert Config.from_env({"DRY_RUN": "true", "VENDORS": name}).vendors == ["paloalto"]
    assert monitor._cmp(monitor._vtuple("11.1.4"), monitor._vtuple("11.1.4-h1")) < 0
    assert monitor._cmp(monitor._vtuple("11.1.4-h9"), monitor._vtuple("11.1.4-h10")) < 0
    assert monitor._cmp(monitor._vtuple("11.1.4-h41"), monitor._vtuple("11.1.5")) < 0


def test_paloalto_default_products_leave_idira_out(cfg):
    cfg.vendors = ["paloalto"]
    session = FakeSession(pan_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    titles = embeds(session)
    assert len(titles) == 3 and not any("CVE-2099-0703" in t for t in titles)
    cfg.products, cfg.seen_file = ["Idira PAM Self-Hosted"], cfg.seen_file + ".2"
    session = FakeSession(pan_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    assert [t for t in embeds(session) if "CVE-2099-07" in t] and all("CVE-2099-0703" in t for t in embeds(session))


def test_run_paloalto_filters_on_installed_versions(cfg):
    cfg.vendors, cfg.products = ["paloalto"], ["PAN-OS"]
    cfg.installed_versions = {"panos": "12.1.4-h16"}
    session = FakeSession(pan_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    assert embeds(session) == []  # PAN-OS 12.1.4-h16 is fixed
    cfg.installed_versions, cfg.seen_file = {"panos": "12.1.7-h2"}, cfg.seen_file + ".2"
    session = FakeSession(pan_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    alert = session.posts[0]["embeds"][0]
    assert alert["author"]["name"] == "Palo Alto Networks Security Advisories · CVE-2099-0701"
    assert alert["footer"]["text"] == "Palo Alto Networks Security Monitor"
    assert alert["title"] == "🟠 HIGH · PAN-OS — Authenticated Remote Code Execution (RCE)"
    assert "**12.1.7-h16**" in alert["description"]
    assert "[Palo Alto Networks advisory](https://security.paloaltonetworks.com/CVE-2099-0701)" in \
        alert["fields"][-1]["value"]


def test_fetch_paloalto_errors(cfg):
    for payload, message in ((None, "invalid JSON"), ({"error": "x"}, "unexpected format")):
        session = FakeSession({monitor.PALOALTO_JSON_URL: FakeResponse(payload=payload)})
        with pytest.raises(monitor.SourceError, match=message):
            monitor.fetch_paloalto(cfg, now=NOW, session=session)
    session = FakeSession({monitor.PALOALTO_JSON_URL: FakeResponse(payload=[])})
    assert monitor.fetch_paloalto(cfg, now=NOW, session=session) == []
    assert session.gets[0][1] == {"limit": monitor.PALOALTO_LIMIT}


def test_fetch_paloalto_warns_when_the_list_may_be_cut(cfg, capsys, monkeypatch):
    monkeypatch.setattr(monitor, "PALOALTO_LIMIT", 2)
    assert len(pan_vulns(cfg, [PAN_PANOS, PAN_GLOBALPROTECT])) == 2
    assert "older ones of the window are not read" in capsys.readouterr().out


def test_collect_paloalto_falls_back_to_nvd(cfg):
    cfg.vendors = ["paloalto"]
    item = make_nvd_item(cve_id="CVE-2099-0720", desc="A flaw in Palo Alto Networks PAN-OS software.")
    item["cve"]["references"] = [{"url": "https://security.paloaltonetworks.com/CVE-2099-0720"}]
    session = FakeSession({monitor.PALOALTO_JSON_URL: requests.ConnectionError("down"),
                           monitor.NVD_URL: FakeResponse(payload={"totalResults": 1, "vulnerabilities": [item]})})
    vulns = monitor.collect(cfg, now=NOW, session=session)
    assert [(v.id, v.vendor, v.source) for v in vulns] == [("CVE-2099-0720", "paloalto", "nvd")]
    assert vulns[0].advisory == ("CVE-2099-0720", "https://security.paloaltonetworks.com/CVE-2099-0720")
    assert session.gets[-1][1]["keywordSearch"] == "palo alto networks"


def test_fetch_kev_paloalto():
    feed = kev_feed(("CVE-2099-0730", "Palo Alto Networks", "2099-01-09"), ("CVE-2099-0001", "Fortinet", "2099-01-09"))
    kev = monitor.fetch_kev(session=FakeSession({monitor.KEV_URL: FakeResponse(payload=feed)}), vendors=["paloalto"])
    assert list(kev) == ["CVE-2099-0730"] and kev["CVE-2099-0730"]["vendor"] == "paloalto"


def test_paloalto_parsers_mini_fuzz():
    import random
    rng = random.Random(2099)
    pieces = ["<", "<=", ">=", ">", " ", ",", "12.1.4", "-h16", "-CE", "All", "None", " on Windows", " (ETA: 1/2)",
              "(6.3.3-c63)", "*", "9" * 40, ".", "-", "without CU-2120", "\x00", "é", "PAN-OS ", "h"]
    for _ in range(400):
        def text():
            return "".join(rng.choice(pieces) for _ in range(rng.randint(0, 25)))
        item = {"ID": "CVE-2099-0799", "date": "2099-01-09", "baseScore": rng.choice([9.8, "x", None, 99, -1]),
                "baseSeverity": rng.choice(["HIGH", None, 3, "INFORMATIONAL"]), "title": text(),
                "version": [text() for _ in range(rng.randint(0, 4))] + [None],
                "affected": [text() for _ in range(rng.randint(0, 4))], "fixed": [text(), 5],
                "problem": rng.choice([[{"value": text()}], "x", None])}
        v = monitor.vuln_from_paloalto(item)
        if v is None:
            continue
        assert 0.0 <= v.score <= 10.0
        for _product, rng_ in v.affected:
            assert isinstance(monitor.in_range("12.1.4-h3", rng_), bool)
        assert isinstance(monitor.advice(v, {"panos": "12.1.4-h3"}), str)


def test_paloalto_parsing_stays_fast_on_a_huge_advisory():
    item = pan_item("CVE-2099-0798", "PAN-OS: x", "2099-01-09",
                    [(f"PAN-OS {i}.1", ", ".join(f"< {i}.1.{j}-h{j}" for j in range(500)), "x") for i in range(5000)])
    started = time.perf_counter()
    v = monitor.vuln_from_paloalto(item)
    assert time.perf_counter() - started < 3.0
    assert v is not None and len({r["start_incl"].split(".")[0] for _p, r in v.affected}) <= monitor.PALOALTO_MAX_ROWS


# ── Stormshield ──────────────────────────────────────────────────────────────────────────────────
def storm_section(name, versions, solution, base="7.5", vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"):
    """One product section of a Stormshield advisory page (fictitious data, same HTML shape as the site)."""
    items = "".join(f"<li>{x}</li>" for x in versions)
    fixes = "".join(f"<li>{x}</li>" for x in solution)
    return f"""<table><tr bgcolor="#009FE3"><td><h2 class="product"><a id="x"></a>{name}</h2></td>
    <td><h2 class="product">CVSS v3.1 Overall Score: 6.1 <img src="/x.png"></h2></td></tr></table>
    <table><tr><td width="75%"><h2>Analysis</h2></td><td width="25%"><h2>Impacted version</h2></td></tr>
    <tr><td><p>An attacker can do things.</p></td><td><ul>{items}</ul></td></tr></table>
    <table><tr><td width="50%"><h2>Workaround solution</h2></td><td><h2>Solution</h2></td></tr>
    <tr><td width="50%"><p>There is no workaround solution.</p></td><td>
    <p>The following updates will fix this vulnerability:</p><ul>{fixes}</ul></td></tr></table>
    <table class="cvss-result"><thead><tr><td>CVSS Base score: {base}</td><td align="right">CVSS Vector:
    <a href="https://www.first.org/cvss/calculator/3.1#CVSS:3.1/{vector}">({vector})</a></td></tr></thead></table>
    <table class="cvss-result"><thead><tr><td>CVSS Temporal score: 6.1</td></tr></thead></table>"""


def storm_page(number, cves, severity, products, sections, details="A flaw was found in a Stormshield product."):
    rows = "".join(f'<tr><td><a href="#x">{p}</a></td><td><span class="severity highv3">{s}</span></td>'
                   f"<td>{d}</td></tr>" for p, s, d in products)
    table = (f"<h2>Impacted products</h2><table><thead><tr><th>Products</th><th>Severity</th><th>Detail</th></tr>"
             f"</thead><tbody>{rows}</tbody></table>") if products else ""
    return f"""<html><body><nav><table><tr><td>menu</td></tr></table></nav>
    <article class="post"><h1 class="entry-title">Title</h1><table><tr><th>Advisory ID</th><th>CVE Number</th>
    <th>Date discovered</th><th>Severity</th><th>Advisory revision</th></tr><tr>
    <td><a href="https://advisories.stormshield.eu/{number}">STORM-{number}</a></td>
    <td>{" , ".join(f'<a href="https://cve.mitre.org/?name={c}">{c}</a>' for c in cves)}</td><td>01/02/2099</td>
    <td><span class="severity highv3">{severity}</span></td><td>v1</td></tr></table>
    <h2>Vulnerability details</h2><p class="detail"> </p><p>{details}</p>{table}
    <h2>Revisions</h2><table><tr><td>v1</td><td>01/09/2099</td><td>Initial release</td></tr></table>
    {"".join(sections)}</article></body></html>"""


def storm_rss(items):
    body = "".join(f"<item><title>{title}</title><link>{link}</link><pubDate>{date}</pubDate>"
                   f"<category><![CDATA[Advisories]]></category><description><![CDATA[]]></description></item>"
                   for title, link, date in items)
    return (f'<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>S</title>{body}'
            "</channel></rss>").encode()


STORM_SNS_PAGE = storm_page("2099-011", ["CVE-2099-0801"], "high", [("Stormshield Network Security", "high",
                                                                        "SNS is impacted.")], [storm_section(
    "Stormshield Network Security",
    ["SNS 5.1.0 to 5.1.3", "SNS 5.0.0 to 5.0.9", "SNS 4.8.0 to 4.8.19", "SNS 4.3.0 to 4.3.44"],
    ["SNS 5.1.4 EA", "SNS 5.0.10", "SNS 4.8.20 LTSB", "SNS 4.3.45 QS"], base="8.1")])
STORM_SMC_PAGE = storm_page("2099-012", ["CVE-2099-0802", "CVE-2099-0803"], "medium", [
    ("Stormshield Management Center", "medium", "SMC is impacted"),
    ("Stormshield Network Security", "medium", "SNS is not impacted")], [storm_section(
        "Stormshield Management Center", ["&lt;= 3.9.2"], ["The 3.9.3 update will fix this vulnerability."],
        base="5.9", vector="AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:L")])
STORM_NEWS_PAGE = storm_page("2099-013", ["CVE-2099-0804"], "None", [], [],
                             details="No Stormshield product is affected by vulnerability CVE-2099-0804.")
STORM_RSS = storm_rss([
    ("XSS in the example portal", "https://advisories.stormshield.eu/2099-011", "Fri, 09 Jan 2099 14:00:00 +0000"),
    ("Several vulnerabilities in ExampleDB", "https://advisories.stormshield.eu/2099-012/",
     "Thu, 08 Jan 2099 14:00:00 +0000"),
    ("ExampleLib CVE-2099-0804", "https://advisories.stormshield.eu/2099-013", "Thu, 08 Jan 2099 10:00:00 +0000"),
    ("Old advisory", "https://advisories.stormshield.eu/2098-090", "Mon, 01 Dec 2098 10:00:00 +0000"),
    ("Not an advisory", "https://advisories.stormshield.eu/legal-terms/", "Fri, 09 Jan 2099 11:00:00 +0000"),
    ("Broken date", "https://advisories.stormshield.eu/2099-014", "not a date"),
])


def storm_routes(**kwargs):
    r = routes(rss_content=rss([]), **kwargs)
    r[monitor.STORMSHIELD_RSS_URL] = FakeResponse(content=STORM_RSS)
    for number, page in (("2099-011", STORM_SNS_PAGE), ("2099-012", STORM_SMC_PAGE), ("2099-013", STORM_NEWS_PAGE)):
        r[monitor.STORMSHIELD_ADVISORY_URL.format(number)] = FakeResponse(content=page.encode())
    return r


def storm_vulns(cfg):
    cfg.vendors = ["stormshield"]
    return {v.id: v for v in monitor.fetch_stormshield(cfg, now=NOW, session=FakeSession(storm_routes()))}


def test_fetch_stormshield_window_skips_and_page_address(cfg, capsys):
    session = FakeSession(storm_routes())
    vulns = monitor.fetch_stormshield(cfg, now=NOW, session=session)
    assert [v.id for v in vulns] == ["STORM-2099-011", "STORM-2099-012"]
    out = capsys.readouterr().out
    assert "[SKIP] STORM-2099-013: Stormshield states that none of its products is affected" in out
    assert "'Not an advisory' has no advisory number" in out and "'Broken date' has no valid pubDate" in out
    fetched = [url for url, _ in session.gets]
    assert monitor.STORMSHIELD_ADVISORY_URL.format("2098-090") not in fetched
    assert all(u == monitor.STORMSHIELD_RSS_URL or u.startswith("https://advisories.stormshield.eu/2099-")
               for u in fetched)


def test_fetch_stormshield_never_fetches_an_address_taken_from_the_feed(cfg, capsys):
    feed = storm_rss([("x", "https://attacker.example.invalid/2099-011", "Fri, 09 Jan 2099 14:00:00 +0000")])
    r = storm_routes()
    r[monitor.STORMSHIELD_RSS_URL] = FakeResponse(content=feed)
    session = FakeSession(r)
    assert monitor.fetch_stormshield(cfg, now=NOW, session=session) == []
    assert not any("attacker" in url for url, _ in session.gets)
    assert "has no advisory number" in capsys.readouterr().out


def test_stormshield_sns_advisory(cfg):
    v = storm_vulns(cfg)["STORM-2099-011"]
    assert v.products == ["Stormshield Network Security"] and v.title == "XSS in the example portal"
    assert (v.score, v.severity) == (8.1, "HIGH")  # the CVSS base score, not the environmental "overall" score
    assert v.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert v.cves == ["CVE-2099-0801"] and v.description == "A flaw was found in a Stormshield product."
    assert v.advisory == ("STORM-2099-011", "https://advisories.stormshield.eu/2099-011/")
    for version, expected in [("4.3.44", "affected"), ("4.3.45", "not_affected"), ("4.8.19", "affected"),
                              ("4.8.20", "not_affected"), ("5.0.0", "affected"), ("5.1.4", "not_affected"),
                              ("4.7.3", "not_affected"), ("4.3.12.1", "affected")]:
        assert monitor.version_status(v, {"sns": version}) == expected, version
    assert monitor.advice(v, {}) == "SNS 5.1 → 5.1.4; SNS 5.0 → 5.0.10; SNS 4.8 → 4.8.20; SNS 4.3 → 4.3.45"
    assert monitor.advice(v, {"sns": "4.8.12"}, "fr") == \
        "Mettre à jour Stormshield Network Security 4.8.12 → **4.8.20** ou plus récent"


def test_stormshield_smc_advisory_and_product_not_impacted(cfg):
    v = storm_vulns(cfg)["STORM-2099-012"]
    assert v.products == ["Stormshield Management Center"]  # SNS is listed as not impacted
    assert (v.score, v.severity, v.cves) == (5.9, "MEDIUM", ["CVE-2099-0802", "CVE-2099-0803"])
    assert monitor.version_status(v, {"smc": "3.9.2"}) == "affected"
    assert monitor.version_status(v, {"smc": "3.9.3"}) == "not_affected"
    assert monitor.version_status(v, {"sns": "4.8.1"}) == "unknown"
    assert monitor.advice(v, {}) == "SMC 3.9 → 3.9.3"


@pytest.mark.parametrize("lines,expected", [
    (["SNS 5.1.0 to 5.1.3"], [("sns", {"start_incl": "5.1.0", "end_incl": "5.1.3"})]),
    (["<= 3.9.2"], [("smc", {"end_incl": "3.9.2"})]),
    (["SMC < 3.9.3"], [("smc", {"end_excl": "3.9.3"})]),
    (["SNS 4.3.12 and lower"], [("sns", {"end_incl": "4.3.12"})]),
    (["Versions before 3.8.1"], [("smc", {"end_excl": "3.8.1"})]),
    (["SNS 4.3.12"], [("sns", {"exact": "4.3.12"})]),
    (["All versions"], [("smc", {"all": True})]),
    (["SMC"], []),
    (["After further investigation, SNS versions are not impacted", "SNS 2.7.0 to 4.3.15"], None),
])
def test_parse_stormshield_versions(lines, expected):
    assert monitor.parse_stormshield_versions(lines, "smc") == expected


def test_stormshield_ranges_from_fixes_when_no_version_is_listed():
    page = storm_page("2099-015", [], "high", [], [storm_section("Stormshield Network Security", [],
                                                                 ["SNS 4.8.20 LTSB", "SNS 4.3.45"])])
    v = monitor.vuln_from_stormshield("STORM-2099-015", "t", "https://x.invalid", "2099-01-09", page)
    for version, expected in [("4.8.19", "affected"), ("4.8.20", "not_affected"), ("4.3.44", "affected"),
                              ("4.2.1", "affected"), ("5.0.1", "not_affected")]:
        assert monitor.version_status(v, {"sns": version}) == expected, version


def test_fetch_stormshield_page_unavailable_keeps_the_rss_text_and_no_severity(cfg, capsys):
    r = storm_routes()
    r[monitor.STORMSHIELD_ADVISORY_URL.format("2099-011")] = FakeResponse(404)
    v = {v.id: v for v in monitor.fetch_stormshield(cfg, now=NOW, session=FakeSession(r))}["STORM-2099-011"]
    assert v.severity == "UNKNOWN" and v.affected == [] and v.title == "XSS in the example portal"
    assert "using the RSS text" in capsys.readouterr().out


def test_fetch_stormshield_invalid_xml_and_full_feed_warning(cfg, capsys):
    session = FakeSession({monitor.STORMSHIELD_RSS_URL: FakeResponse(content=b"<rss><channel>")})
    with pytest.raises(monitor.SourceError, match="Stormshield RSS is not valid XML"):
        monitor.fetch_stormshield(cfg, now=NOW, session=session)
    feed = storm_rss([(f"A{i}", f"https://advisories.stormshield.eu/2099-1{i:02d}", "Fri, 09 Jan 2099 14:00:00 +0000")
                      for i in range(10)])
    r = {monitor.STORMSHIELD_RSS_URL: FakeResponse(content=feed),
         "https://advisories.stormshield.eu/": FakeResponse(content=STORM_SNS_PAGE.encode())}
    assert len(monitor.fetch_stormshield(cfg, now=NOW, session=FakeSession(r))) == 10
    assert "older ones of the window are not listed by Stormshield" in capsys.readouterr().out


def test_stormshield_names_owner_and_vendor():
    assert monitor.parse_installed_versions("SNS=4.8.12, Stormshield Management Center=3.9.2") == {
        "sns": "4.8.12", "smc": "3.9.2"}
    assert monitor.norm_product("Stormshield Network Security") == "sns"
    assert monitor.product_owner("SNS") == "stormshield" and monitor.product_owner("SMC") == "stormshield"
    assert monitor.product_owner("Stormshield Endpoint Security Evolution") == "stormshield"
    assert monitor.product_owner("SNMP") is None
    assert Config.from_env({"DRY_RUN": "true", "VENDORS": "Stormshield"}).vendors == ["stormshield"]


def test_run_stormshield(cfg):
    cfg.vendors, cfg.installed_versions = ["stormshield"], {"sns": "4.8.20", "smc": "3.9.1"}
    session = FakeSession(storm_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    alerts = [p["embeds"][0] for p in session.posts if "embeds" in p]
    assert len(alerts) == 1  # SNS 4.8.20 is fixed, SMC 3.9.1 is not
    alert = alerts[0]
    assert alert["title"] == "🟡 MEDIUM · Stormshield Management Center — Several vulnerabilities in ExampleDB"
    assert alert["author"]["name"] == "Stormshield Security Advisories · STORM-2099-012"
    assert alert["footer"]["text"] == "Stormshield Security Monitor"
    assert "[Stormshield advisory](https://advisories.stormshield.eu/2099-012/)" in alert["fields"][-1]["value"]
    assert "**3.9.3**" in alert["description"]


def test_collect_stormshield_falls_back_to_nvd(cfg):
    cfg.vendors = ["stormshield"]
    item = make_nvd_item(cve_id="CVE-2099-0820", desc="A flaw in Stormshield Network Security before 4.8.20.")
    item["cve"]["references"] = [{"url": "https://advisories.stormshield.eu/2099-020/"}]
    session = FakeSession({monitor.STORMSHIELD_RSS_URL: requests.ConnectionError("down"),
                           monitor.NVD_URL: FakeResponse(payload={"totalResults": 1, "vulnerabilities": [item]})})
    vulns = monitor.collect(cfg, now=NOW, session=session)
    assert [(v.id, v.vendor, v.source) for v in vulns] == [("CVE-2099-0820", "stormshield", "nvd")]
    assert vulns[0].advisory == ("STORM-2099-020", "https://advisories.stormshield.eu/2099-020/")
    assert session.gets[-1][1]["keywordSearch"] == "stormshield"


def test_fetch_kev_stormshield():
    feed = kev_feed(("CVE-2099-0830", "Stormshield", "2099-01-09"), ("CVE-2099-0001", "Fortinet", "2099-01-09"))
    kev = monitor.fetch_kev(session=FakeSession({monitor.KEV_URL: FakeResponse(payload=feed)}), vendors=["stormshield"])
    assert list(kev) == ["CVE-2099-0830"] and kev["CVE-2099-0830"]["vendor"] == "stormshield"


def test_stormshield_parsers_mini_fuzz():
    import random
    rng = random.Random(2099)
    pieces = ["<table>", "</table>", "<tr>", "</tr>", "<td>", "</td>", "<li>", "</li>", "<article>", "</article>",
              '<h2 class="product">', "</h2>", "Impacted version", ">Solution<", "Impacted products", "SNS ",
              "5.1.0", " to ", "&lt;=", "<=", "not impacted", "CVSS Base score: ", "99.9", "CVE-2099-0001",
              "9" * 40, ".", "-", "\x00", "é", "<", ">", "severity", "class=\"severity high\">high"]
    for _ in range(400):
        page = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 80)))
        assert isinstance(monitor.stormshield_not_affected(page), bool)
        v = monitor.vuln_from_stormshield("STORM-2099-099", page[:30], "https://x.invalid", "2099-01-09", page)
        assert 0.0 <= v.score <= 10.0
        for _product, rng_ in v.affected:
            assert isinstance(monitor.in_range("4.8.12", rng_), bool)
        assert isinstance(monitor.advice(v, {"sns": "4.8.12"}), str)


@pytest.mark.parametrize("page", [
    "<article>" + "<h2 class=\"product\">SNS</h2>" * 50_000 + "</article>",
    "<article>" + "Impacted version</tr><tr><td><li>SNS 1.0 to 2.0</li>" * 20_000,
    "<" * 300_000, "CVSS Base score: 9.8 " * 30_000,
])
def test_stormshield_page_parsing_stays_fast_on_a_malformed_page(page):
    started = time.perf_counter()
    monitor.stormshield_not_affected(page)
    monitor.vuln_from_stormshield("STORM-2099-098", "x", "https://x.invalid", "2099-01-09", page)
    assert time.perf_counter() - started < 3.0


def test_stormshield_reads_an_unescaped_less_than_sign():
    # The site writes '<p><= 3.9.2</p>' without escaping '<'.
    page = storm_page("2099-016", [], "high", [], [storm_section("Stormshield Management Center", ["<= 3.9.2"],
                                                                 ["The 3.9.3 update will fix this vulnerability."])])
    v = monitor.vuln_from_stormshield("STORM-2099-016", "t", "https://x.invalid", "2099-01-09", page)
    assert v.affected == [("smc", {"end_incl": "3.9.2"})]


# ── Cisco ────────────────────────────────────────────────────────────────────────────────────────
def cisco_rss(items):
    body = "".join(
        f"""<item><title>{title}</title>
        <link>https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/{adv}?vs_f=Cisco</link>
        <description>&lt;p&gt;{desc}&lt;/p&gt;&lt;p&gt;This advisory is available at the following link: x&lt;/p&gt;
        &amp;lt;br/&amp;gt;Security Impact Rating:  {rating}
        &amp;lt;br/&amp;gt;CVE: {cve}</description><pubDate>{date}</pubDate><pubVersion>1.0</pubVersion></item>"""
        for adv, title, desc, rating, cve, date in items)
    return (f'<?xml version="1.0" encoding="utf-8" ?><rss version="2.0"><channel><title>C</title>{body}'
            "</channel></rss>").encode()


VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def cisco_csaf(released, families, score=9.8, fixed_note="", cve="CVE-2099-0901"):
    """A Cisco CSAF 2.0 file (fictitious): families = {family: [releases]}; releases are installed on a platform."""
    branches, rels, affected, n = [], [], [], 0
    for family, releases in families.items():
        sub = []
        for rel in releases:
            n += 1
            sub.append({"category": "product_version", "name": rel.rsplit(".", 1)[0], "branches": [
                {"category": "service_pack", "name": rel, "product": {"name": rel, "product_id": f"CSAFPID-{n}"}}]})
            rels.append({"category": "installed_on", "product_reference": f"CSAFPID-{n}",
                         "relates_to_product_reference": "CSAFPID-9000",
                         "full_product_name": {"name": f"{family} {rel} on box", "product_id": f"CSAFPID-{n}:9000"}})
            affected.append(f"CSAFPID-{n}:9000")
        if not releases:
            n += 1
            branches.append({"category": "product_family", "name": family,
                             "product": {"name": family, "product_id": f"CSAFPID-{n}"}})
            affected.append(f"CSAFPID-{n}")
        else:
            branches.append({"category": "product_family", "name": family, "branches": sub})
    branches.append({"category": "product_name", "name": "Cisco Example Appliance",
                     "product": {"name": "Cisco Example Appliance", "product_id": "CSAFPID-9000"}})
    notes = [{"category": "summary", "title": "Summary", "text": "A vulnerability in the example feature could allow "
              "an unauthenticated, remote attacker to execute arbitrary code."}]
    if fixed_note:
        notes.append({"category": "general", "title": "Fixed Software", "text": fixed_note})
    return {"document": {"title": "x", "tracking": {"initial_release_date": f"{released}T16:00:00+00:00"},
                         "notes": notes},
            "product_tree": {"branches": [{"category": "vendor", "name": "Cisco", "branches": branches}],
                             "relationships": rels},
            "vulnerabilities": [{"cve": cve, "product_status": {"known_affected": affected},
                                 "scores": [{"cvss_v3": {"baseScore": score, "baseSeverity": "CRITICAL",
                                                         "vectorString": VECTOR}, "products": affected}],
                                 "remediations": [{"category": "vendor_fix", "product_ids": affected,
                                                   "details": "Cisco has released software updates."}]}]}


CISCO_ASA_CSAF = cisco_csaf("2099-01-09", {
    "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software": ["9.18.4", "9.18.4.5", "9.20.2"],
    "Cisco Secure Firewall Threat Defense (FTD) Software": ["7.4.1", "7.4.1.1"]})
CISCO_ISE_CSAF = cisco_csaf("2099-01-08", {"Cisco Identity Services Engine Software": [
    "3.2.0 p4", "3.3 Patch 5", "3.3.0", "3.4.0"]}, score=6.5, fixed_note=(
    "Cisco considers any workarounds to be temporary.\r\n      Fixed Releases\r\nThe left column lists releases.\r\n"
    "        Cisco ISE and ISE-PIC Release  First Fixed Release          3.2 and earlier  Migrate to fixed release."
    "      3.3  3.3 Patch 12      3.4  3.4 Patch 7      3.5(<sup>1</sup>)  3.5 Patch 4\r\n1. A footnote."))
CISCO_IOS_CSAF = cisco_csaf("2099-01-07", {"IOS": ["15.2(4)M3", "12.2(55)SE12"], "Cisco IOS XE Software": ["17.9.4a"],
                                           "Cisco Meraki MX Firmware": []}, score=4.3)
CISCO_OLD_UPDATED_CSAF = cisco_csaf("2098-05-07", {"IOS": ["15.2(4)M3"]})
CISCO_RSS = cisco_rss([
    ("cisco-sa-asaftd-example-AbC12345", "Cisco Secure Firewall ASA and FTD Software Example Vulnerability",
     "A vulnerability in the VPN web server.", "Critical", "CVE-2099-0901", "2099-01-09 16:00:00.0"),
    ("cisco-sa-ise-example-DeF67890", "Cisco Identity Services Engine Example Vulnerability",
     "A vulnerability in ISE.", "Medium", "CVE-2099-0901", "2099-01-08 16:00:00.0"),
    ("cisco-sa-ios-example-GhI12345", "Cisco IOS and IOS XE Software Example Vulnerability",
     "A vulnerability in IOS.", "Medium", "CVE-2099-0901", "2099-01-07 16:00:00.0"),
    ("cisco-sa-snmp-old-JkL12345", "Cisco IOS Software Old Vulnerability (updated)",
     "An old vulnerability.", "High", "CVE-2098-0001", "2099-01-09 10:00:00.0"),
    ("cisco-sa-notice-MnO12345", "Cisco Advance Notification for Publication of January 14, 2099",
     "Notice.", "Informational", "", "2099-01-09 11:00:00.0"),
    ("cisco-sa-nocsaf-PqR12345", "Cisco Example Product Vulnerability", "A flaw in a product.", "High",
     "CVE-2099-0902", "2099-01-09 12:00:00.0"),
    ("cisco-sa-ancient-StU12345", "Old advisory", "Old.", "High", "CVE-2098-0002", "2098-12-01 16:00:00.0"),
])


def cisco_routes(**kwargs):
    r = routes(rss_content=rss([]), **kwargs)
    r[monitor.CISCO_RSS_URL] = FakeResponse(content=CISCO_RSS)
    for adv, doc in (("cisco-sa-asaftd-example-AbC12345", CISCO_ASA_CSAF),
                     ("cisco-sa-ise-example-DeF67890", CISCO_ISE_CSAF),
                     ("cisco-sa-ios-example-GhI12345", CISCO_IOS_CSAF),
                     ("cisco-sa-snmp-old-JkL12345", CISCO_OLD_UPDATED_CSAF)):
        r[monitor.CISCO_CSAF_URL.format(adv)] = FakeResponse(payload=doc)
    r[monitor.CISCO_CSAF_URL.format("cisco-sa-nocsaf-PqR12345")] = FakeResponse(404)
    return r


def cisco_vulns(cfg, session=None):
    cfg.vendors = ["cisco"]
    return {v.id: v for v in monitor.fetch_cisco(cfg, now=NOW, session=session or FakeSession(cisco_routes()))}


def test_fetch_cisco_window_skips_and_addresses(cfg, capsys):
    session = FakeSession(cisco_routes())
    vulns = cisco_vulns(cfg, session)
    assert list(vulns) == ["cisco-sa-asaftd-example-AbC12345", "cisco-sa-ise-example-DeF67890",
                           "cisco-sa-ios-example-GhI12345", "cisco-sa-nocsaf-PqR12345"]
    out = capsys.readouterr().out
    assert "[SKIP] cisco-sa-snmp-old-JkL12345: update of an advisory first published on 2098-05-07" in out
    assert "[SKIP] cisco-sa-notice-MnO12345: informational" in out
    fetched = [url for url, _ in session.gets]
    assert all(u == monitor.CISCO_RSS_URL or u.startswith(
        "https://sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory/cisco-sa-") for u in fetched)
    assert not any("ancient" in u or "notice" in u for u in fetched)


def test_cisco_asa_advisory_fields_and_exact_releases(cfg):
    v = cisco_vulns(cfg)["cisco-sa-asaftd-example-AbC12345"]
    assert v.products == ["Cisco ASA", "Cisco FTD"]  # short names of the CSAF families
    assert (v.score, v.severity, v.published) == (9.8, "CRITICAL", "2099-01-09")
    assert v.cves == ["CVE-2099-0901"] and v.description.startswith("A vulnerability in the example feature")
    assert v.advisory == ("cisco-sa-asaftd-example-AbC12345",
                          "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/"
                          "cisco-sa-asaftd-example-AbC12345")
    for product, version, expected in [("asa", "9.18.4.5", "affected"), ("asa", "9.18.4.6", "not_affected"),
                                       ("asa", "9.20.2", "affected"), ("ftd", "7.4.1.1", "affected"),
                                       ("ftd", "7.4.2", "not_affected"), ("ise", "3.3.0", "unknown")]:
        assert monitor.version_status(v, {product: version}) == expected, (product, version)
    assert monitor.advice(v, {}) == "Read the advisory for fixes and workarounds"


def test_cisco_ise_fixed_release_table_and_patch_spelling(cfg):
    v = cisco_vulns(cfg)["cisco-sa-ise-example-DeF67890"]
    assert [(f["branch"], f["fixed"]) for f in v.fixes] == [("3.3", "3.3 Patch 12"), ("3.4", "3.4 Patch 7"),
                                                             ("3.5", "3.5 Patch 4")]
    installed = monitor.parse_installed_versions("ISE=3.3.0 Patch 5")
    assert installed == {"ise": "3.3.0 patch 5"}
    assert monitor.version_status(v, installed) == "affected"  # listed by Cisco as '3.3 Patch 5'
    assert monitor.advice(v, installed, "fr") == \
        "Mettre à jour Cisco ISE 3.3.0 patch 5 → **3.3 Patch 12** ou plus récent"
    assert monitor.version_status(v, {"ise": "3.3 patch 12"}) == "not_affected"
    assert "No fix listed for your branch" in monitor.advice(v, {"ise": "3.2.0 p4"})


@pytest.mark.parametrize("text,expected", [
    ("Cisco Expressway Series Release  First Fixed Release   X14 and earlier  Migrate to a fixed release.   "
     "X15.5.3 and earlier  X15.5.20", [("Cisco Expressway Series", "", "X15.5.20")]),
    ("Cisco IOS XR Release  First Fixed Release   7.9  7.9.2 and SMU asr9k-x64-7.9.2.CSCwn39554   7.10  Not affected",
     [("Cisco IOS XR", "7.9", "7.9.2")]),
    ("No table here.", []), ("", []),
])
def test_parse_cisco_fixed_releases(text, expected):
    assert monitor.parse_cisco_fixed_releases(text) == expected


def test_cisco_ios_releases_and_family_without_versions(cfg):
    v = cisco_vulns(cfg)["cisco-sa-ios-example-GhI12345"]
    assert v.products == ["Cisco IOS", "Cisco IOS XE", "Cisco Meraki MX Firmware"]
    installed = monitor.parse_installed_versions("IOS=15.2(4)M3, IOS XE=17.9.4a, Meraki MX=18.211.2")
    assert installed == {"ios": "15.2(4)m3", "iosxe": "17.9.4a", "merakimx": "18.211.2"}
    assert monitor.version_status(v, {"ios": "15.2(4)M3"}) == "affected"
    assert monitor.version_status(v, {"ios": "15.2(4)M11"}) == "not_affected"
    assert monitor.version_status(v, {"iosxe": "17.9.4a"}) == "affected"
    assert monitor.version_status(v, {"iosxe": "17.9.4"}) == "not_affected"  # 17.9.4a is another release
    assert monitor.version_status(v, {"ciscomerakimxfirmware": "18.211.2"}) == "affected"  # every release


def test_fetch_cisco_without_csaf_keeps_the_rss_rating(cfg, capsys):
    v = cisco_vulns(cfg)["cisco-sa-nocsaf-PqR12345"]
    assert (v.severity, v.score, v.cves, v.affected) == ("HIGH", 0.0, ["CVE-2099-0902"], [])
    assert v.description == "A flaw in a product." and v.published == "2099-01-09"
    assert "using the RSS text" in capsys.readouterr().out


def test_cisco_installed_versions_names_and_owner():
    assert monitor.parse_installed_versions("IOS=12.2(55)SE12, Expressway=X15.5.3, ASA=9.18.4.5, NX-OS=10.3(4a)") == {
        "ios": "12.2(55)se12", "expressway": "x15.5.3", "asa": "9.18.4.5", "nxos": "10.3(4a)"}
    for bad in ("IOS=15.2(4", "ISE=3.3 Update 5", "IOS XE=17.9.4-beta"):
        with pytest.raises(ConfigError):
            monitor.parse_installed_versions(bad)
    for name, key in (("Cisco IOS XE Software", "iosxe"),
                      ("Cisco Secure Firewall Threat Defense (FTD) Software", "ftd"),
                      ("AnyConnect", "secureclient"), ("Cisco Identity Services Engine", "ise")):
        assert monitor.norm_product(name) == key
    assert monitor.product_owner("IOS XE") == "cisco" and monitor.product_owner("Meraki MX") == "cisco"
    assert monitor.product_owner("Cisco Catalyst SD-WAN Manager") == "cisco" and monitor.product_owner("BIOS") is None
    assert monitor.cisco_literal("3.3.0 Patch 5") == monitor.cisco_literal("3.3 p5") == "3.3p5"


def test_cisco_openvuln_credentials_are_checked():
    with pytest.raises(ConfigError, match="CISCO_CLIENT_ID and CISCO_CLIENT_SECRET"):
        Config.from_env({"DRY_RUN": "true", "CISCO_CLIENT_ID": "id-only"})
    cfg = Config.from_env({"DRY_RUN": "true", "VENDORS": "cisco", "CISCO_CLIENT_ID": "example-id",
                           "CISCO_CLIENT_SECRET": "example-secret"})
    summary = monitor.describe_config(cfg)
    assert "Cisco openVuln API: set" in summary and "example-secret" not in summary and "example-id" not in summary


def test_cisco_openvuln_adds_first_fixed_releases(cfg):
    cfg.cisco_client_id, cfg.cisco_client_secret = "example-id", "example-secret"
    cfg.installed_versions = {"asa": "9.18.4.5", "ise": "3.3.0"}
    r = cisco_routes()
    r["https://apix.cisco.com/security/advisories/v2/OSType/asa"] = FakeResponse(payload={"advisories": [
        {"advisoryId": "cisco-sa-asaftd-example-AbC12345", "firstFixed": ["9.18.4.47", "9.20.3"]},
        {"advisoryId": "cisco-sa-other-advisory", "firstFixed": ["9.18.9"]}]})
    session = FakeSession(r, post_responses=[FakeResponse(payload={"access_token": "example-token"})])
    v = cisco_vulns(cfg, session)["cisco-sa-asaftd-example-AbC12345"]
    assert [(f["product"], f["fixed"]) for f in v.fixes] == [("asa", "9.18.4.47"), ("asa", "9.20.3")]
    assert monitor.advice(v, {"asa": "9.18.4.5"}) == (
        "Upgrade Cisco ASA 9.18.4.5 → **9.18.4.47** or later")
    token = session.posts[0]
    assert token["url"] == monitor.CISCO_TOKEN_URL and token["data"]["grant_type"] == "client_credentials"
    query = [(u, p) for u, p in session.gets if "apix" in u]
    assert query == [("https://apix.cisco.com/security/advisories/v2/OSType/asa", {"version": "9.18.4.5"})]
    assert "example-secret" not in json.dumps(session.gets)  # the secret is never put in an address


def test_cisco_openvuln_failures_never_stop_the_alerts(cfg, capsys):
    cfg.cisco_client_id, cfg.cisco_client_secret = "example-id", "example-secret"
    cfg.installed_versions = {"asa": "9.18.4.5"}
    session = FakeSession(cisco_routes(), post_responses=[FakeResponse(401)])
    assert len(cisco_vulns(cfg, session)) == 4
    out = capsys.readouterr().out
    assert "Cisco openVuln: no access token (SourceError: HTTP 401)" in out and "example-secret" not in out
    r = cisco_routes()
    r["https://apix.cisco.com/"] = FakeResponse(404)
    session = FakeSession(r, post_responses=[FakeResponse(payload={"access_token": "t"})])
    assert len(cisco_vulns(cfg, session)) == 4
    assert "(no advisory for this release)" in capsys.readouterr().out


def test_run_cisco_default_products_and_versions(cfg):
    cfg.vendors = ["cisco"]
    cfg.installed_versions = {"asa": "9.18.4.6", "ise": "3.3.0 patch 5"}
    session = FakeSession(cisco_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    titles = embeds(session)
    # ASA 9.18.4.6 is not in the exact list of affected releases: skipped. ISE 3.3 Patch 5 is in it.
    assert not any("asaftd" in t for t in titles) and any("cisco-sa-ise-example" in t for t in titles)
    alert = next(p["embeds"][0] for p in session.posts if "embeds" in p and "ise-example" in json.dumps(p))
    assert alert["author"]["name"] == "Cisco PSIRT · cisco-sa-ise-example-DeF67890"
    assert alert["footer"]["text"] == "Cisco Security Monitor"
    assert "[Cisco advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/" \
           "cisco-sa-ise-example-DeF67890)" in alert["fields"][-1]["value"]


def test_fetch_cisco_errors_and_dates(cfg):
    session = FakeSession({monitor.CISCO_RSS_URL: FakeResponse(content=b"<rss><channel>")})
    with pytest.raises(monitor.SourceError, match="Cisco RSS is not valid XML"):
        monitor.fetch_cisco(cfg, now=NOW, session=session)
    assert monitor._cisco_date("2099-01-09 16:00:00.0") == datetime(2099, 1, 9, 16, 0, tzinfo=timezone.utc)
    assert monitor._cisco_date("Fri, 09 Jan 2099 16:00:00 +0000") == datetime(2099, 1, 9, 16, 0, tzinfo=timezone.utc)
    assert monitor._cisco_date("not a date") is None


def test_collect_cisco_falls_back_to_nvd(cfg):
    cfg.vendors = ["cisco"]
    item = make_nvd_item(cve_id="CVE-2099-0920", desc="A vulnerability in Cisco IOS XE Software.")
    item["cve"]["references"] = [{"url": "https://sec.cloudapps.cisco.com/security/center/content/"
                                         "CiscoSecurityAdvisory/cisco-sa-example-XyZ12345"}]
    session = FakeSession({monitor.CISCO_RSS_URL: requests.ConnectionError("down"),
                           monitor.NVD_URL: FakeResponse(payload={"totalResults": 1, "vulnerabilities": [item]})})
    vulns = monitor.collect(cfg, now=NOW, session=session)
    assert [(v.id, v.vendor, v.source) for v in vulns] == [("CVE-2099-0920", "cisco", "nvd")]
    assert vulns[0].advisory == ("cisco-sa-example-XyZ12345", "https://sec.cloudapps.cisco.com/security/center/"
                                                              "content/CiscoSecurityAdvisory/cisco-sa-example-XyZ12345")
    assert session.gets[-1][1]["keywordSearch"] == "cisco"


def test_fetch_kev_cisco():
    feed = kev_feed(("CVE-2099-0930", "Cisco", "2099-01-09"), ("CVE-2099-0001", "Fortinet", "2099-01-09"))
    kev = monitor.fetch_kev(session=FakeSession({monitor.KEV_URL: FakeResponse(payload=feed)}), vendors=["cisco"])
    assert list(kev) == ["CVE-2099-0930"] and kev["CVE-2099-0930"]["vendor"] == "cisco"


def test_cisco_parsers_mini_fuzz():
    import random
    rng = random.Random(2099)
    words = ["First Fixed Release", "  ", "3.3", "Patch", " 12", "Migrate", "X15.5.3", "and earlier", "(<sup>1</sup>)",
             "15.2(4)M3", "\r\n", "9" * 40, ".", "(", ")", "é", "\x00"]
    for _ in range(300):
        text = "".join(rng.choice(words) for _ in range(rng.randint(0, 40)))
        for _label, _branch, fixed in monitor.parse_cisco_fixed_releases(text):
            assert isinstance(fixed, str) and len(fixed) <= 60
        doc = rng.choice([CISCO_ISE_CSAF, CISCO_IOS_CSAF, {}, {"document": "x"}, {"vulnerabilities": [None, 3]},
                          {"product_tree": {"branches": [{"category": "product_family", "name": text}]}}])
        doc = json.loads(json.dumps(doc))
        if doc.get("document") and isinstance(doc["document"], dict):
            doc["document"]["notes"].append({"title": "Fixed Software", "text": text})
        v = monitor.vuln_from_cisco("cisco-sa-x", text[:50], text, rng.choice(["High", "", "x"]), "2099-01-09", doc)
        assert 0.0 <= v.score <= 10.0
        for _product, rng_ in v.affected:
            assert isinstance(monitor.in_range("15.2(4)M3", rng_), bool)
        assert isinstance(monitor.advice(v, {"ise": "3.3.0 p5"}), str)


# ── Configurator ────────────────────────────────────────────────────────────────────────────────
def test_configurator_products_belong_to_their_vendor():
    """Each product offered by the configurator must be read by the bot as a product of its own vendor:
    otherwise a narrowed WATCHED_PRODUCTS list would apply it to every vendor."""
    path = os.path.join(os.path.dirname(__file__), "..", "docs", "configurator.html")
    page = open(path, encoding="utf-8").read()
    entries = re.findall(r'\{ key: "(\w+)".*?products: \[(.*?)\]', page, re.DOTALL)
    assert [key for key, _ in entries] == list(monitor.VENDORS_REGISTRY)
    for key, names in entries:
        for name in re.findall(r'"([^"]+)"', names):
            assert monitor.product_owner(name) == key, (key, name)


# ── Cohesity (with NetBackup) ─────────────────────────────────────────────────────────────────────
def coh_atom(entries):
    body = "".join(f"<entry><id>tag:github.com,2008:Grit::Commit/{i}</id><updated>{date}</updated>"
                   f"<title>{title}</title></entry>" for i, (title, date) in enumerate(entries))
    return f'<?xml version="1.0" encoding="UTF-8"?><feed xmlns="http://www.w3.org/2005/Atom">{body}</feed>'.encode()


COH_NEW = """# Security Advisory for NetBackup

## Revision History

2099-01-09: Initial version

## Summary

This advisory addresses security vulnerabilities affecting NetBackup. The most severe issue is rated High severity.

## Issues

### Issue 1: Example Injection in the Administration Console
An unauthenticated attacker could inject content.

- CVE ID: [CVE-2099-1001](https://nvd.nist.gov/vuln/detail/cve-2099-1001)
- CVSS v3.1 Base Score: 6.1 (Medium) — CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N
- CVSS v4.0 Base Score: 7.3 (High) — CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N

#### Affected Versions

- NetBackup: Versions before 11.1
- NetBackup Flex Appliance: All versions running NetBackup before 11.1
- NetBackup 10.x: Not affected

#### Remediation

- NetBackup: Upgrade to version 11.1 or later
- NetBackup Flex Appliance: Upgrade NetBackup to 11.1 or later

### Issue 2: Example Disclosure in Logs
- CVE ID: CVE-2099-1002
- CVSS v3.1 Base Score: 4.3 (Medium) — CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N

#### Affected Versions

- NetBackup: 10.5 to 10.5.0.1

#### Remediation

- NetBackup: Upgrade to 10.5.0.2 or 11.1

## Acknowledgements

Cohesity would like to thank a researcher.
"""

COH_OLD = """January 17, 2099       FN199

## Example agents rely on static TLS certificates  [CVE-2099-1003]

### Problem Description

Example agents rely on static TLS certificates prior to 6.8.1_u5 or 7.1.

### Impact

CVSS Base Score : 6.0 (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:L/A:L)

### Resolution

To remediate the vulnerability, Cohesity recommends upgrading the Cohesity DataPlatform to 6.8.1_u5, 7.1 or above.

#### Affected Product Code Base
Cohesity DataPlatform - 6.6.0d all versions, 6.8.1_u4 and below, 7.0.1 and below

#### Attack Type
Remote
"""

COH_ATOM = coh_atom([
    ("Update COH-2099-0001.md", "2099-01-09T18:04:16Z"),
    ("Create COH-2099-0002.md", "2099-01-09T10:00:00Z"),
    ("Create CVE-2099-1003.md", "2099-01-08T10:00:00Z"),
    ("Added Cohesity Cloud Services", "2099-01-08T09:00:00Z"),
    ("Create COH-2099-0001.md", "2098-12-01T10:00:00Z"),
    ("Create COH-2099-0003.md", "not a date"),
])


def coh_routes(**kwargs):
    r = routes(rss_content=rss([]), **kwargs)
    r[monitor.COHESITY_COMMITS_URL] = FakeResponse(content=COH_ATOM)
    r[monitor.COHESITY_RAW_URL.format("COH-2099-0002")] = FakeResponse(content=COH_NEW.encode())
    r[monitor.COHESITY_RAW_URL.format("CVE-2099-1003")] = FakeResponse(content=COH_OLD.encode())
    return r


def coh_vulns(cfg, session=None):
    cfg.vendors = ["cohesity"]
    return {v.id: v for v in monitor.fetch_cohesity(cfg, now=NOW, session=session or FakeSession(coh_routes()))}


def test_fetch_cohesity_reads_new_advisory_files_only(cfg, capsys):
    session = FakeSession(coh_routes())
    vulns = coh_vulns(cfg, session)
    assert list(vulns) == ["COH-2099-0002", "CVE-2099-1003"]
    out = capsys.readouterr().out
    assert out.count("COH-2099-0001 was updated") == 1
    assert "'Added Cohesity Cloud Services' names no advisory file" in out
    assert "has no valid date" in out
    assert [u for u, _ in session.gets] == [monitor.COHESITY_COMMITS_URL, monitor.COHESITY_RAW_URL.format(
        "COH-2099-0002"), monitor.COHESITY_RAW_URL.format("CVE-2099-1003")]


def test_cohesity_current_layout(cfg):
    v = coh_vulns(cfg)["COH-2099-0002"]
    assert v.title == "Example Injection in the Administration Console · Example Disclosure in Logs"
    assert v.products == ["NetBackup", "NetBackup Flex Appliance"]
    assert (v.score, v.severity) == (7.3, "HIGH")  # the CVSS 4.0 score of the most severe issue
    assert v.cvss_vector.startswith("CVSS:4.0/") and v.cves == ["CVE-2099-1001", "CVE-2099-1002"]
    assert v.published == "2099-01-09" and v.description.startswith("This advisory addresses")
    assert v.advisory == ("COH-2099-0002", "https://github.com/cohesity/SecAdvisory/blob/master/COH-2099-0002.md")
    for version, expected in [("11.0.0.1", "affected"), ("11.1", "not_affected"), ("10.5.0.1", "affected"),
                              ("12.0", "not_affected")]:
        assert monitor.version_status(v, {"netbackup": version}) == expected, version
    assert monitor.advice(v, {"netbackup": "10.5.0.1"}) == "Upgrade NetBackup 10.5.0.1 → **10.5.0.2** or later"
    assert monitor.advice(v, {}) == ("NetBackup 11.1 → 11.1; NetBackup Flex Appliance 11.1 → 11.1; "
                                     "NetBackup 10.5 → 10.5.0.2")


def test_cohesity_older_layout(cfg):
    v = coh_vulns(cfg)["CVE-2099-1003"]
    assert v.title == "Example agents rely on static TLS certificates" and v.cves == ["CVE-2099-1003"]
    assert v.products == ["Cohesity DataPlatform"] and (v.score, v.severity) == (6.0, "MEDIUM")
    for version, expected in [("6.6.0d", "affected"), ("6.8.1_u4", "affected"), ("6.8.1_u5", "not_affected"),
                              ("7.0.1", "affected"), ("7.1", "not_affected")]:
        assert monitor.version_status(v, {"cohesitydataplatform": version}) == expected, version
    assert monitor.parse_installed_versions("DataProtect=6.8.1_u4") == {"cohesitydataplatform": "6.8.1_u4"}
    assert [(f["branch"], f["fixed"]) for f in v.fixes] == [("6.8", "6.8.1_u5"), ("7.1", "7.1")]


@pytest.mark.parametrize("text,expected", [
    ("Versions before 11.1", [{"end_excl": "11.1"}]),
    ("versions prior to 6.4", [{"end_excl": "6.4"}]),
    ("6.8.1_u4 and below, 7.0.1 and below", [{"end_incl": "6.8.1_u4"}, {"start_incl": "6.9", "end_incl": "7.0.1"}]),
    ("versions 6.5.1b to 6.5.1d-hotfix10, 6.6.0a to 6.6.0b-hotfix1",
     [{"start_incl": "6.5.1b", "end_incl": "6.5.1d-hotfix10"}, {"start_incl": "6.6.0a", "end_incl": "6.6.0b-hotfix1"}]),
    ("versions 5.x, 6.x prior to 6.1.1c", [{"prefix": "5"}, {"start_incl": "6", "end_excl": "6.1.1c"}]),
    ("6.6.0d all versions", [{"prefix": "6.6.0d"}]), ("All versions", [{"all": True}]), ("", []),
])
def test_parse_cohesity_ranges(text, expected):
    assert monitor.parse_cohesity_ranges(text) == expected


@pytest.mark.parametrize("older,newer", [("6.1.1", "6.1.1b"), ("6.1.1b", "6.1.1c"), ("6.5.1d", "6.5.1d-hotfix10"),
                                         ("6.5.1d-hotfix10", "6.5.1e"), ("6.8.1_u4", "6.8.1_u5")])
def test_versions_with_a_final_letter_sort_after_the_bare_release(older, newer):
    assert monitor._cmp(monitor._vtuple(older), monitor._vtuple(newer)) < 0


def test_cohesity_names_owner_and_vendor():
    assert monitor.norm_product("Veritas NetBackup") == "netbackup" and monitor.norm_product("DataProtect") == \
        "cohesitydataplatform"
    assert monitor.product_owner("NetBackup") == "cohesity" and monitor.product_owner("Cohesity Helios") == "cohesity"
    assert monitor.product_owner("Backup Exec") is None  # sold to Arctera, not Cohesity
    assert Config.from_env({"DRY_RUN": "true", "VENDORS": "cohesity"}).vendors == ["cohesity"]


def test_fetch_cohesity_errors(cfg, capsys):
    session = FakeSession({monitor.COHESITY_COMMITS_URL: FakeResponse(content=b"<feed>")})
    with pytest.raises(monitor.SourceError, match="Cohesity advisories feed is not valid XML"):
        monitor.fetch_cohesity(cfg, now=NOW, session=session)
    r = coh_routes()
    r[monitor.COHESITY_RAW_URL.format("COH-2099-0002")] = FakeResponse(404)
    assert list(coh_vulns(cfg, FakeSession(r))) == ["CVE-2099-1003"]
    assert "retried on the next run" in capsys.readouterr().out
    atom = coh_atom([(f"Create COH-2099-01{i:02d}.md", "2099-01-09T10:00:00Z") for i in range(3)])
    r = {monitor.COHESITY_COMMITS_URL: FakeResponse(content=atom),
         "https://raw.githubusercontent.com/": FakeResponse(content=COH_NEW.encode())}
    assert len(coh_vulns(cfg, FakeSession(r))) == 3
    assert "latest commits all fall in the look-back window" in capsys.readouterr().out


def test_run_cohesity(cfg):
    cfg.vendors, cfg.installed_versions = ["cohesity"], {"netbackup": "11.1"}
    session = FakeSession(coh_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    alerts = [p["embeds"][0] for p in session.posts if "embeds" in p]
    assert len(alerts) == 1 and alerts[0]["author"]["name"] == "Cohesity Security Advisories · CVE-2099-1003"
    assert alerts[0]["footer"]["text"] == "Cohesity Security Monitor"


def test_collect_cohesity_falls_back_to_nvd_with_both_keywords(cfg):
    cfg.vendors = ["cohesity"]
    item = make_nvd_item(cve_id="CVE-2099-1020", desc="A flaw in Cohesity NetBackup before 11.1.")
    item["cve"]["references"] = [{"url": "https://github.com/cohesity/SecAdvisory/blob/master/COH-2099-0020.md"}]
    session = FakeSession({monitor.COHESITY_COMMITS_URL: requests.ConnectionError("down"),
                           monitor.NVD_URL: FakeResponse(payload={"totalResults": 1, "vulnerabilities": [item]})})
    vulns = monitor.collect(cfg, now=NOW, session=session)
    # Found by both keyword searches, kept once.
    assert [(v.id, v.vendor, v.source) for v in vulns] == [("CVE-2099-1020", "cohesity", "nvd")]
    assert vulns[0].advisory == ("COH-2099-0020", "https://github.com/cohesity/SecAdvisory/blob/master/COH-2099-0020.md")
    assert [p["keywordSearch"] for u, p in session.gets if u == monitor.NVD_URL] == ["cohesity", "netbackup"]


def test_fetch_kev_cohesity_and_former_veritas_name():
    feed = kev_feed(("CVE-2099-1030", "Veritas", "2099-01-09"), ("CVE-2099-1031", "Cohesity", "2099-01-09"),
                    ("CVE-2099-0001", "Fortinet", "2099-01-09"))
    kev = monitor.fetch_kev(session=FakeSession({monitor.KEV_URL: FakeResponse(payload=feed)}), vendors=["cohesity"])
    assert sorted(kev) == ["CVE-2099-1030", "CVE-2099-1031"] and {k["vendor"] for k in kev.values()} == {"cohesity"}


def test_cohesity_parsers_mini_fuzz():
    import random
    rng = random.Random(2099)
    pieces = ["# ", "## ", "### ", "#### ", "\n", "- ", "Issue 1: ", "Affected Versions", "Remediation", "Summary",
              "NetBackup: ", "before ", "11.1", " and below", " to ", "6.x", "all versions", "Upgrade to ",
              "CVSS v4.0 Base Score: ", "99.9", "CVE-2099-0001", "9" * 40, ".", "_u", "-hotfix", "é", "\x00", "[", "]"]
    for _ in range(300):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 80)))
        v = monitor.vuln_from_cohesity("COH-2099-9999", text, "2099-01-09")
        assert 0.0 <= v.score <= 10.0
        for _product, rng_ in v.affected:
            assert isinstance(monitor.in_range("11.0.0.1", rng_), bool)
        assert isinstance(monitor.advice(v, {"netbackup": "11.0"}), str)


# ── QNAP ─────────────────────────────────────────────────────────────────────────────────────────
def qnap_item(adv_id, title, published, severity="Critical", status="Resolved", cves="CVE-2099-1101",
              summary="A vulnerability has been reported to affect several QNAP operating system versions."):
    return {"title": title, "bulletin_id": adv_id, "status": status, "severity": severity, "severity_number": "1",
            "publication_date": published, "last_update_date": published, "cve_list": cves, "summary": summary,
            "summary_link": f"/go/security-advisory/{adv_id.lower()}", "affected": "Certain QNAP NAS"}


def qnap_page(header, rows):
    cells = "".join("<tr>" + "".join(f"<td><p>{c}</p></td>" for c in row) + "</tr>" for row in rows)
    head = "".join(f"<td><strong>{h}</strong></td>" for h in header)
    return (f"<html><body><nav><table><tr><td>menu</td></tr></table></nav><article><h1>T</h1>"
            f"<figure><table><tbody><tr>{head}</tr>{cells}</tbody></table></figure></article></body></html>")


QNAP_OS_PAGE = qnap_page(["Affected product", "Status", "Fixed version"], [
    ["QTS 6.1.0", "Resolved", "QTS 6.1.0.3656 build 20990108"],
    ["QTS 5.2.11 and earlier", "Resolved", "QTS 5.2.11.3661 build 20990108"],
    ["QuTS hero h6.0.x", "Resolved", "QuTS hero h6.0.2.3656 build 20990108"],
    ["QuTS hero h5.3.x", "Resolved", "QuTS hero h6.0.2.3656 build 20990108"],
    ["QuTScloud c5.2.9 and earlier", "Resolved", "QuTScloud c5.2.9.3661 build 20990108"],
    ["Example App 3.0.3 and earlier (ARM32 models)", "Resolved", "Example App 3.0.3.1756"],
    ["QTS 4.5.x", "Not affected", "N/A"],
])
QNAP_APP_PAGE = qnap_page(["Affected Product", "Fixed Version"], [
    ["QuMagie 2.8.2", "QuMagie 2.9.1"], ["QuMagie 2.9.0", "QuMagie 2.10.0"]])
QNAP_LIST = {"success": True, "items": [
    qnap_item("NAS-200909-01", "Old fix", "2009-09-21", severity="Moderate"),
    qnap_item("QSA-99-03", "Vulnerabilities in QuMagie", "2099-01-08", severity="Important", cves="CVE-2099-1102"),
    qnap_item("QSA-99-04", "Vulnerability in Example Library Affecting Multiple QNAP Products", "2099-01-09",
              cves="CVE-2099-1101<br>CVE-2099-1103",
              summary="Two vulnerabilities: CVE-2099-1101 (CVSS v4.0: 9.2) and CVE-2099-1103 (CVSS v4.0: 8.7)."),
    qnap_item("QSA-99-05", "QNAP Products Not Affected by Example Vulnerability", "2099-01-09",
              severity="Not Affected", status="Resolved"),
    qnap_item("QSA-99-06", "Broken", "not a date"), "not an advisory", qnap_item("<b>", "x", "2099-01-09"),
]}


def qnap_routes(**kwargs):
    r = routes(rss_content=rss([]), **kwargs)
    r[monitor.QNAP_LIST_URL] = FakeResponse(payload=QNAP_LIST)
    r[monitor.QNAP_ADVISORY_URL.format("qsa-99-04")] = FakeResponse(content=QNAP_OS_PAGE.encode())
    r[monitor.QNAP_ADVISORY_URL.format("qsa-99-03")] = FakeResponse(content=QNAP_APP_PAGE.encode())
    return r


def qnap_vulns(cfg, session=None):
    cfg.vendors = ["qnap"]
    return {v.id: v for v in monitor.fetch_qnap(cfg, now=NOW, session=session or FakeSession(qnap_routes()))}


def test_fetch_qnap_window_and_skips(cfg, capsys):
    session = FakeSession(qnap_routes())
    vulns = qnap_vulns(cfg, session)
    assert list(vulns) == ["QSA-99-03", "QSA-99-04"]
    out = capsys.readouterr().out
    assert "[SKIP] QSA-99-05: QNAP states that none of its products is affected" in out
    assert "'<B>' has no valid ID" in out
    assert [u for u, _ in session.gets] == [monitor.QNAP_LIST_URL, monitor.QNAP_ADVISORY_URL.format("qsa-99-03"),
                                            monitor.QNAP_ADVISORY_URL.format("qsa-99-04")]


def test_qnap_operating_systems_advisory(cfg):
    v = qnap_vulns(cfg)["QSA-99-04"]
    assert v.products == ["QTS", "QuTS hero", "QuTScloud", "Example App"]
    assert (v.score, v.severity, v.cves) == (9.2, "CRITICAL", ["CVE-2099-1101", "CVE-2099-1103"])
    assert v.advisory == ("QSA-99-04", "https://www.qnap.com/en/security-advisory/qsa-99-04")
    installed = monitor.parse_installed_versions("QTS=5.2.10.3600, QuTS hero=h5.3.1.3500, QuTScloud=c5.2.9.3661")
    assert installed == {"qts": "5.2.10.3600", "qutshero": "h5.3.1.3500", "qutscloud": "c5.2.9.3661"}
    for product, version, expected in [
        ("qts", "5.2.10.3600", "affected"), ("qts", "5.2.11.3661", "not_affected"), ("qts", "4.5.4.2000", "affected"),
        ("qts", "6.1.0.3650", "affected"), ("qts", "6.1.0.3656", "not_affected"),
        ("qutshero", "h6.0.1.3000", "affected"), ("qutshero", "h6.0.2.3656", "not_affected"),
        ("qutshero", "h5.3.1.3500", "affected"),  # its branch is fixed in another branch
        ("qutscloud", "c5.2.9.3661", "not_affected"), ("exampleapp", "3.0.3", "affected"),
    ]:
        assert monitor.version_status(v, {product: version}) == expected, (product, version)
    assert monitor.advice(v, {"qutshero": "h5.3.1.3500"}) == "Upgrade QuTS hero h5.3.1.3500 → **h6.0.2.3656** or later"


def test_qnap_app_advisory_without_cvss(cfg):
    v = qnap_vulns(cfg)["QSA-99-03"]
    assert (v.score, v.severity) == (0.0, "HIGH")  # QNAP's own level 'Important'
    for version, expected in [("2.8.2", "affected"), ("2.9.0", "affected"), ("2.9.1", "not_affected"),
                              ("2.10.0", "not_affected")]:
        assert monitor.version_status(v, {"qumagie": version}) == expected, version
    assert monitor.advice(v, {}) == "QuMagie 2.8 → 2.9.1; QuMagie 2.9 → 2.10.0"


def test_fetch_qnap_errors_and_page_unavailable(cfg, capsys):
    for payload, message in ((None, "invalid JSON"), ({"items": "x"}, "unexpected format")):
        with pytest.raises(monitor.SourceError, match=message):
            session = FakeSession({monitor.QNAP_LIST_URL: FakeResponse(payload=payload)})
            monitor.fetch_qnap(cfg, now=NOW, session=session)
    r = qnap_routes()
    r[monitor.QNAP_ADVISORY_URL.format("qsa-99-04")] = FakeResponse(404)
    v = qnap_vulns(cfg, FakeSession(r))["QSA-99-04"]
    assert v.affected == [] and v.products == ["Certain QNAP NAS"] and v.severity == "CRITICAL"
    assert "using the list entry" in capsys.readouterr().out


def test_qnap_names_owner_and_vendor():
    assert monitor.product_owner("QTS") == "qnap" and monitor.product_owner("QuTS hero") == "qnap"
    assert monitor.product_owner("QuMagie") == "qnap" and monitor.product_owner("HBS 3") == "qnap"
    assert Config.from_env({"DRY_RUN": "true", "VENDORS": "QNAP"}).vendors == ["qnap"]


def test_run_qnap(cfg):
    cfg.vendors, cfg.installed_versions = ["qnap"], {"qts": "5.2.11.3661", "qumagie": "2.9.0"}
    session = FakeSession(qnap_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    alerts = [p["embeds"][0] for p in session.posts if "embeds" in p]
    assert len(alerts) == 1 and alerts[0]["author"]["name"] == "QNAP Security Advisories · QSA-99-03"
    assert alerts[0]["footer"]["text"] == "QNAP Security Monitor" and "**2.10.0**" in alerts[0]["description"]


def test_collect_qnap_falls_back_to_nvd(cfg):
    cfg.vendors = ["qnap"]
    item = make_nvd_item(cve_id="CVE-2099-1120", desc="A flaw in QNAP QTS.")
    item["cve"]["references"] = [{"url": "https://www.qnap.com/en/security-advisory/qsa-99-20"}]
    session = FakeSession({monitor.QNAP_LIST_URL: requests.ConnectionError("down"),
                           monitor.NVD_URL: FakeResponse(payload={"totalResults": 1, "vulnerabilities": [item]})})
    vulns = monitor.collect(cfg, now=NOW, session=session)
    assert [(v.id, v.vendor, v.source) for v in vulns] == [("CVE-2099-1120", "qnap", "nvd")]
    assert vulns[0].advisory == ("QSA-99-20", "https://www.qnap.com/en/security-advisory/QSA-99-20")


def test_qnap_parsers_mini_fuzz():
    import random
    rng = random.Random(2099)
    pieces = ["<table>", "</table>", "<tr>", "</tr>", "<td>", "</td>", "Affected product", "Fixed version", "Status",
              "QTS ", "h5.3.x", "5.2.11", " and earlier", ".3661", " build 20990101", "Not affected", "9" * 40, ".",
              "x", "é", "\x00", "<", ">"]
    for _ in range(300):
        page = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 80)))
        v = monitor.vuln_from_qnap(qnap_item("QSA-99-99", page[:40], "2099-01-09", summary=page), page)
        assert 0.0 <= v.score <= 10.0
        for _product, rng_ in v.affected:
            assert isinstance(monitor.in_range("h5.2.11.3661", rng_), bool)
        assert isinstance(monitor.advice(v, {"qts": "5.2.11"}), str)


# ── Sophos ───────────────────────────────────────────────────────────────────────────────────────
def sophos_rss(items):
    body = "".join(
        f"""<item><title>Advisory: {title}</title><link>https://www.sophos.com/en-us/security-advisories/{adv}</link>
        <description>&lt;div&gt;&lt;strong&gt;Severity:&lt;/strong&gt; {sev}&lt;/div&gt;&lt;div&gt;&lt;strong&gt;CVE:
        &lt;/strong&gt; {cve}&lt;/div&gt;&lt;div&gt;&lt;strong&gt;First Published:&lt;/strong&gt; &lt;time
        datetime="{first}T10:55:00.000Z"&gt;x&lt;/time&gt;&lt;/div&gt;&lt;div&gt;&lt;strong&gt;Publication ID:
        &lt;/strong&gt; {adv}&lt;/div&gt;</description><pubDate>{date}</pubDate><guid>{adv}</guid></item>"""
        for adv, title, sev, cve, first, date in items)
    return (f'<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel><title>S</title>{body}'
            "</channel></rss>").encode()


def sophos_page(header, rows, overview="A vulnerability in an example component has been disclosed."):
    head = "".join(f"<th>{h}</th>" for h in header)
    cells = "".join("<tr>" + "".join(f"<td><p>{c}</p></td>" for c in row) + "</tr>" for row in rows)
    return ('<html><body><nav><table><tr><th>Product</th><td>menu</td></tr></table></nav>'
            '<div class="rich-text-wrapper security-advisory-content">'
            f"<h2>Overview</h2><p>{overview}</p><h2>Applies to</h2>"
            f"<table><thead><tr>{head}</tr></thead><tbody>{cells}</tbody></table><h2>Guidance</h2></div></body></html>")


SOPHOS_FW_PAGE = sophos_page(["Product or Service", "Status", "Description"], [
    ["Sophos Firewall v23.0", "Fixed", "A hotfix released on January 8, 2099 fixes it. No action is required for "
     "customers with automatic hotfix installation."],
    ["Sophos Firewall v22.0 and earlier", "Not affected", "Component not present"],
    ["Sophos Mobile EAS Proxy", "Affected", "EAS Proxy 9.8.3 and earlier are affected."],
    ["Taegis", "Fixed", "Sophos-hosted service. Fixed; no customer action required."],
])
SOPHOS_RED_PAGE = sophos_page(["Product", "Remediation"], [
    ["Sophos Firewall", "Hotfix HF010199.1 released on January 9, 2099 for v23.0 GA. A restart is required."]])
SOPHOS_NONE_PAGE = sophos_page(["Product or Service", "Status", "Description"], [
    ["Sophos Firewall (all versions)", "Not affected", "Component not present"]])
SOPHOS_RSS = sophos_rss([
    ("sophos-sa-20990109-example-tcp", "Example Kernel Vulnerability (CVE-2099-1201)", "High", "CVE-2099-1201",
     "2099-01-09", "Fri, 09 Jan 2099 00:00:00 GMT"),
    ("sophos-sa-20990108-example-java", "Example Java Vulnerability (CVE-2099-1202)", "Informational", "CVE-2099-1202",
     "2099-01-08", "Thu, 08 Jan 2099 00:00:00 GMT"),
    ("sophos-sa-20990108-example-none", "Example Library Vulnerability", "Informational", "CVE-2099-1203",
     "2099-01-08", "Thu, 08 Jan 2099 00:00:00 GMT"),
    ("sophos-sa-20981001-example-old", "Old advisory updated", "High", "CVE-2098-1204", "2098-10-01",
     "Fri, 09 Jan 2099 00:00:00 GMT"),
    ("sophos-sa-20981101-ancient", "Ancient", "High", "", "2098-11-01", "Mon, 01 Dec 2098 00:00:00 GMT"),
])


def sophos_routes(**kwargs):
    r = routes(rss_content=rss([]), **kwargs)
    r[monitor.SOPHOS_RSS_URL] = FakeResponse(content=SOPHOS_RSS)
    for adv, page in (("sophos-sa-20990109-example-tcp", SOPHOS_RED_PAGE), ("sophos-sa-20990108-example-java",
                                                                              SOPHOS_FW_PAGE),
                      ("sophos-sa-20990108-example-none", SOPHOS_NONE_PAGE)):
        r[monitor.SOPHOS_ADVISORY_URL.format(adv)] = FakeResponse(content=page.encode())
    return r


def sophos_vulns(cfg, session=None):
    cfg.vendors = ["sophos"]
    return {v.id: v for v in monitor.fetch_sophos(cfg, now=NOW, session=session or FakeSession(sophos_routes()))}


def test_fetch_sophos_window_and_skips(cfg, capsys):
    session = FakeSession(sophos_routes())
    assert list(sophos_vulns(cfg, session)) == ["sophos-sa-20990109-example-tcp", "sophos-sa-20990108-example-java"]
    out = capsys.readouterr().out
    assert "[SKIP] sophos-sa-20990108-example-none: Sophos states that none of its products is affected" in out
    assert "[SKIP] sophos-sa-20981001-example-old: update of an advisory first published on 2098-10-01" in out
    assert not any("ancient" in u or "example-old" in u for u, _ in session.gets)


def test_sophos_advisory_with_status_table(cfg):
    v = sophos_vulns(cfg)["sophos-sa-20990108-example-java"]
    assert v.title == "Example Java Vulnerability (CVE-2099-1202)" and v.cves == ["CVE-2099-1202"]
    assert v.severity == "LOW"  # 'Informational', but Sophos lists affected products
    # The hosted service already fixed by Sophos is left out.
    assert v.products == ["Sophos Firewall", "Sophos Mobile EAS Proxy"]
    assert monitor.version_status(v, {"sophosfirewall": "23.0.0.371"}) == "affected"
    assert monitor.version_status(v, {"sophosfirewall": "22.0.1.10"}) == "not_affected"
    assert monitor.advice(v, {}).startswith(
        "Sophos Firewall 23.0: Fixed: A hotfix released on January 8, 2099 fixes it.")
    assert v.description == "A vulnerability in an example component has been disclosed."
    assert v.advisory == ("sophos-sa-20990108-example-java",
                          "https://www.sophos.com/en-us/security-advisories/sophos-sa-20990108-example-java")


def test_sophos_advisory_with_remediation_table(cfg):
    v = sophos_vulns(cfg)["sophos-sa-20990109-example-tcp"]
    assert (v.severity, v.products, v.affected) == ("HIGH", ["Sophos Firewall"], [("sophosfirewall", {"all": True})])
    assert monitor.advice(v, {}, "fr") == "Sophos Firewall: Hotfix HF010199.1 released on January 9, 2099 for v23.0 GA."


def test_sophos_names_owner_and_errors(cfg):
    assert monitor.norm_product("SFOS") == "sophosfirewall" and monitor.product_owner("SFOS") == "sophos"
    assert monitor.product_owner("Sophos Intercept X") == "sophos"
    with pytest.raises(monitor.SourceError, match="Sophos RSS is not valid XML"):
        monitor.fetch_sophos(cfg, now=NOW, session=FakeSession({monitor.SOPHOS_RSS_URL: FakeResponse(content=b"<x")}))


def test_run_sophos_and_nvd_fallback(cfg):
    cfg.vendors = ["sophos"]
    session = FakeSession(sophos_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    alerts = [p["embeds"][0] for p in session.posts if "embeds" in p]
    assert len(alerts) == 2 and alerts[0]["footer"]["text"] == "Sophos Security Monitor"
    item = make_nvd_item(cve_id="CVE-2099-1220", desc="A flaw in Sophos Firewall.")
    item["cve"]["references"] = [{"url": "https://www.sophos.com/en-us/security-advisories/sophos-sa-20990101-x"}]
    session = FakeSession({monitor.SOPHOS_RSS_URL: requests.ConnectionError("down"),
                           monitor.NVD_URL: FakeResponse(payload={"totalResults": 1, "vulnerabilities": [item]})})
    vulns = monitor.collect(cfg, now=NOW, session=session)
    assert vulns[0].advisory == ("sophos-sa-20990101-x",
                                 "https://www.sophos.com/en-us/security-advisories/sophos-sa-20990101-x")


def test_sophos_parsers_mini_fuzz():
    import random
    rng = random.Random(2099)
    pieces = ["<table>", "</table>", "<tr>", "</tr>", "<td>", "</td>", "<th>", "</th>", "Product", "Status",
              "security-advisory-content", "Sophos Firewall", " v23.0", " and earlier", "Not affected", "Fixed",
              "no customer action required", "9" * 40, ".", "é", "\x00", "<", ">", "Overview</h2>", "<h2>"]
    for _ in range(300):
        page = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 80)))
        v = monitor.vuln_from_sophos("sophos-sa-20990101-x", page[:40], page, "2099-01-09", page)
        for _product, rng_ in v.affected:
            assert isinstance(monitor.in_range("23.0.0.371", rng_), bool)
        assert isinstance(monitor.advice(v, {"sophosfirewall": "23.0"}), str)


# ── Vendors read from their CNA records (NVD + CVE.org): Citrix ──────────────────────────────────
def cna_nvd_item(cve_id, ref, score=8.5, published="2099-01-09T10:00:00.000"):
    return {"cve": {"id": cve_id, "published": published, "descriptions": [{"lang": "en", "value": f"Flaw {cve_id}."}],
                    "metrics": {"cvssMetricV40": [{"source": "secure@citrix.com", "type": "Secondary",
                                                   "cvssData": {"baseScore": score, "baseSeverity": "HIGH"}}]},
                    "references": [{"url": ref}]}}


def cve5_record(cve_id, title, affected, score=9.3, ref=""):
    return {"cveMetadata": {"cveId": cve_id, "datePublished": "2099-01-09T10:00:00"},
            "containers": {"cna": {"title": title, "descriptions": [{"lang": "en", "value": f"{title} ({cve_id})."}],
                                   "affected": affected, "references": [{"url": ref}] if ref else [],
                                   "metrics": [{"cvssV4_0": {"baseScore": score, "baseSeverity": "CRITICAL"}}]}}}


CTX_REF = "https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX699001&articleTitle=Bulletin"
NETSCALER_AFFECTED = [
    {"vendor": "NetScaler", "product": "ADC", "versions": [
        {"status": "affected", "version": "14.1", "lessThan": "47.46", "versionType": "semver"},
        {"status": "affected", "version": "13.1", "lessThan": "59.19", "versionType": "semver"}]},
    {"vendor": "NetScaler", "product": "Gateway", "versions": [
        {"status": "affected", "version": "14.1", "lessThan": "47.46", "versionType": "semver"}]}]
WORKSPACE_AFFECTED = [{"vendor": "Citirx", "product": "Workspace app for Windows", "versions": [
    {"status": "affected", "version": "0", "lessThan": "2603.11 Current Release (CR)"},
    {"status": "affected", "version": "0", "lessThan": "2507.1 LTSR CU3"}]}]


def citrix_routes(nvd_items=None, records=None):
    r = routes(rss_content=rss([]))
    r.pop("https://cveawg.mitre.org/")  # the routes are matched in order: the records below first
    items = nvd_items if nvd_items is not None else [
        cna_nvd_item("CVE-2099-1301", CTX_REF), cna_nvd_item("CVE-2099-1302", CTX_REF, score=6.0),
        cna_nvd_item("CVE-2099-1303", "https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX699002")]
    r[monitor.NVD_URL] = FakeResponse(payload={"totalResults": len(items), "vulnerabilities": items})
    for cve_id, record in (records if records is not None else {
            "CVE-2099-1301": cve5_record("CVE-2099-1301", "Memory overflow in NetScaler", NETSCALER_AFFECTED,
                                         ref=CTX_REF),
            "CVE-2099-1302": cve5_record("CVE-2099-1302", "Second flaw", NETSCALER_AFFECTED, score=6.9, ref=CTX_REF),
            "CVE-2099-1303": cve5_record("CVE-2099-1303", "Out-of-Bounds Read", WORKSPACE_AFFECTED,
                                         score=4.8)}).items():
        r[monitor.CVE_ORG_URL.format(cve_id)] = FakeResponse(payload=record)
    return r


def citrix_vulns(cfg, session=None):
    cfg.vendors = ["citrix"]
    return {v.id: v for v in monitor.collect(cfg, now=NOW, session=session or FakeSession(citrix_routes()))}


def test_cna_vendor_groups_cves_by_bulletin(cfg):
    session = FakeSession(citrix_routes())
    vulns = citrix_vulns(cfg, session)
    assert list(vulns) == ["CTX699001", "CTX699002"]
    v = vulns["CTX699001"]
    assert v.cves == ["CVE-2099-1301", "CVE-2099-1302"] and (v.score, v.severity) == (9.3, "CRITICAL")
    assert v.products == ["NetScaler ADC", "NetScaler Gateway"] and v.source == "citrix"
    assert v.advisory == ("CTX699001", monitor.CITRIX_ARTICLE_URL.format("CTX699001"))
    assert [(f["branch"], f["fixed"]) for f in v.fixes][:2] == [("14.1", "14.1-47.46"), ("13.1", "13.1-59.19")]
    nvd = [p for u, p in session.gets if u == monitor.NVD_URL][0]
    assert nvd["sourceIdentifier"] == "secure@citrix.com" and nvd["pubStartDate"].startswith("2099-01-07")


@pytest.mark.parametrize("version,expected", [
    ("14.1-47.40", "affected"), ("14.1-47.46", "not_affected"), ("13.1-59.18", "affected"),
    ("13.1-59.19", "not_affected"), ("14.1-51.80", "not_affected")])
def test_cna_netscaler_branch_and_build(cfg, version, expected):
    v = citrix_vulns(cfg)["CTX699001"]
    assert monitor.parse_installed_versions(f"NetScaler ADC={version}") == {"netscaleradc": version}
    assert monitor.version_status(v, {"netscaleradc": version}) == expected


def test_cna_several_upper_bounds_bound_their_own_line(cfg):
    v = citrix_vulns(cfg)["CTX699002"]
    assert v.products == ["Citrix Workspace app for Windows"]  # the vendor's typo 'Citirx' is not shown
    for version, expected in [("2507.1", "affected"), ("2507.1.3", "not_affected"), ("2507.2", "affected"),
                              ("2603.10", "affected"), ("2603.11", "not_affected")]:
        assert monitor.version_status(v, {"citrixworkspaceappforwindows": version}) == expected, version


def test_cna_vendor_without_cve_org_record_keeps_the_nvd_data(cfg, capsys):
    r = citrix_routes(records={})
    r["https://cveawg.mitre.org/"] = FakeResponse(404)
    vulns = citrix_vulns(cfg, FakeSession(r))
    assert vulns["CTX699001"].score == 8.5 and vulns["CTX699001"].affected == []


def test_cna_vendor_falls_back_to_the_nvd_keyword_search(cfg):
    cfg.vendors = ["citrix"]
    calls = []

    class Session(FakeSession):
        def get(self, url, params=None, headers=None, timeout=None):
            calls.append(params or {})
            if params and "sourceIdentifier" in params:
                raise requests.ConnectionError("down")
            return super().get(url, params, headers, timeout)
    item = make_nvd_item(cve_id="CVE-2099-1320", desc="A flaw in NetScaler ADC.")
    session = Session({monitor.NVD_URL: FakeResponse(payload={"totalResults": 1, "vulnerabilities": [item]})})
    vulns = monitor.collect(cfg, now=NOW, session=session)
    assert [(v.id, v.vendor, v.source) for v in vulns] == [("CVE-2099-1320", "citrix", "nvd")]
    assert [c.get("keywordSearch") for c in calls if "keywordSearch" in c] == ["citrix", "netscaler"]


def test_citrix_names_owner_and_kev():
    assert monitor.norm_product("Citrix ADC") == "netscaleradc"
    assert monitor.product_owner("NetScaler Gateway") == "citrix"
    assert monitor.product_owner("Citrix Workspace app") == "citrix" and monitor.product_owner("Gateway") is None
    feed = kev_feed(("CVE-2099-1330", "Citrix", "2099-01-09"))
    kev = monitor.fetch_kev(session=FakeSession({monitor.KEV_URL: FakeResponse(payload=feed)}), vendors=["citrix"])
    assert kev["CVE-2099-1330"]["vendor"] == "citrix"


# ── Check Point, Zyxel, WatchGuard (CNA records) ─────────────────────────────────────────────────
def cna_routes(vendor_items, records):
    r = routes(rss_content=rss([]))
    r.pop("https://cveawg.mitre.org/")
    r[monitor.NVD_URL] = FakeResponse(payload={"totalResults": len(vendor_items), "vulnerabilities": vendor_items})
    for cve_id, record in records.items():
        r[monitor.CVE_ORG_URL.format(cve_id)] = FakeResponse(payload=record)
    return r


def cna_vulns(cfg, vendor, items, records):
    cfg.vendors = [vendor]
    session = FakeSession(cna_routes(items, records))
    return {v.id: v for v in monitor.collect(cfg, now=NOW, session=session)}, session


def test_checkpoint_jumbo_hotfix_takes(cfg):
    ref = "https://support.checkpoint.com/results/sk/sk1009901"
    affected = [{"vendor": "checkpoint", "product": "Quantum Security Gateway", "versions": [
        {"status": "affected", "version": "R82.10 with Jumbo Hotfix Take 43 or below"},
        {"status": "affected", "version": "R82.20 with no Jumbo Hotfix"},
        {"status": "affected", "version": "R81.20 with Jumbo Hotfix Take 165 or below"}]}]
    vulns, session = cna_vulns(cfg, "checkpoint", [cna_nvd_item("CVE-2099-1401", ref)],
                               {"CVE-2099-1401": cve5_record("CVE-2099-1401", "Example VPN flaw", affected, ref=ref)})
    v = vulns["sk1009901"]
    assert v.products == ["Check Point Quantum Security Gateway"] and v.advisory == ("sk1009901", ref)
    installed = monitor.parse_installed_versions("Check Point Quantum Security Gateway=R82.10-43")
    assert installed == {"checkpointquantumsecuritygateway": "r82.10-43"}
    for version, expected in [("R82.10-43", "affected"), ("R82.10-44", "not_affected"), ("R82.20", "affected"),
                              ("R82.20-2", "not_affected"), ("R81.20-100", "affected"), ("R81.10-99", "not_affected")]:
        assert monitor.version_status(v, {"checkpointquantumsecuritygateway": version}) == expected, version
    assert [p for u, p in session.gets if u == monitor.NVD_URL][0]["sourceIdentifier"] == "cve@checkpoint.com"


def test_zyxel_models_and_title_from_the_advisory_address(cfg):
    ref = ("https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-for-buffer-overflow-"
           "vulnerability-in-gs1900-series-switches-01-09-2099")
    affected = [{"vendor": "Zyxel", "product": "GS1900-24E firmware", "versions": [
        {"status": "affected", "version": "<= 2.90(AAHK.2)C0"}]}]
    record = cve5_record("CVE-2099-1501", "", affected, ref=ref)
    vulns, _ = cna_vulns(cfg, "zyxel", [cna_nvd_item("CVE-2099-1501", ref)], {"CVE-2099-1501": record})
    v = next(iter(vulns.values()))
    assert v.title == "Buffer overflow vulnerability in gs1900 series switches"
    assert v.products == ["Zyxel GS1900-24E"]
    installed = monitor.parse_installed_versions("Zyxel GS1900-24E=2.90(AAHK.1)C0")
    assert monitor.version_status(v, installed) == "affected"
    assert monitor.version_status(v, {"zyxelgs190024e": "2.90(AAHK.3)C0"}) == "not_affected"
    assert monitor.product_owner("Zyxel USG FLEX 100") == "zyxel"


def test_watchguard_fireware_ranges(cfg):
    ref = "https://psirt.watchguard.com/CVE-2099-1601"
    affected = [{"vendor": "WatchGuard", "product": "Fireware OS", "versions": [
        {"status": "affected", "version": "2025.0", "lessThan": "2026.2.1"},
        {"status": "affected", "version": "12.0", "lessThan": "12.12.1"}]}]
    vulns, _ = cna_vulns(cfg, "watchguard", [cna_nvd_item("CVE-2099-1601", ref)],
                         {"CVE-2099-1601": cve5_record("CVE-2099-1601", "iked overflow", affected, ref=ref)})
    v = vulns["CVE-2099-1601"]
    assert v.products == ["WatchGuard Fireware OS"] and v.advisory == ("CVE-2099-1601", ref)
    installed = monitor.parse_installed_versions("Fireware OS=12.11.5")
    assert installed == {"firewareos": "12.11.5"} and monitor.version_status(v, installed) == "affected"
    assert monitor.version_status(v, {"firewareos": "12.12.1"}) == "not_affected"
    assert monitor.version_status(v, {"firewareos": "2026.2.0"}) == "affected"
    assert monitor.product_owner("Fireware OS") == "watchguard"
    assert monitor.product_owner("Firebox T45") == "watchguard"


# ── VMware (Broadcom) and Veeam (CNA records) ────────────────────────────────────────────────────
BROADCOM_REF = ("https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/"
                "SecurityAdvisories/0/39901")


def test_vmware_releases_and_open_source_records_left_out(cfg):
    affected = [
        {"vendor": "VMware", "product": "VMware ESX", "versions": [
            {"status": "affected", "version": "9.1.x.x", "lessThan": "ESXi-9.1.2.0-25946735"},
            {"status": "affected", "version": "8.0", "lessThan": "ESXi80U3m-25926933"}]},
        {"vendor": "VMware", "product": "VMware vCenter", "versions": [
            {"status": "affected", "version": "8.0", "lessThan": "8.0 U3n"},
            {"status": "affected", "version": "9.0.x.x"}]}]
    items = [cna_nvd_item("CVE-2099-1701", BROADCOM_REF),
             cna_nvd_item("CVE-2099-1702", "https://spring.io/security/cve-2099-1702")]  # Spring: not VMware's
    vulns, session = cna_vulns(cfg, "vmware", items, {
        "CVE-2099-1701": cve5_record("CVE-2099-1701", "ESX heap out-of-bounds write", affected, ref=BROADCOM_REF)})
    assert list(vulns) == ["Broadcom-SA-39901"]
    assert not any("CVE-2099-1702" in u for u, _ in session.gets)  # no CVE.org request for it either
    v = vulns["Broadcom-SA-39901"]
    assert v.products == ["VMware ESX", "VMware vCenter"] and v.advisory == ("Broadcom-SA-39901", BROADCOM_REF)
    installed = monitor.parse_installed_versions("VMware ESXi=8.0.3l, vCenter=8.0.3m")
    assert installed == {"vmwareesx": "8.0.3l", "vmwarevcenter": "8.0.3m"}
    for product, version, expected in [("vmwareesx", "8.0.3l", "affected"), ("vmwareesx", "8.0.3m", "not_affected"),
                                       ("vmwareesx", "9.1.1.0", "affected"), ("vmwareesx", "9.1.2.0", "not_affected"),
                                       ("vmwarevcenter", "8.0.3m", "affected"),
                                       ("vmwarevcenter", "8.0.3n", "not_affected"),
                                       ("vmwarevcenter", "9.0.1.0", "affected")]:
        assert monitor.version_status(v, {product: version}) == expected, (product, version)
    assert Config.from_env({"DRY_RUN": "true", "VENDORS": "Broadcom"}).vendors == ["vmware"]


def test_veeam_records_from_the_shared_hackerone_cna(cfg):
    ref = "https://www.veeam.com/kb4934"
    affected = [{"vendor": "Veeam", "product": "Backup and Replication", "versions": [
        {"status": "affected", "version": "12", "lessThanOrEqual": "12.3.2"},
        {"status": "affected", "version": "13", "lessThanOrEqual": "13.0.3"}]}]
    items = [cna_nvd_item("CVE-2099-1801", ref), cna_nvd_item("CVE-2099-1802", "https://example.invalid/other")]
    vulns, session = cna_vulns(cfg, "veeam", items, {
        "CVE-2099-1801": cve5_record("CVE-2099-1801", "", affected, ref=ref)})
    assert list(vulns) == ["KB4934"]
    nvd = [p for u, p in session.gets if u == monitor.NVD_URL][0]
    assert nvd["sourceIdentifier"] == "support@hackerone.com" and nvd["keywordSearch"] == "veeam"
    v = vulns["KB4934"]
    assert v.products == ["Veeam Backup and Replication"] and v.advisory == ("KB4934", "https://www.veeam.com/KB4934")
    installed = monitor.parse_installed_versions("Veeam Backup & Replication=12.3.2.4165")
    assert installed == {"veeambackupandreplication": "12.3.2.4165"}
    assert monitor.version_status(v, {"veeambackupandreplication": "12.3.1"}) == "affected"
    assert monitor.version_status(v, installed) == "affected"  # a build of 12.3.2, 'up to 12.3.2 included'
    assert monitor.version_status(v, {"veeambackupandreplication": "12.3.3"}) == "not_affected"
    assert monitor.version_status(v, {"veeambackupandreplication": "13.0.4"}) == "not_affected"
    assert monitor.product_owner("VBR") == "veeam" and monitor.product_owner("vCenter Server") == "vmware"


def test_kev_alert_uses_cisa_name_when_the_cve_record_has_no_title():
    record = cve5_record("CVE-2099-1901", "", [])
    session = FakeSession({monitor.CVE_ORG_URL.format("CVE-2099-1901"): FakeResponse(payload=record)})
    v = monitor.vuln_from_kev("CVE-2099-1901", {"vendor": "veeam", "name": "Veeam Example Deserialization"},
                              session=session)
    assert v.title == "Veeam Example Deserialization" and v.vendor == "veeam"


def test_watched_product_names_match_whole_words_only():
    v = Vuln(id="x", title="Webex flaw", description="In some scenarios, a BIOS setting of the Pasadena office...")
    assert not monitor.is_watched(v, ["IOS", "ASA"])
    v.description = "A flaw in Cisco IOS and ASA software."
    assert monitor.is_watched(v, ["IOS"]) and monitor.is_watched(v, ["ASA"])


@pytest.mark.parametrize("vendor,kev_name", [
    ("paloalto", "Palo Alto Networks"), ("stormshield", "Stormshield"), ("cisco", "Cisco"), ("cohesity", "Veritas"),
    ("qnap", "QNAP"), ("sophos", "Sophos"), ("citrix", "Citrix"), ("checkpoint", "Check Point"), ("zyxel", "Zyxel"),
    ("watchguard", "WatchGuard"), ("vmware", "Broadcom"), ("veeam", "Veeam")])
def test_fetch_kev_every_new_vendor(vendor, kev_name):
    feed = kev_feed(("CVE-2099-1990", kev_name, "2099-01-09"), ("CVE-2099-0001", "Fortinet", "2099-01-09"))
    kev = monitor.fetch_kev(session=FakeSession({monitor.KEV_URL: FakeResponse(payload=feed)}), vendors=[vendor])
    assert list(kev) == ["CVE-2099-1990"] and kev["CVE-2099-1990"]["vendor"] == vendor


def test_expressway_alone_is_cisco_not_unifi_express():
    assert monitor.product_owner("Expressway") == "cisco" and monitor.product_owner("UniFi Express") == "unifi"


# ── MikroTik ─────────────────────────────────────────────────────────────────────────────────────
def mikrotik_rss(items):
    body = "".join(
        f"<item><title>{title}</title><link>https://mikrotik.com/supportsec/{slug}/</link>"
        f"<pubDate>{date}</pubDate><guid>https://mikrotik.com/supportsec/{slug}/</guid>"
        f"<description>{html.escape(desc)}</description></item>"
        for slug, title, date, desc in items)
    return (f'<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>M</title>{body}'
            "</channel></rss>").encode()


MIKROTIK_BRANCHES = ("<p>A buffer overflow vulnerability has been identified in the example service of RouterOS. "
                     "More text.</p><p><strong>Fix status:</strong></p><ul><li>v7 stable - fixed, since 7.25.1</li>"
                     "<li>v7 long-term - fixed, since 7.24.6</li><li>v7 development - fixed, since 7.26beta5</li>"
                     "<li>v6 stable / long-term - not affected</li></ul>")
MIKROTIK_LIST = ("<p>A stack buffer overflow in the SNMP service. The vulnerable code was introduced in RouterOS "
                 "7.20; RouterOS 6 is not affected. This issue is fixed in:</p><ul><li>7.24 (stable)</li>"
                 "<li>7.23.3 (long-term)</li></ul>")
MIKROTIK_GROUP = ("<p>Several issues were reported.</p><ul><li><strong>CVE-2099-1402</strong> - Files. "
                  "Affects RouterOS 7.20 and newer only. Fixed in 7.24.2 and 7.23.4.</li>"
                  "<li><strong>CVE-2099-1403</strong> - "
                  "Certificates. Fixed in 7.24.3 and 7.23.6 (the fix in 7.24.2 / 7.23.4 was incomplete).</li>"
                  "<li><strong>CVE-2099-1404</strong> - Bandwidth test. Fixed in 7.24.2, 7.23.4 and 6.49.21.</li></ul>")
MIKROTIK_RSS = mikrotik_rss([
    ("cve-2099-1401", "CVE-2099-1401", "Fri, 09 Jan 2099 00:00:00 +0000", MIKROTIK_BRANCHES),
    ("cve-2099-1405", "CVE-2099-1405", "Thu, 08 Jan 2099 00:00:00 +0000", MIKROTIK_LIST),
    ("example-2099-vulnerability", "Example 2099 vulnerability", "Thu, 08 Jan 2099 00:00:00 +0000", MIKROTIK_GROUP),
    ("cve-2099-1406", "CVE-2099-1406", "Thu, 08 Jan 2099 00:00:00 +0000",
     "<p>An issue in RouterOS. Who is affected: RouterOS versions before 7.21 (including RouterOS 6).</p>"),
    ("cve-2098-1407", "CVE-2098-1407", "Mon, 01 Dec 2098 00:00:00 +0000", MIKROTIK_BRANCHES),
])


def mikrotik_routes():
    r = routes(rss_content=rss([]))
    r.pop("https://cveawg.mitre.org/")
    r[monitor.MIKROTIK_RSS_URL] = FakeResponse(content=MIKROTIK_RSS)
    r[monitor.CVE_ORG_URL.format("CVE-2099-1401")] = FakeResponse(payload=cve5_record(
        "CVE-2099-1401", "Overflow", [{"vendor": "MikroTik", "product": "RouterOS", "versions": [
            {"status": "affected", "version": "7.0", "lessThan": "7.25.1"}]}], score=8.7))
    r[monitor.CVE_ORG_URL.format("CVE-2099-1406")] = FakeResponse(payload=cve5_record(
        "CVE-2099-1406", "Trust", [{"vendor": "MikroTik", "product": "RouterOS", "versions": [
            {"status": "affected", "version": "0", "lessThan": "7.21"}]}], score=5.0))
    r["https://cveawg.mitre.org/"] = FakeResponse(404)
    return r


def mikrotik_vulns(cfg, session=None):
    cfg.vendors = ["mikrotik"]
    return {v.id: v for v in monitor.fetch_mikrotik(cfg, now=NOW, session=session or FakeSession(mikrotik_routes()))}


def test_fetch_mikrotik_window_ids_and_scores(cfg, capsys):
    session = FakeSession(mikrotik_routes())
    vulns = mikrotik_vulns(cfg, session)
    assert list(vulns) == ["CVE-2099-1401", "CVE-2099-1405", "mikrotik-example-2099-vulnerability", "CVE-2099-1406"]
    v = vulns["CVE-2099-1401"]
    assert (v.severity, v.score, v.cves, v.products) == ("CRITICAL", 8.7, ["CVE-2099-1401"], ["RouterOS"])
    assert v.title == ("CVE-2099-1401: A buffer overflow vulnerability has been identified in the example service "
                       "of RouterOS.")
    assert v.advisory == ("CVE-2099-1401", "https://mikrotik.com/supportsec/cve-2099-1401/")
    assert vulns["CVE-2099-1405"].severity == "UNKNOWN"  # no CVE.org record: no score
    assert not any("cve-2098-1407" in u.lower() for u, _ in session.gets)
    assert "[WARN] CVE.org CVE-2099-1405 failed" in capsys.readouterr().out


def test_mikrotik_branches_and_versions(cfg):
    v = mikrotik_vulns(cfg)["CVE-2099-1401"]
    assert v.affected == [("routeros", {"start_incl": "7", "end_excl": "7.24.6"}),
                          ("routeros", {"start_incl": "7.25", "end_excl": "7.25.1"})]
    status = {ver: monitor.version_status(v, {"routeros": ver}) for ver in ("7.24.5", "7.24.6", "7.25", "7.25.1",
                                                                            "7.22.1", "6.49.21")}
    assert status == {"7.24.5": "affected", "7.24.6": "not_affected", "7.25": "affected", "7.25.1": "not_affected",
                      "7.22.1": "affected", "6.49.21": "not_affected"}
    assert monitor.advice(v, {"routeros": "7.24.5"}) == "Upgrade RouterOS 7.24.5 → **7.24.6** or later"
    assert monitor.advice(v, {}) == "RouterOS 7.25 → 7.25.1; RouterOS 7.24 → 7.24.6"


def test_mikrotik_list_with_start_version(cfg):
    v = mikrotik_vulns(cfg)["CVE-2099-1405"]
    assert v.affected == [("routeros", {"start_incl": "7.20", "end_excl": "7.23.3"})]
    assert monitor.version_status(v, {"routeros": "7.19.4"}) == "not_affected"
    assert monitor.version_status(v, {"routeros": "7.23.2"}) == "affected"
    assert monitor.version_status(v, {"routeros": "7.24"}) == "not_affected"


def test_mikrotik_advisory_with_several_cves(cfg):
    v = mikrotik_vulns(cfg)["mikrotik-example-2099-vulnerability"]
    assert v.cves == ["CVE-2099-1402", "CVE-2099-1403", "CVE-2099-1404"]
    assert v.title == "Example 2099 vulnerability"
    assert v.advisory == ("example-2099-vulnerability", "https://mikrotik.com/supportsec/example-2099-vulnerability/")
    # The latest fix of each branch; '7.20 and newer' is true of one CVE only, so it does not narrow the ranges.
    assert v.affected == [("routeros", {"start_incl": "7", "end_excl": "7.23.6"}),
                          ("routeros", {"start_incl": "7.24", "end_excl": "7.24.3"}),
                          ("routeros", {"start_incl": "6", "end_excl": "6.49.21"})]
    assert monitor.version_status(v, {"routeros": "7.10"}) == "affected"
    assert monitor.version_status(v, {"routeros": "7.24.2"}) == "affected"


def test_mikrotik_versions_before(cfg):
    v = mikrotik_vulns(cfg)["CVE-2099-1406"]
    assert v.affected == [("routeros", {"end_excl": "7.21"})] and v.score == 5.0
    assert monitor.version_status(v, {"routeros": "6.49.13"}) == "affected"
    assert monitor.version_status(v, {"routeros": "7.21"}) == "not_affected"


def test_mikrotik_cve_record_ranges_when_text_has_none():
    record = cve5_record("CVE-2099-1408", "Flaw", [{"vendor": "MikroTik", "product": "RouterOS", "versions": [
        {"status": "affected", "version": "7.1", "lessThan": "7.19"}]}], score=9.1)
    v = monitor.vuln_from_mikrotik("cve-2099-1408", "CVE-2099-1408", "<p>A flaw. Upgrade soon.</p>", "2099-01-09",
                                   [record])
    assert v.affected == [("routeros", {"start_incl": "7.1", "end_excl": "7.19"})] and v.severity == "CRITICAL"
    assert monitor.advice(v, {}) == "RouterOS 7.19 → 7.19"  # fixed release read from the record's range


def test_mikrotik_names_owner_and_errors(cfg):
    for name in ("CHR", "RouterBOARD", "MikroTik RouterOS", "ROS"):
        assert monitor.norm_product(name) == "routeros" and monitor.product_owner(name) == "mikrotik"
    assert monitor.product_owner("SwOS") == "mikrotik" and monitor.product_owner("The Dude") == "mikrotik"
    assert monitor.norm_product("Dude") == "thedude"
    with pytest.raises(monitor.SourceError, match="MikroTik RSS is not valid XML"):
        monitor.fetch_mikrotik(cfg, now=NOW,
                               session=FakeSession({monitor.MIKROTIK_RSS_URL: FakeResponse(content=b"<x")}))
    bad = mikrotik_rss([("cve-2099-1409", "No date", "not a date", "x")]).replace(
        b"</channel>",
        b"<item><title>No link</title><pubDate>Fri, 09 Jan 2099 00:00:00 +0000</pubDate></item></channel>")
    session = FakeSession({monitor.MIKROTIK_RSS_URL: FakeResponse(content=bad)})
    assert monitor.fetch_mikrotik(cfg, now=NOW, session=session) == []


def test_mikrotik_whole_feed_in_window_warns(cfg, capsys):
    one = mikrotik_rss([("cve-2099-1410", "CVE-2099-1410", "Fri, 09 Jan 2099 00:00:00 +0000", MIKROTIK_LIST)])
    session = FakeSession({monitor.MIKROTIK_RSS_URL: FakeResponse(content=one),
                           "https://cveawg.mitre.org/": FakeResponse(404)})
    assert len(monitor.fetch_mikrotik(cfg, now=NOW, session=session)) == 1
    assert "the 1 advisories of the feed all fall in the look-back window" in capsys.readouterr().out


def test_run_mikrotik_and_nvd_fallback(cfg):
    cfg.vendors = ["mikrotik"]
    session = FakeSession(mikrotik_routes())
    assert monitor.run(cfg, session=session, now=NOW) == 0
    alerts = [p["embeds"][0] for p in session.posts if "embeds" in p]
    assert alerts and alerts[0]["footer"]["text"] == "MikroTik Security Monitor"
    item = make_nvd_item(cve_id="CVE-2099-1420", desc="A flaw in MikroTik RouterOS.")
    item["cve"]["references"] = [{"url": "https://mikrotik.com/supportsec/cve-2099-1420/"}]
    session = FakeSession({monitor.MIKROTIK_RSS_URL: requests.ConnectionError("down"),
                           monitor.NVD_URL: FakeResponse(payload={"totalResults": 1, "vulnerabilities": [item]})})
    vulns = monitor.collect(cfg, now=NOW, session=session)
    assert vulns[0].advisory == ("cve-2099-1420", "https://mikrotik.com/supportsec/cve-2099-1420/")


def test_mikrotik_parsers_mini_fuzz():
    import random
    rng = random.Random(2099)
    pieces = ["<li>", "</li>", "<p>", "fixed, since ", "Fixed in ", "7.24", ".2", " (stable)", " (long-term)", " and ",
              ", ", "6.49.21", "introduced in ", "versions before ", "and up", "upgrade to RouterOS ", " or any later",
              "beta5", "9" * 40, "CVE-2099-1", "é", "\x00", "<", ">", "v7 stable - "]
    for _ in range(300):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 30)))
        v = monitor.vuln_from_mikrotik("cve-2099-1499", "CVE-2099-1499", text, "2099-01-09")
        for _product, rng_ in v.affected:
            assert isinstance(monitor.in_range("7.24.1", rng_), bool)
        assert isinstance(monitor.advice(v, {"routeros": "7.24.1"}), str)
