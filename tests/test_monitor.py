"""Tests for monitor.py. All network calls are faked: no request leaves the machine.

All data below is fictitious (CVE-2099-*, FG-IR-99-*, example.invalid).
"""

import dataclasses
import json
import re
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

    def post(self, url, json=None, timeout=None):
        self.posts.append(json)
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
    assert embed["footer"]["text"] == "Fortinet Security Monitor"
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
