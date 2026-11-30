#!/usr/bin/env python3
"""
Fortinet Security Monitor.

Watches Fortinet's own PSIRT feed (FortiGuard RSS + CSAF advisories) for new
security advisories, with the NVD API as an optional or fallback source. Alerts
are enriched with CISA KEV (known exploited), FIRST EPSS and the affected
versions, filtered by product, severity and installed version, and sent to
Discord and/or any service supported by Apprise.

Notified advisories and CVEs are kept in a small JSON file so that each one is
announced once, plus once more if it is later added to the CISA KEV catalog.

Configuration is read from environment variables (see .env.example).
"""

from __future__ import annotations

import html
import json
import os
import re
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

import requests
from defusedxml import ElementTree

__version__ = "1.2.0"

FORTIGUARD_RSS_URL = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"
CSAF_LINK_TAG = "{https://fortiguard.fortinet.com/rss/ns/csaf}link"
CVE_ORG_URL = "https://cveawg.mitre.org/api/cve/{}"
CALLMEBOT_URL = "https://api.callmebot.com/whatsapp.php"
WHATSAPP_MAX_CHARS = 1500
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
USER_AGENT = f"fortinet-security-monitor/{__version__} (+https://github.com/DerriereT0i/fortinet-security-monitor)"

SOURCES = ("fortiguard", "nvd")

DEFAULT_PRODUCTS = [
    "FortiOS", "FortiGate", "FortiManager", "FortiAnalyzer",
    "FortiSwitch", "FortiProxy", "FortiAP", "FortiClient",
    "FortiWeb", "FortiMail", "FortiSIEM",
]

# Names people use for their device -> product name used in advisories.
PRODUCT_ALIASES = {"fortigate": "fortios"}

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

SEVERITY_EMOJI = {
    "CRITICAL": "\U0001f534",
    "HIGH": "\U0001f7e0",
    "MEDIUM": "\U0001f7e1",
    "LOW": "\U0001f535",
}

SEVERITY_COLOR = {
    "CRITICAL": 0xFF0000,
    "HIGH": 0xFF6600,
    "MEDIUM": 0xFFCC00,
    "LOW": 0x0099FF,
}

WARNING = "⚠️"
HTTP_TIMEOUT = 60
HTTP_ATTEMPTS = 3
BACKOFF_SECONDS = 15
RETRY_STATUS = {403, 429, 500, 502, 503, 504}  # NVD answers 403 when rate-limited
NVD_PAGE_SIZE = 200
EPSS_BATCH = 100
DISCORD_MAX_RETRIES = 3

CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
FG_IR_RE = re.compile(r"FG-IR-[0-9]{2}-[0-9]+", re.IGNORECASE)
FORTIGUARD_URL_RE = re.compile(r"https?://(?:www\.)?fortiguard(?:\.fortinet)?\.com/psirt/(FG-IR-[0-9]{2}-[0-9]+)",
                               re.IGNORECASE)


class ConfigError(Exception):
    """Raised when the configuration is missing or invalid."""


class SourceError(Exception):
    """Raised when a data source cannot be queried."""


# Backwards-compatible name.
NvdError = SourceError


# ── Configuration ─────────────────────────────────────────────────────────────
def _env_bool(env: dict, name: str, default: bool) -> bool:
    raw = env.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name} must be true or false, got '{raw}'")


def _env_int(env: dict, name: str, default: int, low: int, high: int) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got '{raw}'") from exc
    if not low <= value <= high:
        raise ConfigError(f"{name} must be between {low} and {high}")
    return value


def norm_product(name: str) -> str:
    """'FortiAnalyzer Cloud' -> 'fortianalyzercloud', 'FortiGate' -> 'fortios'."""
    key = re.sub(r"[^a-z0-9]", "", name.lower())
    return PRODUCT_ALIASES.get(key, key)


def parse_installed_versions(raw: str) -> dict[str, str]:
    """Parse 'FortiOS=7.4.3, FortiProxy=7.2.1' into {'fortios': '7.4.3', 'fortiproxy': '7.2.1'}."""
    out = {}
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        name, sep, version = part.partition("=")
        if not sep or not name.strip() or not re.fullmatch(r"[0-9]+(\.[0-9]+)*", version.strip()):
            raise ConfigError(f"INSTALLED_VERSIONS entry must look like 'FortiOS=7.4.3', got '{part}'")
        out[norm_product(name)] = version.strip()
    return out


@dataclass
class Config:
    webhook_url: str = ""
    callmebot_phone: str = ""
    callmebot_apikey: str = ""
    notify_urls: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=lambda: ["fortiguard"])
    products: list[str] = field(default_factory=lambda: list(DEFAULT_PRODUCTS))
    installed_versions: dict[str, str] = field(default_factory=dict)
    min_severity: str = "LOW"
    days_back: int = 3
    notify_unscored: bool = False
    send_ok_message: bool = False
    epss: bool = True
    seen_file: str = "seen_cves.json"
    nvd_api_key: str = ""
    dry_run: bool = False
    interval_minutes: int = 0

    @classmethod
    def from_env(cls, env: dict | None = None) -> Config:
        env = dict(os.environ if env is None else env)
        cfg = cls()
        cfg.dry_run = _env_bool(env, "DRY_RUN", False)
        cfg.webhook_url = env.get("DISCORD_WEBHOOK", "").strip()
        cfg.notify_urls = [u for u in re.split(r"[\s,]+", env.get("NOTIFY_URLS", "").strip()) if u]
        cfg.callmebot_phone = env.get("CALLMEBOT_PHONE", "").strip().replace(" ", "")
        cfg.callmebot_apikey = env.get("CALLMEBOT_APIKEY", "").strip()
        if bool(cfg.callmebot_phone) != bool(cfg.callmebot_apikey):
            raise ConfigError("WhatsApp (CallMeBot) needs both CALLMEBOT_PHONE and CALLMEBOT_APIKEY")
        if cfg.callmebot_phone and not re.fullmatch(r"\+?[0-9]{6,15}", cfg.callmebot_phone):
            raise ConfigError("CALLMEBOT_PHONE must be an international number, e.g. +33639980000")
        if not (cfg.webhook_url or cfg.notify_urls or cfg.callmebot_phone or cfg.dry_run):
            raise ConfigError("set at least one channel: DISCORD_WEBHOOK, NOTIFY_URLS or "
                              "CALLMEBOT_PHONE/CALLMEBOT_APIKEY (or DRY_RUN=true to print alerts instead)")
        if cfg.notify_urls and not cfg.dry_run:
            try:
                import apprise  # noqa: F401
            except ImportError as exc:
                raise ConfigError("NOTIFY_URLS needs the optional 'apprise' package (pip install apprise)") from exc

        sources = [s.strip().lower() for s in env.get("SOURCES", "").split(",") if s.strip()]
        if sources:
            unknown = [s for s in sources if s not in SOURCES]
            if unknown:
                raise ConfigError(f"SOURCES accepts {', '.join(SOURCES)}, got '{', '.join(unknown)}'")
            cfg.sources = sources

        products = env.get("WATCHED_PRODUCTS", "").strip()
        if products:
            cfg.products = [p.strip() for p in products.split(",") if p.strip()]
        cfg.installed_versions = parse_installed_versions(env.get("INSTALLED_VERSIONS", ""))

        min_sev = env.get("MIN_SEVERITY", "LOW").strip().upper() or "LOW"
        if min_sev not in SEVERITY_ORDER:
            raise ConfigError(f"MIN_SEVERITY must be one of {', '.join(SEVERITY_ORDER)}, got '{min_sev}'")
        cfg.min_severity = min_sev

        cfg.days_back = _env_int(env, "DAYS_BACK", 3, 1, 120)
        cfg.interval_minutes = _env_int(env, "INTERVAL_MINUTES", 0, 0, 10080)
        cfg.notify_unscored = _env_bool(env, "NOTIFY_UNSCORED", False)
        cfg.send_ok_message = _env_bool(env, "SEND_OK_MESSAGE", False)
        cfg.epss = _env_bool(env, "EPSS", True)
        cfg.seen_file = env.get("SEEN_FILE", "seen_cves.json").strip() or "seen_cves.json"
        cfg.nvd_api_key = env.get("NVD_API_KEY", "").strip()
        return cfg


# ── Seen store ────────────────────────────────────────────────────────────────
def load_seen(path: str) -> dict[str, dict]:
    """Load notified IDs (advisories and CVEs) as {id: {"notified": date, "kev": bool}}.

    The old format (a plain list of CVE IDs) is still accepted.
    """
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, list):
        return {cve_id: {"notified": None, "kev": False} for cve_id in data}
    return {k: dict(v) for k, v in data.items()}


def save_seen(path: str, seen: dict[str, dict]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(dict(sorted(seen.items())), f, indent=2)
        f.write("\n")


# ── Normalised vulnerability ──────────────────────────────────────────────────
@dataclass
class Vuln:
    """One alert unit: a FortiGuard advisory (possibly several CVEs) or a single CVE."""

    id: str
    cves: list[str] = field(default_factory=list)
    title: str = ""
    description: str = ""
    severity: str = "UNKNOWN"
    score: float = 0.0
    published: str = ""
    products: list[str] = field(default_factory=list)
    affected: list[tuple[str, dict]] = field(default_factory=list)  # (normalised product, version range)
    references: list[str] = field(default_factory=list)
    advisory: tuple[str, str] | None = None
    kev: dict | None = None
    source: str = ""

    @property
    def keys(self) -> list[str]:
        return list(dict.fromkeys([self.id, *self.cves]))


def severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


def _severity(score: float, label: str | None) -> str:
    label = (label or "").upper()
    return label if label in SEVERITY_ORDER else severity_from_score(score)


# ── Version ranges ────────────────────────────────────────────────────────────
_VERSION_PART_CAP = 10**18


def _vtuple(version: str) -> tuple[int, ...]:
    """'7.4.3' -> (7, 4, 3). Absurdly long numbers (a malformed feed) are capped instead of
    raising ValueError on Python's integer string conversion limit."""
    parts = (x.lstrip("0") or "0" for x in re.findall(r"[0-9]+", version))
    return tuple(int(x) if len(x) <= 18 else _VERSION_PART_CAP for x in parts)


def _cmp(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def in_range(version: str, rng: dict) -> bool:
    """True if `version` is inside a range dict.

    Keys: all, prefix, exact, start_incl, start_excl, end_incl, end_excl.
    """
    v = _vtuple(version)
    if rng.get("all"):
        return True
    if rng.get("prefix"):
        p = _vtuple(rng["prefix"])
        return v[: len(p)] == p
    if rng.get("exact"):
        return _cmp(v, _vtuple(rng["exact"])) == 0
    checks = (
        ("start_incl", lambda c: c >= 0),
        ("start_excl", lambda c: c > 0),
        ("end_incl", lambda c: c <= 0),
        ("end_excl", lambda c: c < 0),
    )
    for key, ok in checks:
        if rng.get(key) and not ok(_cmp(v, _vtuple(rng[key]))):
            return False
    return True


def parse_csaf_range(text: str) -> dict | None:
    """Parse a Fortinet CSAF version name: '>=7.4.0|<=7.4.11', '8.0.1', '26.2 all versions'."""
    text = text.strip()
    if "/" in text:  # 'FortiOS/>=7.4.0|<=7.4.2' or 'vers:fortios/...'
        text = text.rsplit("/", 1)[-1]
    if not text:
        return None
    if text.lower().endswith("all versions"):
        prefix = text[: -len("all versions")].strip()
        return {"prefix": prefix} if prefix else {"all": True}
    ops = {">=": "start_incl", ">": "start_excl", "<=": "end_incl", "<": "end_excl", "=": "exact", "": "exact"}
    rng = {}
    for token in text.split("|"):
        m = re.match(r"\s*(>=|<=|>|<|=)?\s*v?([0-9]+(?:\.[0-9]+)*)", token)
        if m:
            rng[ops[m.group(1) or ""]] = m.group(2)
    return rng or None


def version_status(vuln: Vuln, installed: dict[str, str]) -> str:
    """Compare the advisory's affected ranges with the installed versions.

    Returns "affected", "not_affected", or "unknown" (no installed version given for
    the affected products, or no version data).
    """
    if not installed:
        return "unknown"
    relevant = [(p, r) for p, r in vuln.affected if p in installed]
    if not relevant:
        return "unknown"
    if any(in_range(installed[p], r) for p, r in relevant):
        return "affected"
    return "not_affected"


# ── HTTP ──────────────────────────────────────────────────────────────────────
def http_get(session, url: str, params: dict | None = None, headers: dict | None = None,
             attempts: int = HTTP_ATTEMPTS, sleep=None, what: str = "request"):
    """GET with retries on timeouts, connection errors, rate limits and 5xx errors.

    Raises SourceError after the last attempt or on a non-retryable error.
    """
    sleep = sleep or time.sleep
    headers = {"User-Agent": USER_AGENT, **(headers or {})}
    last_error = ""
    for attempt in range(attempts):
        if attempt:
            wait = BACKOFF_SECONDS * attempt
            print(f"[WARN] {what}: attempt {attempt}/{attempts} failed ({last_error}), retrying in {wait}s")
            sleep(wait)
        try:
            r = session.get(url, params=params, headers=headers, timeout=HTTP_TIMEOUT)
        except (requests.Timeout, requests.ConnectionError) as exc:
            last_error = type(exc).__name__
            continue
        except requests.RequestException as exc:
            raise SourceError(f"{what} failed: {type(exc).__name__}") from exc
        if r.status_code in RETRY_STATUS:
            last_error = f"HTTP {r.status_code}"
            continue
        if r.status_code >= 400:
            raise SourceError(f"{what} failed: HTTP {r.status_code}")
        return r
    raise SourceError(f"{what} failed after {attempts} attempts: {last_error}")


# ── FortiGuard (RSS + CSAF) ───────────────────────────────────────────────────
def _html_to_text(raw: str) -> str:
    text = html.unescape(re.sub(r"<[^>]+>", " ", raw or ""))
    return re.sub(r"\s+", " ", text).strip()


def vuln_from_csaf(doc: dict) -> Vuln:
    """Build a Vuln from a Fortinet CSAF 2.0 advisory."""
    names: dict[str, tuple[str, str]] = {}

    def walk(branches, product=None):
        for b in branches or []:
            cat, name = b.get("category"), b.get("name", "")
            current = name if cat in ("product_name", "product") else product
            pid = (b.get("product") or {}).get("product_id")
            if pid and current:
                names[pid] = (current, name if cat in ("product_version", "product_version_range") else "")
            walk(b.get("branches"), current)

    walk((doc.get("product_tree") or {}).get("branches"))
    v = Vuln(id="", source="fortiguard", title=(doc.get("document") or {}).get("title", ""))
    products: dict[str, None] = {}
    for item in doc.get("vulnerabilities", []):
        cve = item.get("cve")
        if cve and cve not in v.cves:
            v.cves.append(cve)
        for score in item.get("scores", []):
            for key in ("cvss_v4", "cvss_v3"):
                cvss = score.get(key)
                if cvss:
                    value = float(cvss.get("baseScore", 0.0))
                    if value > v.score:
                        v.score, v.severity = value, _severity(value, cvss.get("baseSeverity"))
        for pid in (item.get("product_status") or {}).get("known_affected", []):
            product, rng_text = names.get(pid, (pid, ""))
            products[product] = None
            rng = parse_csaf_range(rng_text)
            if rng:
                v.affected.append((norm_product(product), rng))
        for ref in item.get("references", []):
            if ref.get("summary") and not v.description:
                v.description = ref["summary"].strip()
            if ref.get("url") and ref["url"] not in v.references:
                v.references.append(ref["url"])
    v.products = list(products)
    release = ((doc.get("document") or {}).get("tracking") or {}).get("initial_release_date", "")
    v.published = release[:10]
    return v


def fetch_fortiguard(cfg: Config, now: datetime | None = None, session=requests, sleep=None) -> list[Vuln]:
    """Advisories published in Fortinet's PSIRT RSS feed during the last `cfg.days_back` days."""
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=cfg.days_back)
    r = http_get(session, FORTIGUARD_RSS_URL, sleep=sleep, what="FortiGuard RSS")
    try:
        root = ElementTree.fromstring(r.content)
    except Exception as exc:  # defusedxml raises several exception types
        raise SourceError(f"FortiGuard RSS is not valid XML: {type(exc).__name__}") from exc

    vulns = []
    for item in root.findall("./channel/item"):
        try:
            published = parsedate_to_datetime(item.findtext("pubDate", ""))
        except (TypeError, ValueError):
            continue
        if published.tzinfo is None:
            published = published.replace(tzinfo=timezone.utc)
        if published < start:
            continue
        link = (item.findtext("link") or "").strip()
        title = (item.findtext("title") or "").strip()
        text = _html_to_text(item.findtext("description") or "")
        m = FG_IR_RE.search(link) or FG_IR_RE.search(title)
        adv_id = m.group(0).upper() if m else title[:40]

        vuln = None
        csaf_url = (item.findtext(CSAF_LINK_TAG) or "").strip()
        if csaf_url:
            try:
                vuln = vuln_from_csaf(http_get(session, csaf_url, attempts=2, sleep=sleep,
                                               what=f"CSAF {adv_id}").json())
            except (SourceError, ValueError, TypeError, AttributeError) as exc:
                print(f"[WARN] CSAF for {adv_id} unusable ({exc}), using the RSS text")
        if vuln is None:
            vuln = Vuln(id="", source="fortiguard")
        for cve in CVE_RE.findall(title + " " + text):
            if cve not in vuln.cves:
                vuln.cves.append(cve)
        vuln.id = adv_id
        vuln.title = title or vuln.title
        vuln.advisory = (adv_id, link or f"https://fortiguard.fortinet.com/psirt/{adv_id}")
        vuln.published = vuln.published or published.strftime("%Y-%m-%d")
        if not vuln.description:
            vuln.description = re.sub(r"^CVSSv3 Score:\s*[0-9.]+\s*", "", text)
            vuln.description = re.sub(r"\s*Revised on .*$", "", vuln.description)
        if not vuln.score:
            m = re.search(r"CVSSv3 Score:\s*([0-9.]+)", text)
            if m:
                vuln.score = float(m.group(1))
                vuln.severity = severity_from_score(vuln.score)
        vulns.append(vuln)
    return vulns


# ── CVE.org (CVE 5 records) ───────────────────────────────────────────────────
def vuln_from_cve5(record: dict) -> Vuln:
    meta = record.get("cveMetadata", {})
    containers = record.get("containers", {})
    cna = containers.get("cna", {})
    cve_id = meta.get("cveId", "")
    v = Vuln(id=cve_id, cves=[cve_id], source="cve.org", title=cna.get("title", ""),
             published=(meta.get("datePublished") or "")[:10])
    v.description = next(
        (d.get("value", "") for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), "")
    for metric in cna.get("metrics", []) + [m for adp in containers.get("adp", []) for m in adp.get("metrics", [])]:
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            cvss = metric.get(key)
            if cvss and float(cvss.get("baseScore", 0.0)) > v.score:
                v.score = float(cvss["baseScore"])
                v.severity = _severity(v.score, cvss.get("baseSeverity"))
    for aff in cna.get("affected", []):
        product = aff.get("product", "")
        if product and product not in v.products:
            v.products.append(product)
        for ver in aff.get("versions", []):
            if ver.get("status") != "affected":
                continue
            start = ver.get("version", "")
            if ver.get("lessThan") or ver.get("lessThanOrEqual"):
                rng = {"start_incl": start if start not in ("0", "*") else ""}
                rng["end_excl" if ver.get("lessThan") else "end_incl"] = ver.get("lessThan") or ver.get(
                    "lessThanOrEqual")
            else:
                rng = {"exact": start} if start not in ("", "*", "0") else {"all": True}
            v.affected.append((norm_product(product), rng))
    v.references = [r.get("url", "") for r in cna.get("references", []) if r.get("url")]
    for url in v.references:
        m = FORTIGUARD_URL_RE.match(url)
        if m:
            v.advisory = (m.group(1).upper(), url)
            break
    return v


def fetch_cve_record(cve_id: str, session=requests, sleep=None) -> dict | None:
    try:
        return http_get(session, CVE_ORG_URL.format(cve_id), attempts=2, sleep=sleep, what=f"CVE.org {cve_id}").json()
    except (SourceError, ValueError) as exc:
        print(f"[WARN] {exc}")
        return None


# ── CISA KEV ──────────────────────────────────────────────────────────────────
def fetch_kev(session=requests, sleep=None) -> dict[str, dict] | None:
    """Fortinet entries of the CISA KEV catalog as {cve: info}, or None if unavailable."""
    try:
        data = http_get(session, KEV_URL, attempts=2, sleep=sleep, what="CISA KEV").json()
    except (SourceError, ValueError) as exc:
        print(f"[WARN] {exc}")
        return None
    return {
        v["cveID"]: {
            "added": v.get("dateAdded"),
            "due": v.get("dueDate"),
            "name": v.get("vulnerabilityName"),
            "description": v.get("shortDescription", ""),
            "ransomware": v.get("knownRansomwareCampaignUse"),
        }
        for v in data.get("vulnerabilities", [])
        if str(v.get("vendorProject", "")).lower() == "fortinet" and v.get("cveID")
    }


# ── NVD (optional / fallback) ─────────────────────────────────────────────────
def fetch_fortinet_cves(cfg: Config, now: datetime | None = None, session=requests, sleep=None) -> list[dict]:
    """Return raw NVD items for Fortinet CVEs modified during the last `cfg.days_back` days."""
    sleep = sleep or time.sleep
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=cfg.days_back)
    headers = {"apiKey": cfg.nvd_api_key} if cfg.nvd_api_key else {}
    results: list[dict] = []
    start_index = 0
    while True:
        params = {
            "keywordSearch": "fortinet",
            "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "lastModEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": NVD_PAGE_SIZE,
            "startIndex": start_index,
        }
        r = http_get(session, NVD_URL, params=params, headers=headers, sleep=sleep, what="NVD")
        try:
            data = r.json()
        except ValueError as exc:
            raise SourceError("NVD returned invalid JSON") from exc
        page = data.get("vulnerabilities", [])
        results.extend(page)
        total = int(data.get("totalResults", len(results)))
        start_index += len(page)
        if not page or start_index >= total:
            return results
        sleep(6 if not cfg.nvd_api_key else 1)  # NVD public rate limit


def parse_severity(cve_item: dict) -> tuple[str, float]:
    """(severity, score) of an NVD item, preferring CVSS v4.0 > v3.1 > v3.0 > v2."""
    metrics = cve_item.get("cve", {}).get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entry = next((m for m in entries if m.get("type") == "Primary"), entries[0])
        cvss = entry.get("cvssData", {})
        score = float(cvss.get("baseScore", 0.0))
        return _severity(score, cvss.get("baseSeverity") or entry.get("baseSeverity")), score
    return "UNKNOWN", 0.0


def cpe_matches(cve_item: dict) -> list[dict]:
    """Every cpeMatch entry of an NVD 2.0 item (configurations[].nodes[].cpeMatch[])."""
    out = []
    for config in cve_item.get("cve", {}).get("configurations", []):
        for node in config.get("nodes", []):
            out.extend(m for m in node.get("cpeMatch", []) if m.get("criteria"))
    return out


def vuln_from_nvd(cve_item: dict) -> Vuln:
    cve = cve_item.get("cve", {})
    cve_id = cve.get("id", "")
    severity, score = parse_severity(cve_item)
    v = Vuln(id=cve_id, cves=[cve_id], source="nvd", severity=severity, score=score,
             published=cve.get("published", "")[:10])
    v.description = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    keys = {"versionStartIncluding": "start_incl", "versionStartExcluding": "start_excl",
            "versionEndIncluding": "end_incl", "versionEndExcluding": "end_excl"}
    for match in cpe_matches(cve_item):
        parts = match["criteria"].split(":")
        if len(parts) < 6:
            continue
        product = parts[4]
        name = product.replace("_", " ").title()
        if name not in v.products:
            v.products.append(name)
        if not match.get("vulnerable", True):
            continue
        if parts[5] not in ("*", "-", ""):
            rng = {"exact": parts[5]}
        else:
            rng = {short: match[long] for long, short in keys.items() if match.get(long)} or {"all": True}
        v.affected.append((norm_product(product), rng))
    v.references = [r.get("url", "") for r in cve.get("references", []) if r.get("url")]
    for url in v.references:
        m = FORTIGUARD_URL_RE.match(url)
        if m:
            v.advisory = (m.group(1).upper(), f"https://fortiguard.fortinet.com/psirt/{m.group(1).upper()}")
            break
    if cve.get("cisaExploitAdd"):
        v.kev = {"added": cve.get("cisaExploitAdd"), "due": cve.get("cisaActionDue"),
                 "name": cve.get("cisaVulnerabilityName")}
    return v


# ── Collection and filters ────────────────────────────────────────────────────
def collect(cfg: Config, now: datetime | None = None, session=requests, sleep=None) -> list[Vuln]:
    """Query the configured sources. Falls back to NVD if FortiGuard fails.

    Raises SourceError only when every source failed.
    """
    vulns: list[Vuln] = []
    covered: set[str] = set()
    sources = list(cfg.sources)
    errors = []

    def add(v: Vuln) -> None:
        if v.cves and all(c in covered for c in v.cves):
            return
        covered.update(v.cves)
        vulns.append(v)

    if "fortiguard" in sources:
        try:
            found = fetch_fortiguard(cfg, now=now, session=session, sleep=sleep)
            print(f"[FortiGuard] {len(found)} advisory(ies) published in the last {cfg.days_back} day(s).")
            for v in found:
                add(v)
        except SourceError as exc:
            errors.append(str(exc))
            print(f"[WARN] {exc}")
            if "nvd" not in sources:
                print("[WARN] Falling back to NVD.")
                sources.append("nvd")
    if "nvd" in sources:
        try:
            items = fetch_fortinet_cves(cfg, now=now, session=session, sleep=sleep)
            print(f"[NVD] {len(items)} Fortinet CVE(s) updated in the last {cfg.days_back} day(s).")
            for item in items:
                add(vuln_from_nvd(item))
        except SourceError as exc:
            errors.append(str(exc))
            print(f"[WARN] {exc}")
    if errors and len(errors) >= len(sources):
        raise SourceError("; ".join(errors))
    return vulns


def is_watched(vuln: Vuln, products: list[str]) -> bool:
    """True if the advisory concerns one of the watched products."""
    if not products:
        return True
    names = {norm_product(p) for p in vuln.products} | {p for p, _ in vuln.affected}
    text = " ".join([vuln.title, vuln.description, *vuln.products]).lower()
    return any(norm_product(p) in names or p.lower() in text for p in products)


def should_notify(severity: str, cfg: Config) -> bool:
    if severity not in SEVERITY_ORDER:
        return cfg.notify_unscored
    return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[cfg.min_severity]


def fetch_epss(cve_ids: list[str], session=requests) -> dict[str, tuple[float, float]]:
    """{cve_id: (EPSS probability, percentile)} from FIRST. Never raises: EPSS is optional."""
    out: dict[str, tuple[float, float]] = {}
    for i in range(0, len(cve_ids), EPSS_BATCH):
        batch = cve_ids[i:i + EPSS_BATCH]
        try:
            r = session.get(EPSS_URL, params={"cve": ",".join(batch)},
                            headers={"User-Agent": USER_AGENT}, timeout=20)
            r.raise_for_status()
            for row in r.json().get("data", []):
                out[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            print(f"[WARN] EPSS lookup failed: {type(exc).__name__}")
    return out


# ── Alerts ────────────────────────────────────────────────────────────────────
@dataclass
class Alert:
    title: str
    body: str
    embed: dict | None = None


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def build_alert(vuln: Vuln, epss: tuple[float, float] | None = None, version: str = "unknown",
                kev_update: bool = False, now: datetime | None = None) -> Alert:
    now = now or datetime.now(timezone.utc)
    prefix = f"{WARNING} NOW EXPLOITED " if kev_update else ""
    title = f"{prefix}{SEVERITY_EMOJI.get(vuln.severity, chr(0x26AA))} [{vuln.severity}] {vuln.id}"
    if vuln.title and vuln.title not in vuln.id:
        title += f" — {vuln.title}"
    title = _truncate(title, 256)

    fields = [
        ("CVSS", str(vuln.score) if vuln.score else "not scored yet", True),
        ("EPSS", f"{epss[0]:.1%} (top {100 - epss[1] * 100:.1f}%)" if epss else "N/A", True),
        ("Published", vuln.published or "N/A", True),
    ]
    if vuln.cves and vuln.cves != [vuln.id]:
        fields.append(("CVE", ", ".join(vuln.cves[:10]) + (" ..." if len(vuln.cves) > 10 else ""), False))
    if vuln.kev:
        fields.append(("CISA KEV", f"{WARNING} Known exploited, added {vuln.kev.get('added')}, "
                                   f"fix due {vuln.kev.get('due') or 'N/A'}", False))
    if version != "unknown":
        fields.append(("Your version", "AFFECTED" if version == "affected" else "not affected", True))
    if vuln.advisory:
        fields.append(("FortiGuard", f"[{vuln.advisory[0]}]({vuln.advisory[1]})", True))
    fields.append(("Products", ", ".join(vuln.products[:8]) or "N/A", False))
    refs = [u for u in vuln.references if not vuln.advisory or u != vuln.advisory[1]][:3]
    if refs:
        fields.append(("References", "\n".join(f"- {u}" for u in refs), False))

    if vuln.advisory:
        url = vuln.advisory[1]
    else:
        url = f"https://nvd.nist.gov/vuln/detail/{vuln.cves[0] if vuln.cves else vuln.id}"
    desc = _truncate(vuln.description or "No description available.", 350)
    embed = {
        "title": title,
        "url": url,
        "description": desc,
        "color": 0x8B0000 if vuln.kev else SEVERITY_COLOR.get(vuln.severity, 0x808080),
        "fields": [{"name": n, "value": _truncate(v, 1024), "inline": i} for n, v, i in fields],
        "footer": {"text": f"{vuln.source} • {now.strftime('%Y-%m-%d %H:%M UTC')}"},
    }
    body = desc + "\n" + "\n".join(f"{n}: {v}" for n, v, _ in fields if n != "References") + f"\n{url}"
    return Alert(title=title, body=body, embed=embed)


def post_discord(cfg: Config, payload: dict, session=requests, sleep=time.sleep) -> None:
    """Post to the webhook, retrying on rate limits (HTTP 429). Errors never include the webhook URL."""
    for _attempt in range(DISCORD_MAX_RETRIES + 1):
        try:
            r = session.post(cfg.webhook_url, json=payload, timeout=10)
        except requests.RequestException as exc:
            raise requests.RequestException(f"Discord request failed: {type(exc).__name__}") from None
        if r.status_code == 429:
            try:
                wait = float(r.json().get("retry_after", 1.0))
            except ValueError:
                wait = 1.0
            sleep(min(wait, 30.0))
            continue
        if r.status_code >= 400:
            raise requests.HTTPError(f"Discord returned HTTP {r.status_code}")
        return
    raise requests.HTTPError("Discord rate limit: too many retries")


def post_apprise(cfg: Config, alert: Alert) -> None:
    try:
        import apprise
    except ImportError as exc:  # pragma: no cover - checked in Config.from_env
        raise ConfigError("NOTIFY_URLS needs the optional 'apprise' package (pip install apprise)") from exc
    apobj = apprise.Apprise()
    for url in cfg.notify_urls:
        apobj.add(url)
    if not apobj.notify(title=alert.title, body=alert.body):
        raise requests.RequestException("Apprise could not deliver the notification to every service")


def whatsapp_text(alert: Alert) -> str:
    """WhatsApp message: bold title, then the plain-text body, within CallMeBot's practical limit."""
    text = f"*{alert.title}*\n{alert.body}" if alert.body != alert.title else alert.title
    return _truncate(text, WHATSAPP_MAX_CHARS)


def post_callmebot(cfg: Config, alert: Alert, session=requests) -> None:
    """Send a WhatsApp message through CallMeBot. Errors never include the phone number or API key."""
    params = {"phone": cfg.callmebot_phone, "apikey": cfg.callmebot_apikey, "text": whatsapp_text(alert)}
    try:
        r = session.get(CALLMEBOT_URL, params=params, headers={"User-Agent": USER_AGENT}, timeout=30)
    except requests.RequestException as exc:
        raise requests.RequestException(f"CallMeBot request failed: {type(exc).__name__}") from None
    if r.status_code >= 400:
        raise requests.HTTPError(f"CallMeBot returned HTTP {r.status_code}")
    if re.search(r"apikey is invalid|error", r.text or "", re.IGNORECASE):
        raise requests.HTTPError("CallMeBot refused the message (check the phone number and API key)")


def send_alert(cfg: Config, alert: Alert, session=requests) -> None:
    """Send an alert to every configured channel. Raises requests.RequestException on failure."""
    if cfg.dry_run:
        print("[DRY RUN] " + json.dumps({"title": alert.title, "body": alert.body})[:600])
        return
    if cfg.webhook_url:
        payload = {"embeds": [alert.embed]} if alert.embed else {"content": alert.title}
        post_discord(cfg, payload, session=session)
    if cfg.notify_urls:
        post_apprise(cfg, alert)
    if cfg.callmebot_phone:
        post_callmebot(cfg, alert, session=session)


# ── Main ──────────────────────────────────────────────────────────────────────
def run(cfg: Config, session=requests, now: datetime | None = None) -> int:
    """Run one scan. Returns the process exit code."""
    now = now or datetime.now(timezone.utc)
    window_start = (now - timedelta(days=cfg.days_back)).strftime("%Y-%m-%d")
    seen = load_seen(cfg.seen_file)
    try:
        vulns = collect(cfg, now=now, session=session)
    except SourceError as exc:
        print(f"[ERROR] every source failed: {exc}")
        return 1

    kev = fetch_kev(session=session)
    if kev is not None:
        for v in vulns:
            hit = next((kev[c] for c in v.cves if c in kev), None)
            v.kev = hit or v.kev
        # Fortinet CVEs recently added to KEV that no advisory of the window covers.
        covered = {c for v in vulns for c in v.cves}
        for cve_id, info in sorted(kev.items()):
            if (info.get("added") or "") >= window_start and cve_id not in covered:
                record = fetch_cve_record(cve_id, session=session)
                v = vuln_from_cve5(record) if record else Vuln(
                    id=cve_id, cves=[cve_id], title=info.get("name") or "", description=info.get("description", ""))
                v.kev, v.source = info, "cisa-kev"
                vulns.append(v)

    to_send: list[tuple[Vuln, str, bool]] = []  # (vuln, version status, kev update)
    skipped = 0
    for v in vulns:
        known = [k for k in v.keys if k in seen]
        if known:
            if v.kev and not any(seen[k].get("kev") for k in known):
                if (v.kev.get("added") or "") >= window_start:
                    to_send.append((v, version_status(v, cfg.installed_versions), True))
                    continue
                for k in known:  # added to KEV long ago: just remember it
                    seen[k]["kev"] = True
            skipped += 1
            continue
        if not is_watched(v, cfg.products):
            print(f"[SKIP] {v.id}: product not watched")
            skipped += 1
            continue
        if not v.kev and not should_notify(v.severity, cfg):
            print(f"[SKIP] {v.id}: severity {v.severity} below threshold")
            skipped += 1
            continue
        version = version_status(v, cfg.installed_versions)
        if version == "not_affected":
            print(f"[SKIP] {v.id}: installed version not affected")
            skipped += 1
            continue
        to_send.append((v, version, False))

    all_cves = list(dict.fromkeys(c for v, _, _ in to_send for c in v.cves))
    epss = fetch_epss(all_cves, session=session) if cfg.epss and all_cves else {}

    new_count = errors = 0
    today = now.strftime("%Y-%m-%d")
    for v, version, kev_update in to_send:
        scores = [epss[c] for c in v.cves if c in epss]
        alert = build_alert(v, max(scores) if scores else None, version, kev_update, now=now)
        try:
            send_alert(cfg, alert, session=session)
        except requests.RequestException as exc:
            print(f"[ERROR] notification for {v.id}: {exc}")
            errors += 1
            continue
        for k in v.keys:
            entry = seen.setdefault(k, {"notified": today})
            entry["kev"] = bool(v.kev)
        new_count += 1
        print(f"[OK] Notified {v.id}{' (now in KEV)' if kev_update else ''}")
        time.sleep(0 if cfg.dry_run else 1)

    save_seen(cfg.seen_file, seen)
    print(f"\nSummary: {new_count} notified, {skipped} skipped, {errors} error(s).")

    if new_count == 0 and errors == 0 and cfg.send_ok_message:
        title = f"✅ Fortinet scan OK: nothing new in the last {cfg.days_back} day(s) ({len(seen)} IDs tracked)."
        try:
            send_alert(cfg, Alert(title=title, body=title), session=session)
        except requests.RequestException as exc:
            print(f"[ERROR] summary notification: {exc}")
            errors += 1
    return 1 if errors else 0


def main() -> int:
    try:
        cfg = Config.from_env()
        if not cfg.interval_minutes:
            return run(cfg)
        print(f"[LOOP] Scanning every {cfg.interval_minutes} minute(s). Stop with Ctrl+C.")
        while True:
            run(cfg)
            time.sleep(cfg.interval_minutes * 60)
    except ConfigError as exc:
        print(f"[CONFIG] {exc}")
        return 2
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
