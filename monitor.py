#!/usr/bin/env python3
"""
Security Monitor.

Watches the official security advisories of network, security and storage vendors
(Check Point, Cisco, Citrix, Cohesity, Fortinet, MikroTik, Palo Alto Networks, QNAP,
Sophos, Stormshield, Synology, Ubiquiti UniFi, Veeam, VMware, WatchGuard, Zyxel), from each vendor's
own feed or, for vendors without one, from the CVE records the vendor publishes as CVE
Numbering Authority, with the NVD API as an optional or fallback source. Alerts
are enriched with CISA KEV (known exploited), FIRST EPSS and the affected
versions, filtered by product, severity and installed version, and sent to
Discord and/or any service supported by Apprise.

The vendors to watch are chosen with the VENDORS setting (fortinet when it is not set):
each vendor of the registry brings its official advisory source, its NVD keyword,
its CISA KEV vendor name and its default products.

Notified advisories and CVEs are kept in a small JSON file so that each one is
announced once, plus once more if it is later added to the CISA KEV catalog.

Configuration is read from environment variables (see .env.example).
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import sys
import tempfile
import time
import traceback
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any

import requests
from defusedxml import ElementTree

__version__ = "2.2.0"

FORTIGUARD_RSS_URL = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"
CSAF_LINK_TAG = "{https://fortiguard.fortinet.com/rss/ns/csaf}link"
CVE_ORG_URL = "https://cveawg.mitre.org/api/cve/{}"
CALLMEBOT_URL = "https://api.callmebot.com/whatsapp.php"
WHATSAPP_MAX_CHARS = 1500
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
USER_AGENT = f"security-monitor/{__version__} (+https://github.com/DerriereT0i/fortinet-security-monitor)"

SOURCES = ("vendor", "nvd")
SOURCE_ALIASES = {"fortiguard": "vendor"}  # former name of the official vendor source
VENDOR_ALIASES = {  # other names accepted in VENDORS
    "ubiquiti": "unifi", "broadcom": "vmware", "check point": "checkpoint", "check-point": "checkpoint",
    "netscaler": "citrix",
    "palo alto": "paloalto", "palo-alto": "paloalto", "paloaltonetworks": "paloalto",
    "palo alto networks": "paloalto",
}

DEFAULT_PRODUCTS = [
    "FortiOS", "FortiGate", "FortiManager", "FortiAnalyzer",
    "FortiSwitch", "FortiProxy", "FortiAP", "FortiClient",
    "FortiWeb", "FortiMail", "FortiSIEM",
]

# Names people use for their device -> product name used in advisories (Fortinet).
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
DISCORD_RETRY_STATUS = {500, 502, 503, 504}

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
    """'FortiAnalyzer Cloud' -> 'fortianalyzercloud', 'FortiGate' -> 'fortios' (aliases of every vendor)."""
    key = re.sub(r"[^a-z0-9]", "", name.lower())
    for vendor in VENDORS_REGISTRY.values():
        if key in vendor.aliases:
            return vendor.aliases[key]
    return key


INSTALLED_VERSION_RE = re.compile(
    r"[Rr]?[0-9]+(\.[0-9]+)*[A-Za-z]?(_[Uu][0-9]+)?(-[A-Za-z]{0,7}[0-9]+(\.[0-9]+)?){0,2}"
    # 7.4.3, 7.2.2-72806-3, 11.1.4-h7, Cohesity 6.8.1_u4 and 6.5.1d-hotfix10, NetScaler 14.1-43.50,
    # Check Point R81.20-99 (release and Jumbo Hotfix take)
    r"|[A-Za-z]?[0-9]+(\.[0-9]+)*[A-Za-z]{0,3}(\([0-9A-Za-z.]+\)[A-Za-z0-9]*)?( ?([Pp]atch|p) ?[0-9]+)?"
    # Cisco: 17.9.4a, 15.2(4)M3, 10.3(4a), X15.5.3, 3.1.0 Patch 1; Zyxel: 2.90(AAHK.2)C0
)


def parse_installed_versions(raw: str) -> dict[str, str]:
    """Parse 'FortiOS=7.4.3, FortiProxy=7.2.1' into {'fortios': '7.4.3', 'fortiproxy': '7.2.1'}.
    A version is numbers separated by dots, then at most two '-number' parts (Synology: 7.2.2-72806-3), each
    possibly starting with letters (PAN-OS hotfix: 11.1.4-h7), and Cohesity's 6.8.1_u4. Cisco releases are
    accepted as Cisco writes them (17.9.4a, 15.2(4)M3, X15.5.3, 3.1.0 Patch 1)."""
    out = {}
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        name, sep, version = part.partition("=")
        if not sep or not name.strip() or not INSTALLED_VERSION_RE.fullmatch(version.strip()):
            raise ConfigError(f"INSTALLED_VERSIONS entry must look like 'FortiOS=7.4.3', 'DSM=7.2.2-72806-3' or "
                              f"'PAN-OS=11.1.4-h7' or 'IOS XE=17.9.4a', "
                              f"got '{part}'")
        out[norm_product(name)] = re.sub(r"\s+", " ", version.strip()).lower()
    return out


@dataclass
class Config:
    webhook_url: str = ""
    callmebot_phone: str = ""
    callmebot_apikey: str = ""
    notify_urls: list[str] = field(default_factory=list)
    vendors: list[str] = field(default_factory=lambda: ["fortinet"])
    sources: list[str] = field(default_factory=lambda: ["vendor"])
    products: list[str] = field(default_factory=lambda: list(DEFAULT_PRODUCTS))
    installed_versions: dict[str, str] = field(default_factory=dict)
    min_severity: str = "LOW"
    days_back: int = 3
    notify_unscored: bool = False
    send_ok_message: bool = False
    epss: bool = True
    seen_file: str = "seen_cves.json"
    nvd_api_key: str = ""
    cisco_client_id: str = ""
    cisco_client_secret: str = ""
    dry_run: bool = False
    interval_minutes: int = 0
    language: str = "en"
    digest_threshold: int = 5
    seen_retention_days: int = 365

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

        vendors = list(dict.fromkeys(VENDOR_ALIASES.get(v.strip().lower(), v.strip().lower())
                                     for v in env.get("VENDORS", "").split(",") if v.strip()))
        if vendors:
            unknown = [v for v in vendors if v not in VENDORS_REGISTRY]
            if unknown:
                raise ConfigError(f"VENDORS accepts {', '.join(VENDORS_REGISTRY)}, got '{', '.join(unknown)}'")
            cfg.vendors = vendors

        sources = [s.strip().lower() for s in env.get("SOURCES", "").split(",") if s.strip()]
        if sources:
            unknown = [s for s in sources if s not in SOURCES and s not in SOURCE_ALIASES]
            if unknown:
                raise ConfigError(f"SOURCES accepts {', '.join(SOURCES)} (fortiguard = vendor), "
                                  f"got '{', '.join(unknown)}'")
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
        cfg.cisco_client_id = env.get("CISCO_CLIENT_ID", "").strip()
        cfg.cisco_client_secret = env.get("CISCO_CLIENT_SECRET", "").strip()
        if bool(cfg.cisco_client_id) != bool(cfg.cisco_client_secret):
            raise ConfigError("the Cisco openVuln API needs both CISCO_CLIENT_ID and CISCO_CLIENT_SECRET")
        lang = env.get("ALERT_LANGUAGE", "en").strip().lower() or "en"
        if lang not in TEXTS:
            raise ConfigError(f"ALERT_LANGUAGE must be one of {', '.join(TEXTS)}, got '{lang}'")
        cfg.language = lang
        cfg.digest_threshold = _env_int(env, "DIGEST_THRESHOLD", 5, 0, 1000)
        cfg.seen_retention_days = _env_int(env, "SEEN_RETENTION_DAYS", 365, 0, 36500)
        if cfg.seen_retention_days and cfg.seen_retention_days <= cfg.days_back:
            raise ConfigError("SEEN_RETENTION_DAYS must be 0 (keep everything) or greater than DAYS_BACK, "
                              "otherwise advisories would be notified again")
        return cfg


# ── Seen store ────────────────────────────────────────────────────────────────
def load_seen(path: str) -> dict[str, dict]:
    """Load notified IDs (advisories and CVEs) as {id: {"notified": date, "kev": bool}}.

    The old format (a plain list of CVE IDs) is still accepted.
    """
    if not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list):
            return {str(cve_id): {"notified": None, "kev": False} for cve_id in data}
        if not isinstance(data, dict):
            raise ValueError("not a JSON object")
    except (ValueError, UnicodeDecodeError) as exc:
        # A damaged file must not stop every later run: keep a copy and start again from an empty memory.
        backup = path + ".corrupt"
        try:
            os.replace(path, backup)
            kept = f"kept as {backup}"
        except OSError:
            kept = "could not be moved aside"
        print(f"[WARN] {path} is unreadable ({type(exc).__name__}), {kept}; starting with an empty memory. "
              "Advisories of the look-back window may be notified again.")
        return {}
    return {k: dict(v) if isinstance(v, dict) else {"notified": None, "kev": False} for k, v in data.items()}


def save_seen(path: str, seen: dict[str, dict]) -> None:
    """Write the file in one step (temporary file, then rename): a crash never leaves it half-written."""
    folder = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".seen-", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(dict(sorted(seen.items())), f, indent=2)
            f.write("\n")
        # mkstemp creates the file for its owner only: give it the usual rights of a new file again.
        umask = os.umask(0)
        os.umask(umask)
        os.chmod(tmp, 0o666 & ~umask)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def prune_seen(seen: dict[str, dict], retention_days: int, now: datetime) -> int:
    """Forget the IDs notified more than `retention_days` days ago (0 = keep everything). Returns the
    number of IDs removed. Entries without a usable date (old file format) get today's date, so that
    they expire one retention period from now."""
    if not retention_days:
        return 0
    today = now.strftime("%Y-%m-%d")
    limit = (now - timedelta(days=retention_days)).strftime("%Y-%m-%d")
    expired = []
    for key, entry in seen.items():
        date = entry.get("notified")
        if not isinstance(date, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", date):
            entry["notified"] = today
        elif date < limit:
            expired.append(key)
    for key in expired:
        del seen[key]
    return len(expired)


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
    fixes: list[dict] = field(default_factory=list)  # {product, name, branch, fixed, upcoming, text}
    vendor: str = "fortinet"  # key in VENDORS_REGISTRY
    cvss_vector: str = ""  # CVSS vector of the most severe issue, when the source gives it

    @property
    def keys(self) -> list[str]:
        return list(dict.fromkeys([self.id, *self.cves]))


def _score(value) -> float:
    """A CVSS base score as a float between 0 and 10; 0.0 for anything else (malformed feed)."""
    try:
        score = float(value)
    except (TypeError, ValueError):
        return 0.0
    return score if 0.0 <= score <= 10.0 else 0.0  # also rejects NaN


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
    """'7.4.3' -> (7, 4, 3); '7.2-64570-4' -> (7, 2, 0, 64570, 4); '6.1.1c' -> (6, 1, 1, 3). Absurdly long numbers
    (a malformed feed) are capped instead of raising ValueError on Python's integer string conversion limit."""
    head, hyphen, tail = version.partition("-")
    numbers = re.findall(r"[0-9]+", head)
    letter = re.search(r"[0-9]([a-z])$", head.lower())
    if letter:  # '6.1.1c' (Cohesity): a final letter comes after the bare release, 'a' first
        numbers.append(str(ord(letter.group(1)) - 96))
    if hyphen:
        # Synology writes the first release of a branch without a third number ('7.2-64570' is 7.2.0, build
        # 64570): pad it, so that it sorts before '7.2.1-69057' instead of after.
        numbers += ["0"] * (3 - len(numbers)) + re.findall(r"[0-9]+", tail)
    parts = (x.lstrip("0") or "0" for x in numbers)
    return tuple(int(x) if len(x) <= 18 else _VERSION_PART_CAP for x in parts)


def _cmp(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def in_range(version: str, rng: dict) -> bool:
    """True if `version` is inside a range dict.

    Keys: all, prefix, exact, literal (a release written exactly so, e.g. Cisco's 15.2(4)M3), start_incl,
    start_excl, end_incl, end_excl.
    """
    if rng.get("all"):
        return True
    if rng.get("literal"):
        return cisco_literal(version) == cisco_literal(rng["literal"])
    v = _vtuple(version)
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
        if not rng.get(key):
            continue
        bound = _vtuple(rng[key])
        # 'Up to 12.3.2 included' includes the builds of 12.3.2 (12.3.2.4165): compare on the bound's length.
        mine = v[: len(bound)] if key == "end_incl" and bound and len(v) > len(bound) else v
        if not ok(_cmp(mine, bound)):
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
    text = html.unescape(re.sub(r"<[^<>]+>", " ", raw or ""))  # [^<>]: linear time on a run of '<'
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
                    value = _score(cvss.get("baseScore"))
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
        for rem in item.get("remediations", []):
            for fix in parse_remediation(rem.get("details", "")):
                if fix not in v.fixes:
                    v.fixes.append(fix)
    v.products = list(products)
    release = ((doc.get("document") or {}).get("tracking") or {}).get("initial_release_date", "")
    v.published = release[:10]
    return v


REMEDIATION_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z][\w\- ]*?)\s+(?P<branch>[0-9]+(?:\.[0-9]+)*)\s*:\s*(?P<text>.+?)\s*$")


def parse_remediation(details: str) -> list[dict]:
    """Parse Fortinet remediation lines such as 'FortiOS 7.4: Upgrade to 7.4.4 or above'."""
    fixes = []
    for line in (details or "").splitlines():
        m = REMEDIATION_RE.match(line)
        if not m:
            continue
        text = m.group("text")
        version = re.search(r"([0-9]+\.[0-9]+(?:\.[0-9]+)*)", text)
        fixes.append({
            "product": norm_product(m.group("name")),
            "name": m.group("name").strip(),
            "branch": m.group("branch"),
            "fixed": version.group(1) if version else None,
            "upcoming": "upcoming" in text.lower(),
            "text": re.sub(r"\s+", " ", text),
        })
    return fixes


def fixes_from_ranges(vuln: Vuln) -> list[dict]:
    """Derive fixed versions from 'affected before X' ranges (CVE.org, NVD)."""
    fixes = []
    names = {norm_product(n): n for n in vuln.products}
    for product, rng in vuln.affected:
        fixed = rng.get("end_excl")
        if fixed:
            branch = ".".join(re.findall(r"[0-9]+", fixed.partition("-")[0])[:2])  # '14.1-47.46' -> '14.1'
            fixes.append({"product": product, "name": names.get(product, product), "branch": branch,
                          "fixed": fixed, "upcoming": False, "text": ""})
    return fixes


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
                vuln.score = _score(m.group(1))
                vuln.severity = severity_from_score(vuln.score)
        vulns.append(vuln)
    return vulns


# ── Ubiquiti (Security Advisory Bulletins RSS) ────────────────────────────────
UBIQUITI_RSS_URL = "https://community.ui.com/rss/releases/Security/f3f45fa2-1784-4594-b48d-28baf317b208"
UBIQUITI_BULLETIN_RE = re.compile(r"Security[\s-]+Advisory[\s-]+Bulletin[\s-]+([0-9]{1,6})", re.IGNORECASE)
UBIQUITI_URL_RE = re.compile(r"https?://community\.ui\.com/releases/Security-Advisory-Bulletin-([0-9]{1,6})",
                             re.IGNORECASE)

# Normalised names of Ubiquiti products and devices (UniFi, UISP, airMAX, EdgeMAX...).
UNIFI_PRODUCT_PREFIXES = (
    "unifi", "ubiquiti", "udm", "udr", "udw", "ucg", "uck", "unvr", "unas", "envr", "efg", "efcore", "express",
    "ubb", "udb", "airmax", "airfiber", "airos", "ltu", "edgemax", "edgeswitch", "edgerouter", "edgeos", "uisp",
    "wifiman", "uid", "solarpoint", "solarswitch", "ucrm", "dreammachine", "dreamrouter", "dreamwall",
    "cloudgateway", "cloudkey", "uxg",
)

# Device families named in some bulletins ('Dream Machines, Cloud Gateways...') -> the models they cover,
# so that WATCHED_PRODUCTS=UDM-Pro or INSTALLED_VERSIONS=UDM-Pro=... also match those bulletins.
UNIFI_FAMILIES = {
    "dreammachines": ("UDM", "UDM-Pro", "UDM-SE", "UDM-Pro-Max", "UDM-Beast"),
    "dreamrouters": ("UDR", "UDR7", "UDR-5G"),
    "dreamwall": ("UDW",),
    "enterprisefirewalls": ("EFG", "EF-Core"),
    "cloudgateways": ("UCG-Ultra", "UCG-Max", "UCG-Fiber", "UCG-Industrial", "UXG-Pro", "UXG-Lite", "UXG-Max",
                      "UXG-Enterprise"),
    "unifigateways": ("UCG-Ultra", "UCG-Max", "UCG-Fiber", "UCG-Industrial", "UXG-Pro", "UXG-Lite", "UXG-Max",
                      "UXG-Enterprise"),
    "cloudkeys": ("UCK", "UCK-G2", "UCK-G2-Plus", "UCKP", "UCK-Enterprise"),
    "networkvideorecorders": ("UNVR", "UNVR-Pro", "UNVR-Instant", "UNVR-G2", "UNVR-G2-Pro"),
    "enterprisenetworkvideorecorders": ("ENVR", "ENVR-Core"),
}

_UNIFI_FLAW_RE = re.compile(r"\bexploit\s+(?:a\s+series\s+of\s+|an?\s+|the\s+)?(?:authenticated\s+)?(.{4,90}?)\s+"
                            r"vulnerabilit", re.IGNORECASE)

# Short names people use -> product name used in the bulletins (UniFi).
UNIFI_ALIASES = {
    "unifinetwork": "unifinetworkapplication",
    "unifiprotect": "unifiprotectapplication",
    "unifiaccess": "unifiaccessapplication",
    "unifitalk": "unifitalkapplication",
    "unificonnect": "unificonnectapplication",
}

_UNIFI_SUMMARY_RE = re.compile(r"^summary\s+[0-9]+\s+of\s+[0-9]+$", re.IGNORECASE)
_UNIFI_SECTION_RE = re.compile(
    r"^(affected products?|affected versions?|mitigations?|impact|reference links?|references?|notes?)\s*:\s*(.*)$",
    re.IGNORECASE)
_UNIFI_HEADER_RE = re.compile(r"^(?:overview$|(?:published|updated|version|revision)\s*:|security advisory bulletin\b)",
                              re.IGNORECASE)
_UNIFI_RANGE_RE = re.compile(
    r"\(\s*(?:versions?\s*|v)?([0-9]+(?:\.[0-9]+)*)\s*"
    r"(?:(and\s+(?:earlier|prior|older|below|lower))|(?:through|thru|to|-|–)\s*v?([0-9]+(?:\.[0-9]+)*))?\s*\)",
    re.IGNORECASE)
_UNIFI_UPDATE_RE = re.compile(r"\bupdate\s+(?:your\s+|the\s+)?(.+?)\s+to\s+(?:version\s+)?v?[0-9]+\.[0-9]",
                              re.IGNORECASE)
_UNIFI_UPDATE_BARE_RE = re.compile(r"\bupdate\s+(?:your\s+|the\s+)?(.+?)\s+(?:version\s+)?v?[0-9]+\.[0-9]",
                                   re.IGNORECASE)
_UNIFI_FIXED_RE = re.compile(r"\bversion\s+v?([0-9]+(?:\.[0-9]+)+)", re.IGNORECASE)
_UNIFI_NUMBER_RE = re.compile(r"\b([0-9]+(?:\.[0-9]+)+)\b")
_UNIFI_SCORE_RE = re.compile(r"base\s+score\s*:?\s*([0-9]{1,2}(?:\.[0-9])?)\s*\(?\s*([a-z]+)?", re.IGNORECASE)
_UNIFI_VECTOR_RE = re.compile(r"\b(CVSS:[0-9.]+/[A-Za-z0-9:/]+)")
_UNIFI_NAMED_RE = re.compile(r"\b[Uu]ni[Ff]i(?:\s+[A-Z][\w/-]*){1,4}")
_UNIFI_STOP_WORDS = {"in", "on", "of", "found", "affecting", "affects", "the", "a", "an", "within", "via", "by",
                     "with", "from", "into"}


def unifi_product_hint(name: str) -> bool:
    """True if a normalised product name is a Ubiquiti one (never a 'forti*' name)."""
    return not name.startswith("forti") and (name == "ux" or name.startswith(UNIFI_PRODUCT_PREFIXES))


def unifi_text(raw: str) -> str:
    """Bulletin HTML -> plain text with one line per paragraph, line break or list item."""
    text = re.sub(r"(?i)<br\s*/?>|</(?:p|li|div|h[1-6]|tr|ul|ol)\s*>", "\n", raw or "")
    text = html.unescape(re.sub(r"<[^>]*>", "", text))
    lines = (re.sub(r"\s+", " ", line).strip() for line in text.replace("\xa0", " ").splitlines())
    return "\n".join(line for line in lines if line)


def _unifi_models(label: str) -> list[str]:
    """'UDM, UDM-Pro and UCG-Max' -> ['UDM', 'UDM-Pro', 'UCG-Max']; 'UDB-Pro/UDB-Pro-Sector' -> both names.
    'Audio/Video Bridge' is kept whole: a '/' splits only single words or ' / '."""
    models: list[str] = []
    for part in re.split(r"\s*,\s*(?:and\s+)?|\s+and\s+|\s+/\s+", label):
        part = part.strip(" .;:")
        if "/" in part and not re.search(r"\s", part):
            models.extend(x for x in part.split("/") if x)
        elif part:
            models.append(part)
    models += [x for m in models for x in UNIFI_FAMILIES.get(norm_product(m), ())]
    return [m for m in dict.fromkeys(models) if norm_product(m)]


def parse_unifi_affected(line: str) -> tuple[str, list[str], dict] | None:
    """'UniFi Access Application (Version 4.3.22 and earlier)' -> (label, models, version range), or None.

    A channel prefix ('Official Release: ...', 'UniFi Express (UX): ...') is dropped from the label.
    """
    matches = list(_UNIFI_RANGE_RE.finditer(line or ""))
    if not matches:
        return None
    m = matches[-1]
    label = line[: m.start()].rsplit(":", 1)[-1].strip(" .,;")
    models = _unifi_models(label)
    if not label or not models:
        return None
    if m.group(2):
        rng = {"end_incl": m.group(1)}
    elif m.group(3):
        rng = {"start_incl": m.group(1), "end_incl": m.group(3)}
    else:
        rng = {"exact": m.group(1)}
    return label, models, rng


def parse_unifi_mitigation(line: str) -> tuple[str, list[str], str] | None:
    """'Update your UniFi Access Application to Version 4.3.24 or later.' -> (label, models, fixed version).

    The fixed version is the last 'Version Y' of the line (or its last version number). None if the line
    names no version.
    """
    line = line or ""
    fixed = _UNIFI_FIXED_RE.findall(line) or _UNIFI_NUMBER_RE.findall(line)
    if not fixed:
        return None
    m = _UNIFI_UPDATE_RE.search(line) or _UNIFI_UPDATE_BARE_RE.search(line)
    label = m.group(1).strip(" .,;") if m else ""
    return label, _unifi_models(label) if label else [], fixed[-1]


def _unifi_branch(rng: dict) -> str:
    """Major.minor of the upper bound of a range: {'end_incl': '9.0.114'} -> '9.0'."""
    bound = rng.get("end_incl") or rng.get("exact") or rng.get("start_incl") or ""
    return ".".join(bound.split(".")[:2])


def _unifi_block(lines: list[str]) -> dict:
    """Parse one 'Summary N of M' block (or a whole single-issue bulletin)."""
    parts: dict[str, list[str]] = {"summary": [], "affected": [], "mitigation": [], "impact": [], "other": []}
    section = "summary"
    for line in lines:
        m = _UNIFI_SECTION_RE.match(line)
        if m:
            name = m.group(1).lower()
            section = ("affected" if name.startswith("affected") else "mitigation" if name.startswith("mitigation")
                       else "impact" if name == "impact" else "other")
            line = m.group(2).strip()
            if not line:
                continue
        if section == "summary" and _UNIFI_HEADER_RE.match(line):
            continue
        parts[section].append(line)

    impact = parts["impact"] or lines
    score, label = 0.0, ""
    m = _UNIFI_SCORE_RE.search("\n".join(impact))
    if m:
        score = float(m.group(1)) if float(m.group(1)) <= 10 else 0.0
        label = m.group(2) or ""
    vector = _UNIFI_VECTOR_RE.search("\n".join(impact))
    cve_lines = [x for x in impact if x.upper().startswith("CVE")]
    cves = list(dict.fromkeys(CVE_RE.findall("\n".join(cve_lines)) or CVE_RE.findall("\n".join(impact))))

    affected = [(line, parse_unifi_affected(line)) for line in parts["affected"]]
    mitigations = [(line, parse_unifi_mitigation(line)) for line in parts["mitigation"]]
    known: list[tuple[str, tuple[str, list[str], str]]] = [(line, mit) for line, mit in mitigations if mit]
    positional = len(affected) == len(mitigations)
    fixes = []
    for i, (_line, aff) in enumerate(affected):
        if not aff:
            continue
        _label, models, rng = aff
        for model in models:
            key = norm_product(model)
            if positional:
                text_i, parsed_i = mitigations[i]
                chosen = [(text_i, parsed_i)] if parsed_i else []
            else:
                chosen = [x for x in known if key in {norm_product(n) for n in x[1][1]}][:1] or known
            for text, mit in chosen:
                fix = {"product": key, "name": model, "branch": _unifi_branch(rng), "fixed": mit[2],
                       "upcoming": False, "text": text}
                if fix not in fixes:
                    fixes.append(fix)
    return {
        "summary": " ".join(parts["summary"]),
        "affected": [aff for _line, aff in affected if aff],
        "affected_lines": parts["affected"],
        "unparsed": [line for line, parsed in affected + mitigations if parsed is None],
        "fixes": fixes,
        "score": score,
        "severity": _severity(score, label),
        "vector": vector.group(1) if vector else "",
        "cves": cves,
    }


def parse_unifi_bulletin(text: str) -> list[dict]:
    """Split a bulletin's text into its issues ('Summary 1 of 7'...; a single block when absent).

    Each block: summary, affected [(label, models, range)], affected_lines, unparsed (affected and
    mitigation lines that were not understood), fixes, score, severity, vector, cves.
    """
    chunks: list[list[str]] = [[]]
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if _UNIFI_SUMMARY_RE.match(line):
            chunks.append([])
        else:
            chunks[-1].append(line)
    if len(chunks) > 1 and not any(_UNIFI_SECTION_RE.match(x) for x in chunks[0]):
        chunks = chunks[1:]  # overview before 'Summary 1 of N'
    blocks = [_unifi_block(chunk) for chunk in chunks]
    return [b for b in blocks if b["affected_lines"] or b["cves"]]


def vulns_from_unifi_item(title: str, link: str, description: str, published: str = "") -> list[Vuln]:
    """Vulns of one bulletin: one per group of issues that affect the same set of products.

    ID: 'UI-SAB-073' when the bulletin has a single group, else 'UI-SAB-073/<first CVE of the group>'.
    Returns [] when the item has no bulletin number or no usable content.
    """
    m = UBIQUITI_BULLETIN_RE.search(title or "") or UBIQUITI_BULLETIN_RE.search(link or "")
    if not m:
        return []
    number = f"{int(m.group(1)):03d}"
    bulletin = f"UI-SAB-{number}"
    text = unifi_text(description)
    blocks = parse_unifi_bulletin(text)
    for block in blocks:
        for line in block["unparsed"]:
            print(f"[WARN] {bulletin}: line not understood: {_truncate(line, 120)}")

    groups: dict[frozenset, list[dict]] = {}
    for block in blocks:
        key = frozenset(norm_product(x) for _label, models, _rng in block["affected"] for x in models)
        groups.setdefault(key or frozenset(x.lower() for x in block["affected_lines"]), []).append(block)

    refs = list(dict.fromkeys(([link] if link else []) + re.findall(r"https://[^\s<>\"']+", text)))
    vulns: list[Vuln] = []
    for group in groups.values():
        worst = max(group, key=lambda b: (SEVERITY_ORDER.get(b["severity"], 0), b["score"]))
        v = Vuln(id=bulletin, title="", description=worst["summary"], severity=worst["severity"],
                 score=max(b["score"] for b in group), published=published, references=list(refs),
                 advisory=(bulletin, link) if link else None, source="ubiquiti", vendor="unifi",
                 cvss_vector=worst["vector"])
        for block in group:
            v.cves.extend(c for c in block["cves"] if c not in v.cves)
            v.fixes.extend(f for f in block["fixes"] if f not in v.fixes)
            for label, models, rng in block["affected"]:
                if label not in v.products:
                    v.products.append(label)
                for model in models:
                    if (norm_product(model), rng) not in v.affected:
                        v.affected.append((norm_product(model), rng))
        if len(groups) > 1:
            suffix = v.cves[0] if v.cves else (sorted(norm_product(x) for x in v.products) or ["other"])[0]
            v.id = f"{bulletin}/{suffix}"
            while v.id in {x.id for x in vulns}:
                v.id += "+"
        # The alert title already names the product: give the kind of flaw, then the bulletin.
        flaw = _UNIFI_FLAW_RE.search(v.description)
        v.title = (f"{flaw.group(1).strip()} (Bulletin {number})" if flaw
                   else f"Security Advisory Bulletin {number}")
        vulns.append(v)
    return vulns


def fetch_unifi(cfg: Config, now: datetime | None = None, session=requests, sleep=None) -> list[Vuln]:
    """Bulletins published in Ubiquiti's Security Advisory RSS feed during the last `cfg.days_back` days."""
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=cfg.days_back)
    r = http_get(session, UBIQUITI_RSS_URL, sleep=sleep, what="Ubiquiti RSS")
    try:
        root = ElementTree.fromstring(r.content)
    except Exception as exc:  # defusedxml raises several exception types
        raise SourceError(f"Ubiquiti RSS is not valid XML: {type(exc).__name__}") from exc

    vulns = []
    for item in root.findall("./channel/item"):
        title = (item.findtext("title") or "").strip()
        try:
            published = parsedate_to_datetime(item.findtext("pubDate") or "")
        except (TypeError, ValueError, IndexError, OverflowError):
            published = None
        if published is None:
            print(f"[WARN] Ubiquiti RSS: item '{_truncate(title, 60)}' has no valid pubDate, skipped")
            continue
        if published.tzinfo is None:
            published = published.replace(tzinfo=timezone.utc)
        if published < start:
            continue
        link = (item.findtext("link") or "").strip()
        try:
            found = vulns_from_unifi_item(title, link, item.findtext("description") or "",
                                          published.strftime("%Y-%m-%d"))
        except (ValueError, TypeError, AttributeError, KeyError, IndexError) as exc:
            print(f"[WARN] Ubiquiti RSS: item '{_truncate(title, 60)}' unusable ({type(exc).__name__}), skipped")
            continue
        if not found:
            print(f"[WARN] Ubiquiti RSS: item '{_truncate(title, 60)}' is not a readable bulletin, skipped")
        vulns.extend(found)
    return vulns


def enrich_unifi_nvd(v: Vuln) -> None:
    """NVD records of Ubiquiti CVEs often have no CPE configuration: read the products and version
    ranges from the description ('... found in UniFi Network Application (Version 9.0.114 and earlier)')."""
    if v.affected:
        return
    text = v.description or ""
    previous_end = 0
    for m in _UNIFI_RANGE_RE.finditer(text):
        words = text[previous_end: m.start()].split()[-12:]
        previous_end = m.end()
        stops = [i for i, w in enumerate(words) if w.lower().strip(",.;:") in _UNIFI_STOP_WORDS]
        words = words[stops[-1] + 1:] if stops else words
        first = next((i for i, w in enumerate(words) if unifi_product_hint(norm_product(w))), None)
        parsed = parse_unifi_affected(" ".join(words[first:]) + " " + m.group(0)) if first is not None else None
        if not parsed:
            continue
        label, models, rng = parsed
        if label not in v.products:
            v.products.append(label)
        for model in models:
            if (norm_product(model), rng) not in v.affected:
                v.affected.append((norm_product(model), rng))
    known = {norm_product(p) for p in v.products}
    for name in _UNIFI_NAMED_RE.findall(text):
        if norm_product(name) not in known:
            known.add(norm_product(name))
            v.products.append(name)


# ── Synology (Product Security Advisory RSS + advisory pages) ─────────────────
SYNOLOGY_RSS_URL = "https://www.synology.com/api/rssfeed/security/en-global"
SYNOLOGY_ADVISORY_URL = "https://www.synology.com/en-global/support/security/Synology_SA_{}_{}"
SYNOLOGY_ID_RE = re.compile(r"Synology[-_ ]SA[-_ ]([0-9]{2})[:_]([0-9]{1,4})(?![0-9])", re.IGNORECASE)
SYNOLOGY_URL_RE = re.compile(
    r"https?://www\.synology\.com/(?:[a-z]{2}-[a-z]{2,6}/)?(?:support/)?security/(?:advisory/)?"
    r"Synology_SA_([0-9]{2}_[0-9]{1,4})", re.IGNORECASE)
SYNOLOGY_PAGE_MAX_CHARS = 400_000  # real pages are about 130 000 characters
SYNOLOGY_MAX_ROWS = 200

# Synology's own severity scale -> the scale of MIN_SEVERITY (used when the advisory gives no CVSS score).
SYNOLOGY_SEVERITY = {"critical": "CRITICAL", "important": "HIGH", "moderate": "MEDIUM", "low": "LOW"}

# Normalised names of Synology systems, devices and package families.
SYNOLOGY_PRODUCT_PREFIXES = (
    "synology", "dsm", "srm", "beestation", "beedrive", "beephotos", "diskstation", "rackstation", "activebackup",
    "activeprotect", "activeinsight", "apm", "hyperbackup", "surveillancestation", "vsfirmware", "camerafirmware",
    "mailplus", "skynas", "vs960hd", "vs600hd",
)

# Names people use -> product name used in the advisories (Synology).
SYNOLOGY_ALIASES = {
    "diskstationmanager": "dsm",
    "synologydsm": "dsm",
    "synologyroutermanager": "srm",
    "synologysrm": "srm",
    "diskstationmanagerdsm": "dsm",
    "synologyroutermanagersrm": "srm",
    "beestationosbsm": "beestationos",
    "beestation": "beestationos",
    "activeprotectmanager": "apm",
}

_SYNOLOGY_HOSTED_RE = re.compile(
    r"^(.+)\s+for\s+(?:DSM(?:\s+Enterprise)?|DSMUC|SRM|APM|BeeStation(?:\s+OS)?)\s+[0-9][0-9.\[\]]*$", re.IGNORECASE)
# 'DSM 7.2', 'PHP 8.2', 'Node.js v22'; not 'Active Backup for Microsoft 365' (a number that is part of the name).
_SYNOLOGY_VERSIONED_RE = re.compile(r"^(.+?)\s+(?:v?([0-9]+(?:\.[0-9]+)+)|v([0-9]+))(?:\[[0-9]+\])?$")
_SYNOLOGY_VERSION = r"v?([0-9]+(?:[.-][0-9]+)+)"
_SYNOLOGY_FIX_RE = re.compile(
    r"\bUpgrade\s+to\s+(?:[A-Za-z]+\s+)?" + _SYNOLOGY_VERSION + r"(?:\s+or\s+" + _SYNOLOGY_VERSION + r")?",
    re.IGNORECASE)
_SYNOLOGY_SCORE_RE = re.compile(r"CVSS[0-9.]*\s+Base\s+Score\s*:\s*([0-9]{1,2}(?:\.[0-9])?)(?![0-9.])", re.IGNORECASE)
_SYNOLOGY_VECTOR_RE = re.compile(r"(CVSS:[0-9.]+/[A-Za-z0-9:/]+)")


def synology_product_hint(name: str) -> bool:
    """True if a normalised product name is a Synology one."""
    return name.startswith(SYNOLOGY_PRODUCT_PREFIXES)


def parse_synology_product(name: str) -> tuple[str, str]:
    """Row name of an advisory -> (product, branch).

    'DSM 7.2.2' -> ('DSM', '7.2.2'); 'Synology Photos for DSM 7.2' -> ('Synology Photos', '') because the
    version is the one of the system, not of the package; 'Hyper Backup' -> ('Hyper Backup', '').
    """
    name = re.sub(r"\s+", " ", name or "").strip()
    m = _SYNOLOGY_HOSTED_RE.match(name)
    if m:
        return m.group(1).strip(), ""
    m = _SYNOLOGY_VERSIONED_RE.match(name)
    if m:
        return m.group(1).strip(), m.group(2) or m.group(3)
    return name, ""


def synology_rows(page: str) -> list[dict]:
    """Rows of the 'Affected Products' table of an advisory page.

    Each row: name, product, branch, affected (False for 'Not affected'), severity (CRITICAL..LOW or
    UNKNOWN), fixed (versions of 'Upgrade to X or above', possibly empty: ongoing, will not fix),
    text (the fix cell).
    """
    page = (page or "")[:SYNOLOGY_PAGE_MAX_CHARS]
    lower = page.lower()
    # Plain string searches and splits: linear time, even on a malformed page.
    start = lower.find("<table", max(lower.find("affected products"), 0)) if "affected products" in lower else -1
    if start < 0:
        return []
    end = lower.find("</table", start)
    table = page[start: end if end > 0 else len(page)]
    rows = []
    for chunk in re.split(r"(?i)</tr\s*>", table)[:SYNOLOGY_MAX_ROWS]:
        cells = []
        for part in re.split(r"(?i)</td\s*>", chunk)[:-1]:
            at = part.lower().rfind("<td")
            if at >= 0:
                cells.append(_html_to_text(part[at:].partition(">")[2][:2000]))
        if len(cells) < 3 or not cells[0]:
            continue
        label = cells[1].strip().lower()
        product, branch = parse_synology_product(cells[0])
        if not norm_product(product):
            continue
        fixed = [v for found in _SYNOLOGY_FIX_RE.findall(cells[-1]) for v in found if v]
        rows.append({"name": cells[0], "product": product, "branch": branch,
                     "affected": not label.startswith("not affected"),
                     "severity": SYNOLOGY_SEVERITY.get(label, "UNKNOWN"),
                     "fixed": list(dict.fromkeys(fixed)), "text": cells[-1]})
    return rows


def _synology_next_branch(version: str) -> str:
    """'3.1.2-1025' -> '3.2': first version of the branch that follows."""
    parts = list(_vtuple(version)[:2]) or [0]
    parts[-1] += 1
    return ".".join(str(x) for x in parts)


def synology_affected(rows: list[dict]) -> tuple[list[str], list[tuple[str, dict]], list[dict]]:
    """(product names, affected version ranges, fixes) from the rows of synology_rows().

    A row with its own version ('DSM 7.2.2 -> 7.2.2-72806-3') affects that branch below the fix. A package
    listed per system version ('X for DSM 7.2 -> 3.2.1-1259', 'X for DSM 7.1 -> 3.1.2-1025') does not say
    which package versions run on which system: a package version is affected when it is below the fix of
    its own major.minor branch, or below the next fix when its branch has none. Versions older than every
    listed branch are treated as affected, unless the oldest listed branch is 'Not affected'.
    No fixed version at all = every version.
    """
    products: dict[str, str] = {}
    affected: list[tuple[str, dict]] = []
    fixes: list[dict] = []

    def add(key: str, rng: dict) -> None:
        if (key, rng) not in affected:
            affected.append((key, rng))

    def add_fix(key: str, name: str, branch: str, fixed: str | None, text: str) -> None:
        fix = {"product": key, "name": name, "branch": branch, "fixed": fixed, "upcoming": False, "text": text}
        if fix not in fixes:
            fixes.append(fix)

    for row in rows:
        if row["affected"]:
            products.setdefault(norm_product(row["product"]), row["product"])
    for key, name in products.items():
        listed = [r for r in rows if norm_product(r["product"]) == key]
        mine = [r for r in listed if r["affected"]]
        versioned = [r for r in mine if r["branch"]]
        if versioned:
            # Versions that fall in no listed branch: older than the first one, or between two of them
            # (DSM 7.0 when 6.2 and 7.1 are listed). Affected when the next listed branch is.
            ordered = sorted((r for r in listed if r["branch"]), key=lambda r: _vtuple(r["branch"]))
            previous_end: tuple[int, ...] = ()
            for row in ordered:
                branch = _vtuple(row["branch"])
                if row["affected"] and (not previous_end or _cmp(previous_end, branch) < 0):
                    gap = {"end_excl": row["branch"]}
                    if previous_end:
                        gap["start_incl"] = ".".join(str(x) for x in previous_end)
                    add(key, gap)
                following = branch[:-1] + (branch[-1] + 1,)  # first version after this branch: 7.2.1 -> 7.2.2
                if not previous_end or _cmp(following, previous_end) > 0:
                    previous_end = following
        for row in versioned:
            branch = _vtuple(row["branch"])
            same = sorted((f for f in row["fixed"] if _vtuple(f)[: len(branch)] == branch), key=_vtuple)
            chosen = same or sorted(row["fixed"], key=_vtuple)[-1:]
            if not chosen:
                add(key, {"prefix": row["branch"]})
                add_fix(key, name, row["branch"], None, row["text"])
            for i, fixed in enumerate(chosen):
                parts = _vtuple(fixed)
                if i == 0:
                    add(key, {"start_incl": row["branch"], "end_excl": fixed})
                elif parts[:3] != _vtuple(chosen[i - 1])[:3]:
                    # A second fix for another release of the branch: '7.2.1-69057-13 or 7.2.2-72806-10'.
                    add(key, {"start_incl": ".".join(str(x) for x in parts[:3]), "end_excl": fixed})
                elif len(parts) > 4:
                    # Same release, another build line: '1.0.1-101205-1 or 1.0.1-101795-1'. Only the builds
                    # of that line are below this fix; without an update number the lines cannot be told apart.
                    add(key, {"start_incl": ".".join(str(x) for x in parts[:-1]), "end_excl": fixed})
                add_fix(key, name, row["branch"], fixed, row["text"])
        hosted = [r for r in mine if not r["branch"]]
        if not hosted:
            continue
        by_branch: dict[tuple[int, ...], str] = {}
        for row in hosted:
            for fixed in row["fixed"]:
                branch = _vtuple(fixed)[:2]
                if branch not in by_branch or _cmp(_vtuple(fixed), _vtuple(by_branch[branch])) > 0:
                    by_branch[branch] = fixed
        if not by_branch:
            add(key, {"all": True})
            add_fix(key, name, "", None, hosted[0]["text"])
        previous = ""
        for branch in sorted(by_branch):
            fixed = by_branch[branch]
            add(key, {"start_incl": _synology_next_branch(previous), "end_excl": fixed} if previous
                else {"end_excl": fixed})
            add_fix(key, name, ".".join(str(x) for x in branch), fixed,
                    next(r["text"] for r in hosted if fixed in r["fixed"]))
            previous = fixed
    return list(products.values()), affected, fixes


def vuln_from_synology(adv_id: str, name: str, link: str, description: str, published: str = "",
                       page: str | None = None) -> Vuln:
    """Build a Vuln from one RSS item and, when it could be read, the advisory page (affected products,
    severity, fixed versions, CVSS). Without the page the Vuln has no severity: it is retried on later runs."""
    text = re.sub(r"\s+", " ", description or "").strip()
    v = Vuln(id=adv_id, description=text, published=published, advisory=(adv_id, link), references=[link],
             source="synology", vendor="synology")
    listed = synology_rows(page or "")
    rows = [r for r in listed if r["affected"]]
    v.products, v.affected, v.fixes = synology_affected(listed)
    detail = (page or "")[:SYNOLOGY_PAGE_MAX_CHARS]
    scores = [(_score(m.group(1)), m.end()) for m in _SYNOLOGY_SCORE_RE.finditer(detail)][:2000]
    if scores:
        v.score, end = max(scores)
        vector = _SYNOLOGY_VECTOR_RE.search(detail[end: end + 600])
        v.cvss_vector = vector.group(1) if vector else ""
    worst = max((r["severity"] for r in rows), key=lambda x: SEVERITY_ORDER.get(x, 0), default="UNKNOWN")
    v.severity = severity_from_score(v.score) if v.score else worst
    v.cves = list(dict.fromkeys(CVE_RE.findall(text) + CVE_RE.findall(detail)))
    named = [x.strip() for x in re.sub(r"\s*\([^)]*\)", "", name or "").split(",") if x.strip()]
    if not v.products:
        v.products = named
    # The alert title already names the product: keep the advisory name only when it says something else.
    known = {norm_product(x) for x in v.products}
    v.title = "" if named and all(norm_product(x) in known for x in named) else (name or "").strip()
    return v


def fetch_synology(cfg: Config, now: datetime | None = None, session=requests, sleep=None) -> list[Vuln]:
    """Advisories published in Synology's Product Security Advisory feed during the last `cfg.days_back` days."""
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=cfg.days_back)
    r = http_get(session, SYNOLOGY_RSS_URL, sleep=sleep, what="Synology RSS")
    try:
        root = ElementTree.fromstring(r.content)
    except Exception as exc:  # defusedxml raises several exception types
        raise SourceError(f"Synology RSS is not valid XML: {type(exc).__name__}") from exc

    vulns = []
    for item in root.findall("./channel/item"):
        title = (item.findtext("title") or "").strip()
        try:
            published = parsedate_to_datetime(item.findtext("pubDate") or "")
        except (TypeError, ValueError, IndexError, OverflowError):
            continue
        if published.tzinfo is None:
            published = published.replace(tzinfo=timezone.utc)
        if published < start:
            continue
        m = SYNOLOGY_ID_RE.search(title) or SYNOLOGY_ID_RE.search(item.findtext("link") or "")
        if not m:
            print(f"[WARN] Synology RSS: item '{_truncate(title, 60)}' has no advisory number, skipped")
            continue
        adv_id = f"Synology-SA-{m.group(1)}:{int(m.group(2)):02d}"
        name = SYNOLOGY_ID_RE.sub("", title, count=1).strip(" -:")
        # The page address is built from the advisory number, never taken from the feed.
        link = SYNOLOGY_ADVISORY_URL.format(m.group(1), f"{int(m.group(2)):02d}")
        page = None
        try:
            page = http_get(session, link, attempts=2, sleep=sleep, what=f"Synology {adv_id}").text
        except SourceError as exc:
            print(f"[WARN] {exc}, using the RSS text")
        try:
            listed = synology_rows(page or "")
            if listed and not any(r["affected"] for r in listed):
                print(f"[SKIP] {adv_id}: Synology states that none of its products is affected")
                continue
            vuln = vuln_from_synology(adv_id, name, link, item.findtext("description") or "",
                                      published.strftime("%Y-%m-%d"), page)
        except (ValueError, TypeError, AttributeError, KeyError, IndexError) as exc:
            print(f"[WARN] Synology RSS: item '{_truncate(title, 60)}' unusable ({type(exc).__name__}), skipped")
            continue
        if page is not None and not vuln.affected:
            print(f"[WARN] {adv_id}: no affected product could be read from the advisory page")
        vulns.append(vuln)
    return vulns


# ── Palo Alto Networks (security advisories JSON) ─────────────────────────────
PALOALTO_JSON_URL = "https://security.paloaltonetworks.com/json/"
PALOALTO_ADVISORY_URL = "https://security.paloaltonetworks.com/{}"
PALOALTO_LIMIT = 200  # advisories per request; the site refuses 500 (about one year at the 2026 pace)
PALOALTO_ID_RE = re.compile(r"(?:CVE-[0-9]{4}-[0-9]{4,7}|PAN-SA-[0-9]{4}-[0-9]{4,6})", re.IGNORECASE)
PALOALTO_URL_RE = re.compile(
    r"https?://security\.paloaltonetworks\.com/((?:CVE-[0-9]{4}-[0-9]{4,7}|PAN-SA-[0-9]{4}-[0-9]{4,6}))\b",
    re.IGNORECASE)
PALOALTO_MAX_ROWS = 100

# Normalised names of Palo Alto Networks products (Idira is the former CyberArk portfolio).
PALOALTO_PRODUCT_PREFIXES = (
    "panos", "paloalto", "globalprotect", "prisma", "cortex", "panorama", "cloudngfw", "idira", "expedition",
    "wildfire", "strata", "checkovbyprismacloud", "bridgecrew", "useridcredentialagent", "trustprotectionfoundation",
    "autonomousdigitalexperiencemanager",
)
# Watched by default: the network and security products. Idira (privileged access) only when named.
PALOALTO_DEFAULT_PRODUCTS = (
    "PAN-OS", "GlobalProtect", "Prisma Access", "Prisma Access Agent", "Prisma Browser", "Prisma SD-WAN",
    "Prisma Cloud", "Cloud NGFW", "Cortex XDR", "Cortex XSOAR", "Cortex XSIAM", "Expedition", "WildFire",
    "User-ID Credential Agent",
)
# Names people use -> product name used in the advisories (Palo Alto Networks).
PALOALTO_ALIASES = {
    "panorama": "panos",             # Panorama runs PAN-OS: its advisories list PAN-OS versions
    "panosfirewall": "panos",
    "paloaltonetworkspanos": "panos",
    "globalprotect": "globalprotectapp",
    "globalprotectclient": "globalprotectapp",
    "globalprotectagent": "globalprotectapp",
    "cortexxdr": "cortexxdragent",
}

_PALOALTO_ROW_RE = re.compile(r"^(.*?)\s+v?([0-9]+(?:\.[0-9]+)*)(?:-CE)?$", re.IGNORECASE)
_PALOALTO_TOKEN_RE = re.compile(r"^(>=|<=|>|<|=)?\s*v?([0-9]+(?:\.[0-9]+)*(?:-[a-z]{0,2}[0-9]+)?)(?:-CE)?(?![0-9.])",
                                re.IGNORECASE)
_PALOALTO_PLATFORM_RE = re.compile(r"\s+on\s+([A-Za-z][\w ]{0,30}?)\s*$", re.IGNORECASE)


def paloalto_product_hint(name: str) -> bool:
    """True if a normalised product name is a Palo Alto Networks one."""
    return name.startswith(PALOALTO_PRODUCT_PREFIXES)


def parse_paloalto_row(name: str) -> tuple[str, str]:
    """Version row of an advisory -> (product, branch): 'PAN-OS 11.2' -> ('PAN-OS', '11.2'),
    'Cortex XDR Agent 8.3-CE' -> ('Cortex XDR Agent', '8.3'), 'Prisma Access' -> ('Prisma Access', '')."""
    name = re.sub(r"\s+", " ", name or "").strip()[:200]
    m = _PALOALTO_ROW_RE.match(name)
    return (m.group(1).strip(), m.group(2)) if m else (name, "")


def _paloalto_next_release(version: str) -> str:
    """First release after `version` and its hotfixes: '12.1.4-h16' -> '12.1.5', '11.1.3' -> '11.1.4'."""
    parts = list(_vtuple(version.partition("-")[0])) or [0]
    parts[-1] += 1
    return ".".join(str(x) for x in parts)


def parse_paloalto_cell(text: str) -> list[tuple[str, list[tuple[str, str]], bool]]:
    """One cell of the 'affected' or 'fixed' column -> [(platform, tokens, upcoming)], one entry per platform
    in the order of the cell.

    '< 12.1.4-h16, < 12.1.7-h16' -> [('', [('<', '12.1.4-h16'), ('<', '12.1.7-h16')], False)];
    '< 6.3.3-h15 (6.3.3-c63) on Linux, < 6.3.3-h16 on macOS' -> [('Linux', [('<', '6.3.3-h15')], False),
    ('macOS', [('<', '6.3.3-h16')], False)]; '>= 6.0.15 on Windows (ETA: 10/29)' -> upcoming fix.
    'All' and 'None' are tokens of their own. Footnote marks (*), alternative build numbers in brackets and
    conditions ('without CU-2120') are dropped."""
    groups: dict[str, tuple[list[tuple[str, str]], list[bool]]] = {}
    for part in re.sub(r"\s+", " ", (text or "")[:2000]).split(",")[:50]:
        upcoming = bool(re.search(r"\(\s*ETA\b", part, re.IGNORECASE))
        part = re.sub(r"\([^()]*\)", " ", part).replace("*", " ")
        part = re.sub(r"\s+", " ", part).strip()
        m = _PALOALTO_PLATFORM_RE.search(part)
        platform = m.group(1).strip() if m else ""
        if m:
            part = part[: m.start()].strip()
        tokens, flags = groups.setdefault(platform, ([], []))
        flags.append(upcoming)
        word = part.split(" ", 1)[0].lower()
        if word in ("all", "none"):
            tokens.append((word.capitalize(), ""))
            continue
        m = _PALOALTO_TOKEN_RE.match(part)
        if m:
            tokens.append((m.group(1) or "=", m.group(2).lower()))
    return [(platform, tokens, any(flags)) for platform, (tokens, flags) in groups.items()]


def _paloalto_ranges(branch: str, tokens: list[tuple[str, str]]) -> list[dict]:
    """Version ranges of one platform of one row, read in order (see paloalto_affected)."""
    ranges: list[dict] = []
    start: dict = {"start_incl": branch} if branch else {}
    for op, version in tokens:
        if op == "All":
            ranges.append({"prefix": branch} if branch else {"all": True})
        elif op in (">=", ">"):
            start = {"start_incl" if op == ">=" else "start_excl": version}
        elif op in ("<", "<="):
            rng = {**start, "end_excl" if op == "<" else "end_incl": version}
            first = rng.get("start_incl") or rng.get("start_excl")
            if not first or _cmp(_vtuple(first), _vtuple(version)) < 0:
                ranges.append(rng)
            start = {"start_incl": _paloalto_next_release(version)}
        elif op == "=":
            ranges.append({"exact": version})
    return ranges


def paloalto_affected(item: dict) -> tuple[list[str], list[tuple[str, dict]], list[dict]]:
    """(affected product names, version ranges, fixes) from the 'version', 'affected' and 'fixed' columns.

    Hotfix trains are read in order: in branch 12.1, '< 12.1.4-h16, < 12.1.7-h16' means 12.1.0 up to 12.1.4-h15
    and 12.1.5 up to 12.1.7-h15 are affected; 12.1.4-h16 and its later hotfixes are fixed. 'All' = every version
    of the branch (of the product when the row has no version), 'None' = not affected. Each platform ('on
    Windows') is read on its own and named in its fixes; an installed version is compared with the ranges of
    every platform."""
    def column(key: str) -> list:
        value = item.get(key)
        return value[:PALOALTO_MAX_ROWS] if isinstance(value, list) else []

    def cell(values: list, i: int) -> str:
        return values[i] if i < len(values) and isinstance(values[i], str) else ""

    names, affected_cells, fixed_cells = column("version"), column("affected"), column("fixed")
    products: dict[str, str] = {}
    affected: list[tuple[str, dict]] = []
    fixes: list[dict] = []
    seen: set[tuple] = set()  # de-duplication in linear time (a malformed advisory may list thousands of ranges)

    def add_once(item: tuple, target: list, value) -> None:
        if item not in seen:
            seen.add(item)
            target.append(value)

    for i, raw in enumerate(names):
        if not isinstance(raw, str):
            continue
        product, branch = parse_paloalto_row(raw)
        key = norm_product(product)
        if not key:
            continue
        fixed_text = cell(fixed_cells, i)
        fixed_groups = {platform: (tokens, upcoming) for platform, tokens, upcoming in parse_paloalto_cell(fixed_text)}
        for platform, tokens, _ in parse_paloalto_cell(cell(affected_cells, i)):
            ranges = _paloalto_ranges(branch, tokens)
            if not ranges:
                continue
            products.setdefault(key, product)
            for rng in ranges:
                add_once(("range", key, tuple(sorted(rng.items()))), affected, (key, rng))
            fix_tokens, upcoming = fixed_groups.get(platform) or fixed_groups.get("") or ([], False)
            versions = [v for op, v in fix_tokens if op == ">=" and v]
            if not versions:  # no usable 'fixed' cell: the bounds of the affected ranges are the fixes
                versions = [rng["end_excl"] for rng in ranges if rng.get("end_excl")]
            label = f"{product} ({platform})" if platform else product
            for version in dict.fromkeys(versions) if versions else [None]:
                fix = {"product": key, "name": label, "branch": branch, "fixed": version,
                       "upcoming": upcoming if version else False, "text": fixed_text}
                add_once(("fix", *fix.values()), fixes, fix)
    return list(products.values()), affected, fixes


def vuln_from_paloalto(item: dict) -> Vuln | None:
    """Build a Vuln from one advisory of the JSON list. None for an advisory that is only informational or
    in which no product is affected (e.g. 'Portfolio Status' bulletins listing only 'None')."""
    raw_id = item.get("ID")
    m = PALOALTO_ID_RE.fullmatch(raw_id.strip()) if isinstance(raw_id, str) else None
    if not m:
        raise ValueError("no advisory ID")
    adv_id = m.group(0).upper()
    label = str(item.get("baseSeverity") or "").upper()
    score = _score(item.get("baseScore"))
    if label == "INFORMATIONAL" and not score:
        return None
    link = PALOALTO_ADVISORY_URL.format(adv_id)
    problem = item.get("problem")
    texts = [p.get("value", "") for p in problem if isinstance(p, dict) and isinstance(p.get("value"), str)] \
        if isinstance(problem, list) else []
    description = re.sub(r"\s+", " ", " ".join(texts[:3]))[:5000].strip()
    v = Vuln(id=adv_id, description=description, advisory=(adv_id, link), references=[link], source="paloalto",
             vendor="paloalto", score=score, severity=_severity(score, label),
             published=str(item.get("date") or "")[:10])
    v.products, v.affected, v.fixes = paloalto_affected(item)
    if isinstance(item.get("version"), list) and item["version"] and not v.affected:
        return None
    if not v.products:
        listed = item.get("product")
        v.products = [p.strip() for p in listed[:20] if isinstance(p, str) and p.strip()] \
            if isinstance(listed, list) else []
    cves = ([adv_id] if adv_id.startswith("CVE-") else []) + CVE_RE.findall(description)
    v.cves = list(dict.fromkeys(cves))[:200]
    title = re.sub(r"\s+", " ", str(item.get("title") or "")).strip()[:300]
    head, sep, rest = title.partition(":")
    known = {norm_product(p) for p in v.products}
    # 'PAN-OS: Buffer Overflow' -> 'Buffer Overflow' when the alert already names PAN-OS.
    lead = norm_product(head)
    v.title = rest.strip() if sep and rest.strip() and lead and any(
        k.startswith(lead) or lead.startswith(k) for k in known if k) else title
    return v


def fetch_paloalto(cfg: Config, now: datetime | None = None, session=requests, sleep=None) -> list[Vuln]:
    """Advisories of Palo Alto Networks published during the last `cfg.days_back` days."""
    now = now or datetime.now(timezone.utc)
    start = (now - timedelta(days=cfg.days_back)).strftime("%Y-%m-%d")
    r = http_get(session, PALOALTO_JSON_URL, params={"limit": PALOALTO_LIMIT}, sleep=sleep,
                 what="Palo Alto Networks advisories")
    try:
        items = r.json()
    except ValueError as exc:
        raise SourceError("Palo Alto Networks advisories: invalid JSON") from exc
    if not isinstance(items, list):
        raise SourceError("Palo Alto Networks advisories: unexpected format")
    vulns = []
    dates = []
    for item in items:
        if not isinstance(item, dict):
            continue
        published = str(item.get("date") or "")[:10]
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", published):
            print(f"[WARN] Palo Alto Networks: advisory '{_truncate(str(item.get('ID')), 40)}' has no valid date, "
                  "skipped")
            continue
        dates.append(published)
        if published < start:
            continue
        try:
            vuln = vuln_from_paloalto(item)
        except (ValueError, TypeError, AttributeError, KeyError, IndexError) as exc:
            print(f"[WARN] Palo Alto Networks: advisory '{_truncate(str(item.get('ID')), 40)}' unusable "
                  f"({type(exc).__name__}), skipped")
            continue
        if vuln is None:
            print(f"[SKIP] {str(item.get('ID')).strip().upper()}: informational, or no Palo Alto Networks product "
                  "affected")
            continue
        vulns.append(vuln)
    if len(items) >= PALOALTO_LIMIT and dates and min(dates) >= start:
        print(f"[WARN] Palo Alto Networks: the {PALOALTO_LIMIT} latest advisories all fall in the look-back "
              "window; older ones of the window are not read")
    return vulns


# ── Stormshield (security advisories RSS + advisory pages) ────────────────────
STORMSHIELD_RSS_URL = "https://advisories.stormshield.eu/feed/"
STORMSHIELD_ADVISORY_URL = "https://advisories.stormshield.eu/{}/"  # '2026-020'
STORMSHIELD_FEED_SIZE = 10  # the feed lists the latest advisories only and has no working pagination
STORMSHIELD_LINK_RE = re.compile(r"^https?://advisories\.stormshield\.eu/(?:[a-z]{2}/)?([0-9]{4})-([0-9]{3,4})/?$",
                                 re.IGNORECASE)
STORMSHIELD_URL_RE = re.compile(r"https?://advisories\.stormshield\.eu/(?:[a-z]{2}/)?([0-9]{4}-[0-9]{3,4})(?![0-9])",
                                re.IGNORECASE)
STORMSHIELD_PAGE_MAX_CHARS = 400_000  # real pages are about 60 000 characters
STORMSHIELD_MAX_SECTIONS = 20
STORMSHIELD_SEVERITY = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}

# Stormshield product lines: long name of the advisories -> short name people use.
STORMSHIELD_ALIASES = {
    "stormshieldnetworksecurity": "sns",
    "snsfirewall": "sns",
    "stormshieldmanagementcenter": "smc",
    "stormshieldendpointsecurity": "ses",
    "stormshieldendpointsecurityevolution": "ses",
    "sesevolution": "ses",
    "stormshielddatasecurity": "sds",
    "stormshielddatasecurityenterprise": "sds",
    "stormshieldvpnclient": "snvpnclient",
    "stormshieldsslvpnclient": "snvpnclient",
    "stormshieldnetworkvpnclient": "snvpnclient",
    "snsslvpnclient": "snvpnclient",
    "stormshieldlogsupervisor": "sls",
}
STORMSHIELD_SHORT_NAMES = {"sns", "smc", "ses", "sds", "sls", "snvpnclient"}

_STORMSHIELD_VERSION = r"v?([0-9]+(?:\.[0-9]+)+)"
_STORMSHIELD_SPAN_RE = re.compile(r"^(?:(.*?)\s+)?" + _STORMSHIELD_VERSION + r"\s*(?:to|-|–|through)\s*"
                                  + _STORMSHIELD_VERSION + r"\b", re.IGNORECASE)
_STORMSHIELD_BOUND_RE = re.compile(r"^(?:(.*?)\s+)?(<=|<|>=|>)\s*" + _STORMSHIELD_VERSION, re.IGNORECASE)
_STORMSHIELD_WORDED_RE = re.compile(r"^(?:(.*?)\s+)?(?:versions?\s+)?" + _STORMSHIELD_VERSION
                                    + r"\s+(?:and|or)\s+(?:lower|earlier|below|older|prior)\b", re.IGNORECASE)
_STORMSHIELD_BEFORE_RE = re.compile(r"^(?:(.*?)\s+)?(?:versions?\s+)?(?:before|prior\s+to|older\s+than)\s+"
                                    + _STORMSHIELD_VERSION, re.IGNORECASE)
_STORMSHIELD_EXACT_RE = re.compile(r"^(?:(.*?)\s+)?" + _STORMSHIELD_VERSION + r"(?:\s+[A-Z]{2,5})?$")
_STORMSHIELD_FIX_RE = re.compile(r"(?:^|\s)" + _STORMSHIELD_VERSION + r"(?![0-9.])")
_STORMSHIELD_NOT_AFFECTED_RE = re.compile(r"\bnot\s+(?:impacted|affected|vulnerable)\b", re.IGNORECASE)
_STORMSHIELD_NO_PRODUCT_RE = re.compile(r"\bno\s+stormshield\s+products?\s+(?:is|are)\s+(?:affected|impacted)\b",
                                        re.IGNORECASE)
# Name used in the fix lines ('SNS 4.8 → 4.8.20').
STORMSHIELD_SHORT_LABELS = {"sns": "SNS", "smc": "SMC", "ses": "SES", "sds": "SDS", "sls": "SLS",
                            "snvpnclient": "VPN Client"}


def stormshield_product_hint(name: str) -> bool:
    """True if a normalised product name is a Stormshield one."""
    return name.startswith("stormshield") or name in STORMSHIELD_SHORT_NAMES


def _stormshield_product(prefix: str, default: str) -> str:
    """Product key named at the start of a version line ('SNS 5.1.0 to 5.1.3' -> 'sns'), else `default`."""
    key = norm_product(prefix or "")
    return key if stormshield_product_hint(key) else default


def _stormshield_row_after(section: str, marker: str) -> list[str]:
    """Raw cells of the table row that follows the row holding `marker` (e.g. the 'Impacted version' header)."""
    at = section.find(marker)
    if at < 0:
        return []
    end_header = section.lower().find("</tr", at)
    if end_header < 0:
        return []
    row_end = section.lower().find("</tr", end_header + 4)
    row = section[end_header + 4: row_end if row_end > 0 else len(section)]
    cells = []
    for part in re.split(r"(?i)</td\s*>", row)[:-1][:10]:
        at_td = part.lower().rfind("<td")
        if at_td >= 0:
            cells.append(part[at_td:].partition(">")[2][:5000])
    return cells


def _stormshield_lines(cell: str) -> list[str]:
    """Text lines of a cell: one per list item, paragraph or line break."""
    parts = re.split(r"(?i)</li\s*>|</p\s*>|<br\s*/?>", cell or "")[:100]
    return [line for line in (_html_to_text(p) for p in parts) if line]


def parse_stormshield_versions(lines: list[str], default: str) -> list[tuple[str, dict]] | None:
    """Affected versions of an 'Impacted version' cell -> [(product key, range)].

    'SNS 5.1.0 to 5.1.3' -> start_incl/end_incl; '<= 3.9.2', '3.9.2 and lower' -> end_incl; 'before 3.9.3' ->
    end_excl; 'SNS 4.3.12' -> exact; 'All versions' -> all. None when the cell says that the product is not
    impacted (its fixed versions are then only a recommendation)."""
    if any(_STORMSHIELD_NOT_AFFECTED_RE.search(line) for line in lines):
        return None
    out: list[tuple[str, dict]] = []
    for line in lines:
        line = line[:300]
        rng: dict
        m = _STORMSHIELD_SPAN_RE.match(line)
        if m:
            key, rng = _stormshield_product(m.group(1), default), {"start_incl": m.group(2), "end_incl": m.group(3)}
        elif (m := _STORMSHIELD_BOUND_RE.match(line)):
            ops = {"<=": "end_incl", "<": "end_excl", ">=": "start_incl", ">": "start_excl"}
            key, rng = _stormshield_product(m.group(1), default), {ops[m.group(2)]: m.group(3)}
        elif (m := _STORMSHIELD_WORDED_RE.match(line)):
            key, rng = _stormshield_product(m.group(1), default), {"end_incl": m.group(2)}
        elif (m := _STORMSHIELD_BEFORE_RE.match(line)):
            key, rng = _stormshield_product(m.group(1), default), {"end_excl": m.group(2)}
        elif re.search(r"\ball\s+versions?\b", line, re.IGNORECASE):
            key, rng = _stormshield_product(line.split(" ", 1)[0], default), {"all": True}
        elif (m := _STORMSHIELD_EXACT_RE.match(line)):
            key, rng = _stormshield_product(m.group(1), default), {"exact": m.group(2)}
        else:
            continue
        if key and (key, rng) not in out:
            out.append((key, rng))
    return out


def parse_stormshield_fixes(lines: list[str], default: str, name: str) -> list[dict]:
    """Fixed versions of a 'Solution' cell: 'SNS 4.8.20 LTSB', 'The 3.9.4 update will fix this vulnerability.'"""
    fixes: list[dict] = []
    for line in lines:
        line = line[:300]
        versions = _STORMSHIELD_FIX_RE.findall(line)[:20]
        if not versions:
            continue
        key = _stormshield_product(line.split(" ", 1)[0], default)
        label = STORMSHIELD_SHORT_LABELS.get(key, name)
        for version in versions:
            fix = {"product": key, "name": label, "branch": ".".join(version.split(".")[:2]), "fixed": version,
                   "upcoming": False, "text": line}
            if fix not in fixes:
                fixes.append(fix)
    return fixes


def _stormshield_ranges_from_fixes(key: str, fixes: list[dict]) -> list[tuple[str, dict]]:
    """Affected ranges when the advisory gives only fixed versions: below the fix of each branch, and
    every version older than the oldest listed branch."""
    mine = sorted((f["fixed"] for f in fixes if f["product"] == key and f["fixed"]), key=_vtuple)
    if len(mine) == 1:
        return [(key, {"end_excl": mine[0]})]
    out = [(key, {"start_incl": ".".join(v.split(".")[:2]), "end_excl": v}) for v in mine]
    if mine:
        out.append((key, {"end_excl": ".".join(mine[0].split(".")[:2])}))
    return out


def stormshield_products_table(article: str) -> list[tuple[str, bool, str]]:
    """Rows of the 'Impacted products' table: (product, affected, Stormshield severity or UNKNOWN)."""
    lower = article.lower()
    at = lower.find("impacted products")
    if at < 0:
        return []
    start = lower.find("<table", at)
    end = lower.find("</table", start) if start >= 0 else -1
    if start < 0:
        return []
    rows = []
    for chunk in re.split(r"(?i)</tr\s*>", article[start: end if end > 0 else len(article)])[:50]:
        cells = []
        for part in re.split(r"(?i)</td\s*>", chunk)[:-1]:
            at_td = part.lower().rfind("<td")
            if at_td >= 0:
                cells.append(_html_to_text(part[at_td:].partition(">")[2][:2000]))
        if len(cells) < 2 or not cells[0]:
            continue
        detail = cells[-1] if len(cells) > 2 else ""
        rows.append((cells[0], not _STORMSHIELD_NOT_AFFECTED_RE.search(detail),
                     STORMSHIELD_SEVERITY.get(cells[1].strip().lower(), "UNKNOWN")))
    return rows


def _stormshield_article(page: str) -> str:
    """The advisory itself (<article>...</article>), without the site's menus."""
    page = (page or "")[:STORMSHIELD_PAGE_MAX_CHARS]
    lower = page.lower()
    start = lower.find("<article")
    end = lower.find("</article", start) if start >= 0 else -1
    return page[start: end if end > 0 else len(page)] if start >= 0 else page


def vuln_from_stormshield(adv_id: str, title: str, link: str, published: str = "", page: str | None = None) -> Vuln:
    """Build a Vuln from one RSS item and, when it could be read, the advisory page: affected products and
    versions, fixed versions, CVSS base score and vector, CVEs. Without the page the Vuln has no severity:
    it is retried on later runs."""
    v = Vuln(id=adv_id, title=re.sub(r"\s+", " ", title or "").strip()[:300], published=published,
             advisory=(adv_id, link), references=[link], source="stormshield", vendor="stormshield")
    article = _stormshield_article(page or "")
    header_end = article.lower().find("</table")
    header = article[: header_end if header_end > 0 else 0]
    v.cves = list(dict.fromkeys(CVE_RE.findall(header)))[:200]
    label = re.search(r"class=[\"'][^\"']*\bseverity\b[^\"']*[\"']\s*>\s*([A-Za-z]+)", header)
    own = STORMSHIELD_SEVERITY.get(label.group(1).lower(), "UNKNOWN") if label else "UNKNOWN"
    details = re.search(r"(?is)Vulnerability details\s*</h2>(.{0,20000}?)<h2", article)
    v.description = _html_to_text(details.group(1))[:3000] if details else ""

    table = stormshield_products_table(article)
    names: dict[str, str] = {}
    for name, affected, _severity in table:
        if affected:
            names.setdefault(norm_product(name), name)
    # One section per product: '<h2 class="product">Stormshield Network Security</h2>' ... up to the next one.
    heads = [m for m in re.finditer(r"(?is)<h2[^>]*class=[\"']product[\"'][^>]*>(.{0,500}?)</h2", article)
             if not _html_to_text(m.group(1)).lower().startswith("cvss")][:STORMSHIELD_MAX_SECTIONS]
    scores: list[tuple[float, str]] = []
    for i, head in enumerate(heads):
        section = article[head.start(): heads[i + 1].start() if i + 1 < len(heads) else len(article)]
        name = _html_to_text(head.group(1))[:100]
        key = norm_product(name)
        if not key or (table and key not in names):
            continue  # a section of a product the table lists as not impacted
        versions = parse_stormshield_versions(_stormshield_lines((_stormshield_row_after(section, "Impacted version")
                                                                  or [""])[-1]), key)
        fixes = parse_stormshield_fixes(_stormshield_lines((_stormshield_row_after(section, ">Solution<")
                                                            or [""])[-1]), key, name)
        if versions is None:  # the page says this product is not impacted
            continue
        if not versions:
            versions = _stormshield_ranges_from_fixes(key, fixes)
        names.setdefault(key, name)
        for item in versions:
            if item not in v.affected:
                v.affected.append(item)
        v.fixes += [f for f in fixes if f not in v.fixes]
        base = re.search(r"CVSS Base score:\s*([0-9]{1,2}(?:\.[0-9])?)(?![0-9.])", section, re.IGNORECASE)
        if base:
            version = re.search(r"CVSS v([0-9.]+) Overall", section)
            vector = re.search(r"CVSS Vector:.{0,300}?\((AV:[A-Za-z:/]+)\)", section[base.end():], re.DOTALL)
            prefix = f"CVSS:{version.group(1)}/" if version else ""
            scores.append((_score(base.group(1)), prefix + vector.group(1) if vector else ""))
    v.products = list(names.values())
    if scores:
        v.score, v.cvss_vector = max(scores)
    worst = max((s for _n, affected, s in table if affected), key=lambda x: SEVERITY_ORDER.get(x, 0), default=own)
    v.severity = severity_from_score(v.score) if v.score else (worst if worst in SEVERITY_ORDER else own)
    return v


def stormshield_not_affected(page: str) -> bool:
    """True when an advisory page says that no Stormshield product is affected: an 'Impacted products' table
    with only 'not impacted' rows, or no product table and a severity of 'None' (news about a third-party flaw)."""
    article = _stormshield_article(page or "")
    table = stormshield_products_table(article)
    if table:
        return not any(affected for _n, affected, _s in table)
    if _STORMSHIELD_NO_PRODUCT_RE.search(_html_to_text(article[:50_000])):
        return True
    header_end = article.lower().find("</table")
    header = article[: header_end if header_end > 0 else 0]
    label = re.search(r"class=[\"'][^\"']*\bseverity\b[^\"']*[\"']\s*>\s*([A-Za-z]+)", header)
    return bool(label and label.group(1).lower() == "none") and not re.search(
        r"(?i)<h2[^>]*class=[\"']product[\"']", article)


def fetch_stormshield(cfg: Config, now: datetime | None = None, session=requests, sleep=None) -> list[Vuln]:
    """Advisories published in Stormshield's security advisories feed during the last `cfg.days_back` days."""
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=cfg.days_back)
    r = http_get(session, STORMSHIELD_RSS_URL, sleep=sleep, what="Stormshield RSS")
    try:
        root = ElementTree.fromstring(r.content)
    except Exception as exc:  # defusedxml raises several exception types
        raise SourceError(f"Stormshield RSS is not valid XML: {type(exc).__name__}") from exc

    vulns = []
    items = root.findall("./channel/item")
    in_window = 0
    for item in items:
        title = (item.findtext("title") or "").strip()
        try:
            published = parsedate_to_datetime(item.findtext("pubDate") or "")
        except (TypeError, ValueError, IndexError, OverflowError):
            print(f"[WARN] Stormshield RSS: item '{_truncate(title, 60)}' has no valid pubDate, skipped")
            continue
        if published.tzinfo is None:
            published = published.replace(tzinfo=timezone.utc)
        if published < start:
            continue
        in_window += 1
        m = STORMSHIELD_LINK_RE.match((item.findtext("link") or "").strip())
        if not m:
            print(f"[WARN] Stormshield RSS: item '{_truncate(title, 60)}' has no advisory number, skipped")
            continue
        number = f"{m.group(1)}-{m.group(2)}"
        adv_id = f"STORM-{number}"
        # The page address is built from the advisory number, never taken from the feed.
        link = STORMSHIELD_ADVISORY_URL.format(number)
        page = None
        try:
            page = http_get(session, link, attempts=2, sleep=sleep, what=f"Stormshield {adv_id}").text
        except SourceError as exc:
            print(f"[WARN] {exc}, using the RSS text")
        try:
            if page is not None and stormshield_not_affected(page):
                print(f"[SKIP] {adv_id}: Stormshield states that none of its products is affected")
                continue
            vuln = vuln_from_stormshield(adv_id, title, link, published.strftime("%Y-%m-%d"), page)
        except (ValueError, TypeError, AttributeError, KeyError, IndexError) as exc:
            print(f"[WARN] Stormshield RSS: item '{_truncate(title, 60)}' unusable ({type(exc).__name__}), skipped")
            continue
        if page is not None and not vuln.affected:
            print(f"[WARN] {adv_id}: no affected version could be read from the advisory page")
        vulns.append(vuln)
    if items and in_window >= STORMSHIELD_FEED_SIZE and in_window == len(items):
        print(f"[WARN] Stormshield: the {len(items)} advisories of the feed all fall in the look-back window; "
              "older ones of the window are not listed by Stormshield")
    return vulns


# ── Cisco (PSIRT RSS + CSAF, optional openVuln API) ───────────────────────────
CISCO_RSS_URL = "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"
CISCO_ADVISORY_URL = "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/{}"
CISCO_CSAF_URL = "https://sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory/{0}/csaf/{0}.json"
CISCO_TOKEN_URL = "https://id.cisco.com/oauth2/default/v1/token"
CISCO_OPENVULN_URL = "https://apix.cisco.com/security/advisories/v2/OSType/{}"
CISCO_ID_RE = re.compile(r"(cisco-sa-[A-Za-z0-9][A-Za-z0-9-]{2,80})")
CISCO_URL_RE = re.compile(r"https?://(?:sec\.cloudapps|tools)\.cisco\.com/security/center/content/"
                          r"CiscoSecurityAdvisory/(cisco-sa-[A-Za-z0-9][A-Za-z0-9-]{2,80})", re.IGNORECASE)
CISCO_MAX_PRODUCTS = 20_000  # an IOS advisory lists about 3 500 affected releases
CISCO_SEVERITY = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}
# Watched by default: routing, switching, firewalls, VPN, identity and the most common network products.
CISCO_DEFAULT_PRODUCTS = (
    "IOS Software", "IOS XE", "IOS XR", "NX-OS", "Adaptive Security Appliance", "Firepower", "Secure Firewall",
    "FXOS", "Identity Services Engine", "Secure Client", "AnyConnect", "Meraki", "SD-WAN", "Catalyst Center",
    "Wireless LAN Controller", "Small Business", "Expressway", "Unified Communications Manager", "Secure Email",
)
# Names of the CSAF product families and names people use -> one short name per software.
CISCO_ALIASES = {
    "ciscoios": "ios", "ciscoiossoftware": "ios", "iossoftware": "ios",
    "ciscoiosxe": "iosxe", "ciscoiosxesoftware": "iosxe", "iosxesoftware": "iosxe",
    "ciscoiosxr": "iosxr", "ciscoiosxrsoftware": "iosxr", "iosxrsoftware": "iosxr",
    "cisconxos": "nxos", "cisconxossoftware": "nxos", "nxossoftware": "nxos",
    "ciscoasa": "asa", "asasoftware": "asa", "adaptivesecurityappliance": "asa",
    "ciscoadaptivesecurityapplianceasasoftware": "asa",
    "ciscosecurefirewalladaptivesecurityapplianceasasoftware": "asa",
    "ciscoftd": "ftd", "firepowerthreatdefense": "ftd", "securefirewallthreatdefense": "ftd",
    "ciscofirepowerthreatdefensesoftware": "ftd", "ciscofirepowerthreatdefenseftdsoftware": "ftd",
    "ciscosecurefirewallthreatdefenseftdsoftware": "ftd",
    "ciscofmc": "fmc", "firepowermanagementcenter": "fmc", "securefirewallmanagementcenter": "fmc",
    "ciscofirepowermanagementcentersoftware": "fmc", "ciscofirepowermanagementcenterfmcsoftware": "fmc",
    "ciscosecurefirewallmanagementcenterfmcsoftware": "fmc",
    "ciscofxos": "fxos", "ciscofxossoftware": "fxos", "ciscofirepowerextensibleoperatingsystemfxos": "fxos",
    "ciscoise": "ise", "identityservicesengine": "ise", "ciscoidentityservicesengine": "ise",
    "ciscoidentityservicesenginesoftware": "ise",
    "anyconnect": "secureclient", "ciscosecureclient": "secureclient",
    "ciscoanyconnectsecuremobilityclient": "secureclient",
    "expressway": "expressway",  # listed so that 'Expressway' alone is Cisco's, not a UniFi Express
    "ciscoexpressway": "expressway", "ciscoexpresswayseries": "expressway",
    "ciscotelepresencevideocommunicationservervcsexpressway": "expressway",
}
CISCO_SHORT_NAMES = {"ios", "iosxe", "iosxr", "nxos", "asa", "ftd", "fmc", "fxos", "ise", "secureclient", "expressway"}
CISCO_SHORT_LABELS = {"ios": "IOS", "iosxe": "IOS XE", "iosxr": "IOS XR", "nxos": "NX-OS", "asa": "ASA", "ftd": "FTD",
                      "fmc": "FMC", "fxos": "FXOS", "ise": "ISE", "secureclient": "Secure Client",
                      "expressway": "Expressway"}
# Short name -> OS type of the openVuln API (the only products for which it gives the first fixed release).
CISCO_OS_TYPES = {"ios": "ios", "iosxe": "iosxe", "nxos": "nxos", "asa": "asa", "ftd": "ftd", "fmc": "fmc",
                  "fxos": "fxos"}
_CISCO_NOT_FIXED_RE = re.compile(r"\b(?:migrate|not\s+(?:vulnerable|affected)|no\s+fix|end[- ]of|contact)\b",
                                 re.IGNORECASE)
_CISCO_RELEASE = r"[A-Za-z]?[0-9]+(?:[.()][0-9A-Za-z]+)*(?:\s*(?:patch|p)\s*[0-9]+)?"
_CISCO_VERSION_RE = re.compile(r"^" + _CISCO_RELEASE + r"$", re.IGNORECASE)
_CISCO_RELEASE_RE = re.compile(r"(?<![0-9A-Za-z.])" + _CISCO_RELEASE + r"(?![0-9A-Za-z])", re.IGNORECASE)
_CISCO_STOP_WORDS = {"cisco", "release", "releases", "and", "series", "software", "the", "for", "of"}


def cisco_product_hint(name: str) -> bool:
    """True if a normalised product name is a Cisco one."""
    return name.startswith(("cisco", "meraki", "webex", "catalyst", "nexus", "firepower", "anyconnect")) \
        or name in CISCO_SHORT_NAMES


def cisco_literal(version: str) -> str:
    """A Cisco release written one way only: '3.3 Patch 1', '3.3.0 p1' -> '3.3p1'; '17.9.0' -> '17.9'
    (Cisco writes the same ISE release both ways in one advisory)."""
    text = re.sub(r"\s+", "", (version or "").lower()[:100]).replace("patch", "p").lstrip("v")
    return re.sub(r"(?:\.0)+(?=p[0-9]|$)", "", text)


def _cisco_csaf_products(doc: dict) -> dict[str, tuple[str, str]]:
    """{product_id: (product family, release)} of a Cisco CSAF product tree. An 'X:Y' ID (release X installed
    on platform Y) is read as release X."""
    names: dict[str, tuple[str, str]] = {}
    count = 0

    def walk(branches, family="", release=""):
        nonlocal count
        for b in (branches if isinstance(branches, list) else [])[:5000]:
            if not isinstance(b, dict) or count > CISCO_MAX_PRODUCTS:
                return
            count += 1
            cat, name = b.get("category"), str(b.get("name") or "")[:200]
            fam = name if cat in ("product_family", "product_name") else family
            rel = name if cat in ("service_pack", "product_version") else release
            pid = (b.get("product") or {}).get("product_id") if isinstance(b.get("product"), dict) else None
            if isinstance(pid, str) and fam:
                names[pid] = (fam, rel if cat in ("service_pack", "product_version") else "")
            walk(b.get("branches"), fam, rel)

    walk((doc.get("product_tree") or {}).get("branches"))
    for rel in ((doc.get("product_tree") or {}).get("relationships") or [])[:CISCO_MAX_PRODUCTS]:
        full = (rel.get("full_product_name") or {}).get("product_id") if isinstance(rel, dict) else None
        ref = rel.get("product_reference") if isinstance(rel, dict) else None
        if isinstance(full, str) and isinstance(ref, str) and ref in names:
            names[full] = names[ref]
    return names


def parse_cisco_fixed_releases(text: str) -> list[tuple[str, str, str]]:
    """'First Fixed Release' tables of the 'Fixed Software' note, flattened by Cisco into one line per table:
    'Cisco ISE Release  First Fixed Release   3.2 and earlier  Migrate to fixed release.   3.3  3.3 Patch 12'
    -> [('Cisco ISE', '3.3', '3.3 Patch 12')]: (table label, release, first fixed release)."""
    out: list[tuple[str, str, str]] = []
    for line in (text or "")[:200_000].splitlines()[:2000]:
        label, sep, rest = line.partition("First Fixed Release")
        if not sep:
            continue
        label = re.sub(r"\s+Release\s*$", "", label.strip())[:200]
        cells = [_html_to_text(re.sub(r"\(\s*<sup>.*?</sup>\s*\)", "", c))
                 for c in re.split(r"\s{2,}", rest.strip())[:200]]
        for release, fixed in zip(cells[0::2], cells[1::2], strict=False):
            fixed = re.sub(r"\s*\([0-9]\)$", "", fixed).strip()
            if not fixed or _CISCO_NOT_FIXED_RE.search(fixed) or not re.search(r"[0-9]", fixed):
                continue
            release = re.sub(r"\s*\([0-9]\)$", "", release).strip()
            branch = release if _CISCO_VERSION_RE.match(release) else ""
            first = _CISCO_RELEASE_RE.search(fixed)  # '7.9.2 and SMU asr9k-x64-7.9.2.CSCwn39554' -> '7.9.2'
            if first:
                out.append((label, branch, first.group(0)[:60]))
    return out


def vuln_from_cisco(adv_id: str, title: str, description: str, rating: str, published: str = "",
                    doc: dict | None = None) -> Vuln:
    """Build a Vuln from one RSS item and, when it could be read, the advisory's CSAF file: exact affected
    releases of each product, CVSS, CVEs, first publication date, and the 'First Fixed Release' tables."""
    link = CISCO_ADVISORY_URL.format(adv_id)
    text = _html_to_text(description)
    text = re.split(r"\s*This advisory is available at the following link", text)[0][:3000]
    v = Vuln(id=adv_id, title=re.sub(r"\s+", " ", title or "").strip()[:300], description=text, published=published,
             advisory=(adv_id, link), references=[link], source="cisco", vendor="cisco")
    v.severity = CISCO_SEVERITY.get((rating or "").lower(), "UNKNOWN")
    v.cves = list(dict.fromkeys(CVE_RE.findall(description or "")))[:200]
    if not isinstance(doc, dict):
        return v
    document: dict = doc["document"] if isinstance(doc.get("document"), dict) else {}
    release = str((document.get("tracking") or {}).get("initial_release_date") or "")[:10]
    if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", release):
        v.published = release
    notes = [n for n in (document.get("notes") or []) if isinstance(n, dict)][:50]
    summary = next((str(n.get("text") or "") for n in notes if n.get("title") == "Summary"), "")
    if summary:
        v.description = _html_to_text(summary)[:3000]
    names = _cisco_csaf_products(doc)
    families: dict[str, str] = {}
    seen: set[tuple[str, str]] = set()
    for item in (doc.get("vulnerabilities") or [])[:500]:
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("cve"), str) and item["cve"] not in v.cves:
            v.cves.append(item["cve"])
        for score in item.get("scores") or []:
            for key in ("cvss_v4", "cvss_v3"):
                cvss = score.get(key) if isinstance(score, dict) else None
                if isinstance(cvss, dict) and _score(cvss.get("baseScore")) > v.score:
                    v.score = _score(cvss.get("baseScore"))
                    v.cvss_vector = str(cvss.get("vectorString") or "")[:200]
        for pid in ((item.get("product_status") or {}).get("known_affected") or [])[:CISCO_MAX_PRODUCTS]:
            family, rel = names.get(pid, ("", "")) if isinstance(pid, str) else ("", "")
            key = norm_product(family)
            if not key:
                continue
            # Short name when there is one: 'Cisco ASA' rather than 'Cisco Secure Firewall Adaptive ... Software'.
            families.setdefault(key, f"Cisco {CISCO_SHORT_LABELS[key]}" if key in CISCO_SHORT_LABELS else family)
            entry = (key, cisco_literal(rel) if rel else "*")
            if entry not in seen:
                seen.add(entry)
                v.affected.append((key, {"literal": rel} if rel else {"all": True}))
    v.products = list(families.values())
    if v.score:
        v.severity = severity_from_score(v.score)
    fixed_note = next((str(n.get("text") or "") for n in notes if n.get("title") == "Fixed Software"), "")
    def words(text: str) -> set[str]:
        return set(re.findall(r"[a-z0-9]+", text.lower())) - _CISCO_STOP_WORDS

    for label, branch, fixed in parse_cisco_fixed_releases(fixed_note):
        # The table names the product its own way ('Cisco ISE and ISE-PIC'): match it on shared words.
        wanted = words(label)
        targets = [k for k, family in families.items()
                   if wanted & (words(family) | {k} | words(CISCO_SHORT_LABELS.get(k, "")))] or (
            list(families)[:1] if len(families) == 1 else [])
        for key in targets:
            fix = {"product": key, "name": CISCO_SHORT_LABELS.get(key, families[key]), "branch": branch,
                   "fixed": fixed, "upcoming": False, "text": label}
            if fix not in v.fixes:
                v.fixes.append(fix)
    return v


def _cisco_date(raw: str) -> datetime | None:
    """pubDate of Cisco's feed: '2026-12-17 20:53:21.0' (UTC), or an RFC 822 date."""
    raw = (raw or "").strip()
    try:
        return datetime.strptime(raw[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    try:
        parsed = parsedate_to_datetime(raw)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def cisco_first_fixed(cfg: Config, vulns: list[Vuln], session=requests, sleep=None) -> None:
    """With openVuln API credentials: ask Cisco which advisories affect each installed IOS, IOS XE, NX-OS, ASA,
    FTD, FMC or FXOS release and their first fixed releases, and add those fixes to the advisories. Never
    raises: the alerts are still sent without them."""
    wanted = {key: version for key, version in cfg.installed_versions.items() if key in CISCO_OS_TYPES}
    if not wanted or not vulns:
        return
    try:
        r = session.post(CISCO_TOKEN_URL, data={"grant_type": "client_credentials", "client_id": cfg.cisco_client_id,
                                                "client_secret": cfg.cisco_client_secret},
                         headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT)
        if r.status_code >= 400:
            raise SourceError(f"HTTP {r.status_code}")
        token = r.json()["access_token"]
        if not isinstance(token, str) or not token:
            raise ValueError("no token")
    except (requests.RequestException, SourceError, ValueError, KeyError, TypeError) as exc:
        print(f"[WARN] Cisco openVuln: no access token ({type(exc).__name__}"
              f"{': ' + str(exc) if isinstance(exc, SourceError) else ''}); fixed releases not added")
        return
    by_id = {v.id.lower(): v for v in vulns}
    for key, version in wanted.items():
        try:
            data = http_get(session, CISCO_OPENVULN_URL.format(CISCO_OS_TYPES[key]), params={"version": version},
                            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                            attempts=2, sleep=sleep, what=f"Cisco openVuln {CISCO_SHORT_LABELS[key]}").json()
        except SourceError as exc:
            print(f"[WARN] {exc}" + (" (no advisory for this release)" if "HTTP 404" in str(exc) else ""))
            continue
        except ValueError:
            print(f"[WARN] Cisco openVuln {CISCO_SHORT_LABELS[key]}: invalid JSON")
            continue
        advisories = data.get("advisories") if isinstance(data, dict) else None
        for adv in (advisories if isinstance(advisories, list) else [])[:2000]:
            vuln = by_id.get(str(adv.get("advisoryId") or "").lower()) if isinstance(adv, dict) else None
            fixed = adv.get("firstFixed") if vuln else None
            for release in (fixed if isinstance(fixed, list) else [])[:50]:
                if not isinstance(release, str) or not release.strip() or not vuln:
                    continue
                fix = {"product": key, "name": CISCO_SHORT_LABELS[key], "branch": "", "fixed": release.strip()[:60],
                       "upcoming": False, "text": "openVuln"}
                if fix not in vuln.fixes:
                    vuln.fixes.append(fix)


def fetch_cisco(cfg: Config, now: datetime | None = None, session=requests, sleep=None) -> list[Vuln]:
    """Advisories first published in Cisco's PSIRT feed during the last `cfg.days_back` days."""
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=cfg.days_back)
    r = http_get(session, CISCO_RSS_URL, sleep=sleep, what="Cisco RSS")
    try:
        root = ElementTree.fromstring(r.content)
    except Exception as exc:  # defusedxml raises several exception types
        raise SourceError(f"Cisco RSS is not valid XML: {type(exc).__name__}") from exc

    vulns = []
    items = root.findall("./channel/item")
    in_window = 0
    for item in items:
        title = (item.findtext("title") or "").strip()
        updated = _cisco_date(item.findtext("pubDate") or "")
        if updated is None:
            print(f"[WARN] Cisco RSS: item '{_truncate(title, 60)}' has no valid pubDate, skipped")
            continue
        if updated < start:
            continue
        in_window += 1
        m = CISCO_ID_RE.search(item.findtext("link") or "")
        if not m:
            print(f"[WARN] Cisco RSS: item '{_truncate(title, 60)}' has no advisory ID, skipped")
            continue
        adv_id = m.group(1)
        description = item.findtext("description") or ""
        rating = re.search(r"Security Impact Rating:\s*([A-Za-z]+)", description)
        if rating and rating.group(1).lower() == "informational":
            print(f"[SKIP] {adv_id}: informational (advance notice or information, no fix to apply)")
            continue
        doc = None
        try:
            doc = http_get(session, CISCO_CSAF_URL.format(adv_id), attempts=2, sleep=sleep,
                           what=f"Cisco CSAF {adv_id}").json()
        except (SourceError, ValueError) as exc:
            print(f"[WARN] {exc if isinstance(exc, SourceError) else f'Cisco CSAF {adv_id}: invalid JSON'}, "
                  "using the RSS text")
        try:
            vuln = vuln_from_cisco(adv_id, title, description, rating.group(1) if rating else "",
                                   updated.strftime("%Y-%m-%d"), doc if isinstance(doc, dict) else None)
        except (ValueError, TypeError, AttributeError, KeyError, IndexError) as exc:
            print(f"[WARN] Cisco RSS: item '{_truncate(title, 60)}' unusable ({type(exc).__name__}), skipped")
            continue
        if vuln.published and vuln.published < start.strftime("%Y-%m-%d"):
            print(f"[SKIP] {adv_id}: update of an advisory first published on {vuln.published}")
            continue
        vulns.append(vuln)
    if items and in_window == len(items):
        print(f"[WARN] Cisco: the {len(items)} advisories of the feed all fall in the look-back window; "
              "older ones of the window are not listed by Cisco")
    if cfg.cisco_client_id and cfg.cisco_client_secret:
        cisco_first_fixed(cfg, vulns, session=session, sleep=sleep)
    return vulns


# ── Cohesity, with NetBackup (advisories repository on GitHub) ────────────────
COHESITY_COMMITS_URL = "https://github.com/cohesity/SecAdvisory/commits/master.atom"
COHESITY_RAW_URL = "https://raw.githubusercontent.com/cohesity/SecAdvisory/master/{}.md"
COHESITY_ADVISORY_URL = "https://github.com/cohesity/SecAdvisory/blob/master/{}.md"
COHESITY_ID = r"(?:COH-[0-9]{4}-[0-9]{4}|CVE-[0-9]{4}-[0-9]{4,7})"
COHESITY_CREATE_RE = re.compile(r"^\s*(?:create|add(?:ed)?|publish(?:ed)?|new)\b.{0,80}?\b(" + COHESITY_ID + r")\.md\b",
                                re.IGNORECASE)
COHESITY_UPDATE_RE = re.compile(r"^\s*(?:update|updated|edit|fix|correct)\w*\b.{0,80}?\b(" + COHESITY_ID + r")\.md\b",
                                re.IGNORECASE)
COHESITY_URL_RE = re.compile(r"https?://github\.com/cohesity/SecAdvisory/blob/[^/\s]+/(" + COHESITY_ID + r")\.md",
                             re.IGNORECASE)
COHESITY_MAX_CHARS = 200_000
ATOM_NS = "{http://www.w3.org/2005/Atom}"
# Cohesity's products, NetBackup included (bought from Veritas in 2024): normalised names.
COHESITY_PRODUCT_PREFIXES = ("cohesity", "netbackup", "veritasnetbackup", "dataplatform", "dataprotect", "helios",
                             "smartfiles")
COHESITY_ALIASES = {
    "veritasnetbackup": "netbackup",
    "cohesitynetbackup": "netbackup",
    "dataplatform": "cohesitydataplatform",
    "dataprotect": "cohesitydataplatform",
    "cohesitydataprotect": "cohesitydataplatform",
    "netbackupflex": "netbackupflexappliance",
    "flexappliance": "netbackupflexappliance",
}
_COHESITY_VERSION = r"v?([0-9]+(?:\.[0-9]+)*[a-z]?(?:[_-][a-z]*[0-9]+)*)"
_COHESITY_BEFORE_RE = re.compile(r"(?:^|\b(?:versions?\s+)?)(?:before|prior\s+to|earlier\s+than|below|<)\s*"
                                 + _COHESITY_VERSION, re.IGNORECASE)
_COHESITY_AND_BELOW_RE = re.compile(_COHESITY_VERSION + r"\s+(?:and|or)\s+(?:below|earlier|prior|lower|older)\b",
                                    re.IGNORECASE)
_COHESITY_SPAN_RE = re.compile(_COHESITY_VERSION + r"\s*(?:to|through|-|–)\s*" + _COHESITY_VERSION + r"(?![0-9.])",
                               re.IGNORECASE)
_COHESITY_BRANCH_RE = re.compile(r"\b([0-9]+(?:\.[0-9]+)*)\.x\b", re.IGNORECASE)
_COHESITY_ALL_RE = re.compile(r"\ball\s+versions?\b", re.IGNORECASE)
_COHESITY_FIX_RE = re.compile(
    r"\b(?:upgrad\w*|update\w*|fixed|remediated)\b.{0,80}?\b(?:to|in)\b\s*(?:version\s+)?(.{1,160})", re.IGNORECASE)
_COHESITY_ALL_OF_RE = re.compile(_COHESITY_VERSION + r"\s+all\s+versions?\b", re.IGNORECASE)
_COHESITY_SCORE_RE = re.compile(r"CVSS\s*(?:v?([0-9.]+))?\s*Base\s+Score\s*:?\s*([0-9]{1,2}(?:\.[0-9])?)(?![0-9.])"
                                r"([^\n]{0,200})", re.IGNORECASE)


def cohesity_product_hint(name: str) -> bool:
    """True if a normalised product name is a Cohesity one (NetBackup included)."""
    return name.startswith(COHESITY_PRODUCT_PREFIXES)


def _markdown_sections(text: str, level: int) -> list[tuple[str, str]]:
    """[(heading, body)] of the headings of one level ('## ', '### '...) of a Markdown text."""
    marker = "#" * level + " "
    out: list[tuple[str, str]] = []
    heading, body = "", []  # type: tuple[str, list[str]]
    for line in text.splitlines()[:5000]:
        if line.startswith(marker):
            if heading or body:
                out.append((heading, "\n".join(body)))
            heading, body = line[len(marker):].strip(), []
        else:
            body.append(line)
    out.append((heading, "\n".join(body)))
    return out


def parse_cohesity_ranges(text: str) -> list[dict]:
    """Affected versions of one line: 'Versions before 11.1' -> end_excl; '6.8.1_u4 and below' -> end_incl;
    '6.5.1b to 6.5.1d-hotfix10' -> span; '5.x, 6.x prior to 6.1.1c' -> branches; 'All versions' -> all."""
    ranges: list[dict] = []
    for part in re.split(r"[,;]|\band\b(?!\s+(?:below|earlier|prior|lower|older))", text[:500])[:30]:
        part = part.strip()
        if not part:
            continue
        branch = _COHESITY_BRANCH_RE.search(part)
        start = {"start_incl": branch.group(1)} if branch else {}
        if (m := _COHESITY_ALL_OF_RE.search(part)):  # '6.6.0d all versions': every build of 6.6.0d
            ranges.append({"prefix": m.group(1)})
        elif (m := _COHESITY_SPAN_RE.search(part)):
            ranges.append({"start_incl": m.group(1), "end_incl": m.group(2)})
        elif (m := _COHESITY_AND_BELOW_RE.search(part)):
            ranges.append({**start, "end_incl": m.group(1)})
        elif (m := _COHESITY_BEFORE_RE.search(part)):
            ranges.append({**start, "end_excl": m.group(1)})
        elif branch:
            ranges.append({"prefix": branch.group(1)})
        elif _COHESITY_ALL_RE.search(part):
            ranges.append({"all": True})
    ranges = [r for i, r in enumerate(ranges) if r not in ranges[:i]]
    # '6.8.1_u4 and below, 7.0.1 and below': each upper bound is for its own branch; only the lowest one also
    # covers every older version. A branch between two listed ones is treated as affected.
    bounds = sorted((r for r in ranges if set(r) <= {"end_incl", "end_excl"}),
                    key=lambda r: _vtuple(r.get("end_incl") or r.get("end_excl") or ""))
    for previous, current in zip(bounds, bounds[1:], strict=False):
        parts = list(_vtuple((previous.get("end_incl") or previous.get("end_excl") or "").partition("_")[0])[:2])
        if len(parts) == 2:
            current["start_incl"] = f"{parts[0]}.{parts[1] + 1}"
    return ranges


def _cohesity_versions(text: str) -> list[str]:
    """Versions named in a remediation sentence: 'Upgrade to version 11.1 or later' -> ['11.1']."""
    found = []
    for m in _COHESITY_FIX_RE.finditer(text[:1000]):
        found += [v for v in re.findall(r"(?<![\w.])" + _COHESITY_VERSION + r"(?![\w.])", m.group(1))
                  if re.search(r"[0-9]\.[0-9]", v)]
    return list(dict.fromkeys(found))[:10]


def _cohesity_item(line: str) -> tuple[str, str] | None:
    """'- NetBackup: Versions before 11.1' or 'Cohesity DataPlatform - 6.6.0d all versions' -> (product, text)."""
    line = re.sub(r"^\s*[-*]\s*", "", line).strip()
    m = re.match(r"^([A-Za-z][\w .&()/+-]{1,80}?)\s*(?::|\s-\s)\s*(.+)$", line)
    if not m:
        return None
    return re.sub(r"\s*\(.*?\)\s*$", "", m.group(1)).strip(), m.group(2).strip()


def vuln_from_cohesity(adv_id: str, markdown: str, published: str = "") -> Vuln:
    """Build a Vuln from one advisory file of Cohesity's repository: products, affected versions, fixes,
    CVSS, CVEs. Reads both layouts: the current one ('## Summary', '### Issue', '#### Affected Versions',
    '#### Remediation') and the older one ('### Problem Description', '#### Affected Product Code Base',
    '### Resolution')."""
    text = (markdown or "")[:COHESITY_MAX_CHARS].replace("\r\n", "\n")
    link = COHESITY_ADVISORY_URL.format(adv_id)
    v = Vuln(id=adv_id, published=published, advisory=(adv_id, link), references=[link], source="cohesity",
             vendor="cohesity")
    v.cves = list(dict.fromkeys(CVE_RE.findall(text)))[:200]
    if adv_id.startswith("CVE-") and adv_id not in v.cves:
        v.cves.insert(0, adv_id)
    headline = re.search(r"^#\s+(?:Security Advisory for\s+)?(.+)$", text, re.MULTILINE)
    # Old layout: '## Man-in-the-middle Vulnerability related to vCenter  [CVE-2019-11242]'.
    second = re.search(r"^##\s+(?!Revision|Summary|Issues?\b|Acknowledg|Questions|Disclaimer|Additional)(.+?)\s*"
                       r"(?:\[[^\]]*\])?\s*$", text, re.MULTILINE)
    # Current layout: one '### <title>' (or '### Issue 1: <title>') per issue under '## Issue' / '## Issues'.
    issue_block = next((b for h, b in _markdown_sections(text, 2) if re.match(r"issues?$", h, re.IGNORECASE)), "")
    issues = [re.sub(r"^Issue\s*[0-9]*\s*:\s*", "", h, flags=re.IGNORECASE).strip()
              for h, _ in _markdown_sections(issue_block, 3) if h]
    summary = re.search(r"(?ims)^##\s+Summary\s*$(.+?)(?=^##\s)", text + "\n## ")
    problem = re.search(r"(?ims)^###\s+Problem Description\s*$(.+?)(?=^##)", text + "\n## ")
    found = summary or problem
    v.description = re.sub(r"\s+", " ", found.group(1)).strip()[:3000] if found else ""
    if issues:
        v.title = " · ".join(issues)[:300]
    elif second:
        v.title = second.group(1).strip()[:300]
    elif headline:
        v.title = headline.group(1).strip()[:300]

    scores = []
    for m in _COHESITY_SCORE_RE.finditer(text):
        version = (m.group(1) or "3").strip(".")
        vector = re.search(r"CVSS:[0-9.]+/[A-Za-z0-9:/]+", m.group(3))
        scores.append((version.startswith("4"), _score(m.group(2)), vector.group(0) if vector else ""))
    if scores:
        # CVSS 4.0 when the advisory gives it (as Palo Alto Networks), otherwise 3.x; the most severe issue.
        best = max(scores)
        v.score, v.cvss_vector = best[1], best[2]
    label = re.search(r"rated\s+(critical|high|medium|moderate|low)\b", v.description, re.IGNORECASE)
    v.severity = severity_from_score(v.score) if v.score else (
        {"moderate": "MEDIUM"}.get(label.group(1).lower(), label.group(1).upper()) if label else "UNKNOWN")

    names: dict[str, str] = {}
    blocks = [b for h, b in _markdown_sections(text, 4) if re.match(r"affected (versions|product code base)", h, re.I)]
    for block in blocks:
        for line in block.splitlines()[:100]:
            item = _cohesity_item(line)
            if not item or re.search(r"\bnot\s+(?:impact|affect)", item[1], re.IGNORECASE):
                continue
            key = norm_product(item[0])
            ranges = parse_cohesity_ranges(item[1])
            if not key or not ranges:
                continue
            names.setdefault(key, item[0])
            for rng in ranges:
                if (key, rng) not in v.affected:
                    v.affected.append((key, rng))
    fix_blocks = [b for h, b in _markdown_sections(text, 4) if h.lower().rstrip(":").startswith("remediation")]
    fix_blocks += [b for h, b in _markdown_sections(text, 3) if h.lower().startswith("resolution")]
    for block in fix_blocks:
        for line in block.splitlines()[:100]:
            item = _cohesity_item(line)
            product, sentence = item if item else ("", line)
            key = norm_product(product) if product else ""
            if key not in names:
                key = next(iter(names), key)  # 'upgrading the Cohesity DataPlatform to 6.8.1_u5, 7.1' (old layout)
            for version in _cohesity_versions(sentence):
                fix = {"product": key, "name": names.get(key, product or key), "branch": ".".join(
                    re.findall(r"[0-9]+", version)[:2]), "fixed": version, "upcoming": False, "text": sentence[:200]}
                if key and fix not in v.fixes:
                    v.fixes.append(fix)
    v.products = list(names.values())
    if not v.products and headline:
        v.products = [re.sub(r"^Security Advisory for\s+", "", headline.group(1)).strip()[:100]]
    return v


def fetch_cohesity(cfg: Config, now: datetime | None = None, session=requests, sleep=None) -> list[Vuln]:
    """Advisories added to Cohesity's advisories repository on GitHub during the last `cfg.days_back` days,
    found in the repository's commit feed (no GitHub API, so no rate limit)."""
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=cfg.days_back)
    r = http_get(session, COHESITY_COMMITS_URL, sleep=sleep, what="Cohesity advisories feed")
    try:
        root = ElementTree.fromstring(r.content)
    except Exception as exc:  # defusedxml raises several exception types
        raise SourceError(f"Cohesity advisories feed is not valid XML: {type(exc).__name__}") from exc

    entries = root.findall(f"{ATOM_NS}entry")
    created: dict[str, datetime] = {}
    updated: set[str] = set()
    in_window = 0
    for entry in entries:
        title = (entry.findtext(f"{ATOM_NS}title") or "").strip()
        try:
            when = datetime.fromisoformat((entry.findtext(f"{ATOM_NS}updated") or "").strip().replace("Z", "+00:00"))
        except ValueError:
            print(f"[WARN] Cohesity: commit '{_truncate(title, 60)}' has no valid date, skipped")
            continue
        when = when if when.tzinfo else when.replace(tzinfo=timezone.utc)
        if when < start:
            continue
        in_window += 1
        m = COHESITY_CREATE_RE.match(title)
        if m:
            created[m.group(1).upper()] = min(when, created.get(m.group(1).upper(), when))
        elif (m := COHESITY_UPDATE_RE.match(title)):
            updated.add(m.group(1).upper())
        elif "readme" not in title.lower():
            print(f"[INFO] Cohesity: commit '{_truncate(title, 60)}' names no advisory file, not read")
    for adv_id in sorted(updated - set(created)):
        print(f"[INFO] Cohesity: {adv_id} was updated; an update of an advisory is not announced again")
    vulns = []
    for adv_id, when in created.items():
        try:
            markdown = http_get(session, COHESITY_RAW_URL.format(adv_id), attempts=2, sleep=sleep,
                                what=f"Cohesity {adv_id}").text
        except SourceError as exc:
            print(f"[WARN] {exc}, skipped (retried on the next run)")
            continue
        try:
            vulns.append(vuln_from_cohesity(adv_id, markdown, when.strftime("%Y-%m-%d")))
        except (ValueError, TypeError, AttributeError, KeyError, IndexError) as exc:
            print(f"[WARN] Cohesity {adv_id}: unusable ({type(exc).__name__}), skipped")
    if entries and in_window == len(entries):
        print(f"[WARN] Cohesity: the {len(entries)} latest commits all fall in the look-back window; older ones "
              "of the window are not read")
    return vulns


# ── QNAP (security advisories list API + advisory pages) ──────────────────────
QNAP_LIST_URL = "https://www.qnap.com/api/v1/security-advisory/get-list"
QNAP_ADVISORY_URL = "https://www.qnap.com/en/security-advisory/{}"
QNAP_ID_RE = re.compile(r"^(?:QSA-[0-9]{2}-[0-9]{2,3}|NAS-[0-9]{6}-[0-9]{2})$", re.IGNORECASE)
QNAP_URL_RE = re.compile(r"https?://(?:www\.)?qnap\.com/(?:[a-z]{2}(?:-[a-z]{2,4})?/)?security-advisor(?:y|ies)/"
                         r"((?:qsa-[0-9]{2}-[0-9]{2,3}|nas-[0-9]{6}-[0-9]{2}))", re.IGNORECASE)
QNAP_PAGE_MAX_CHARS = 600_000  # real pages are about 190 000 characters
QNAP_SEVERITY = {"critical": "CRITICAL", "important": "HIGH", "high": "HIGH", "moderate": "MEDIUM", "medium": "MEDIUM",
                 "low": "LOW"}
QNAP_PRODUCT_PREFIXES = (
    "qnap", "qts", "quts", "qvp", "qvr", "qumagie", "qne", "qurouter", "qunetswitch", "qufirewall", "qsw", "qhora",
    "myqnapcloud", "qfinder", "qsync", "qcenter", "qmailagent", "qulog", "hybridbackupsync", "hbs3", "tvros",
    "malwareremover", "notesstation", "qboat", "qmiix", "qtsnas",
)
QNAP_ALIASES = {"qtsnas": "qts", "hbs": "hybridbackupsync", "hbs3": "hybridbackupsync",
                "hbs3hybridbackupsync": "hybridbackupsync", "qnapqts": "qts", "qnapqutshero": "qutshero"}
# QuTS hero and QuTScloud releases start with 'h' and 'c' (h5.2.9.3410): kept, they are ignored when comparing.
_QNAP_VERSION_RE = re.compile(r"(?<![\w.])(?:version\s+)?v?([hc]?[0-9]+(?:\.(?:[0-9]+|x))+)(?![\w.])", re.IGNORECASE)


def qnap_product_hint(name: str) -> bool:
    """True if a normalised product name is a QNAP one."""
    return name.startswith(QNAP_PRODUCT_PREFIXES)


def _qnap_split(cell: str) -> tuple[str, str, bool]:
    """'QuTS hero h5.2.11 and earlier (ARM32 models)' -> ('QuTS hero', '5.2.11', True);
    'QTS version 5.2.7' -> ('QTS', '5.2.7', False); 'QuTS hero h6.0.x' -> ('QuTS hero', '6.0.x', False)."""
    cell = re.sub(r"\s+", " ", cell or "").strip()[:300]
    m = _QNAP_VERSION_RE.search(cell)
    if not m:
        return re.sub(r"\s*\(.*?\)", "", cell).strip(), "", False
    product = re.sub(r"\s+(?:version|ver\.?)\s*$", "", cell[: m.start()].strip(), flags=re.IGNORECASE)
    earlier = bool(re.search(r"\b(?:and|or)\s+(?:earlier|older|below|lower|prior)\b|\bbefore\b", cell, re.IGNORECASE))
    return product.strip(" -:"), m.group(1).lower(), earlier


def _major_minor(version: str) -> str:
    return ".".join(re.findall(r"[0-9]+", version)[:2])


def qnap_rows(page: str) -> list[tuple[str, str, str]]:
    """Rows of the affected products table of an advisory page: (affected cell, status, fixed cell). The table is
    'Affected Product | Fixed Version' or 'Affected product | Status | Fixed version'; a 'Product | Severity' table
    lists products that are not affected."""
    page = (page or "")[:QNAP_PAGE_MAX_CHARS]
    rows = []
    lower = page.lower()
    start = lower.find("<table")
    tables = 0
    while start >= 0 and tables < 10:
        tables += 1
        end = lower.find("</table", start)
        table = page[start: end if end > 0 else len(page)]
        parsed = []
        for chunk in re.split(r"(?i)</tr\s*>", table)[:300]:
            cells = []
            for part in re.split(r"(?i)</t[dh]\s*>", chunk)[:-1]:
                at = max(part.lower().rfind("<td"), part.lower().rfind("<th"))
                if at >= 0:
                    cells.append(_html_to_text(part[at:].partition(">")[2][:2000]))
            if len(cells) >= 2:
                parsed.append(cells)
        header = " ".join(parsed[0]).lower() if parsed else ""
        if "product" in header and ("fixed" in header or "severity" in header or "status" in header):
            for cells in parsed[1:]:
                if len(cells) >= 3:
                    rows.append((cells[0], cells[1], cells[2]))
                elif "fixed" in header:
                    rows.append((cells[0], "", cells[1]))
                else:
                    rows.append((cells[0], cells[1], ""))
        if end < 0:
            break
        start = lower.find("<table", end)
    return rows


def qnap_affected(rows: list[tuple[str, str, str]]) -> tuple[list[str], list[tuple[str, dict]], list[dict]]:
    """(products, ranges, fixes) from qnap_rows(). A row is one release line of a product and its fix:
    'QTS 5.2.11 and earlier -> 5.2.11.3661' affects every version below the fix; 'QTS 6.1.0 -> 6.1.0.3656' the 6.1
    branch below the fix; 'QuTS hero h5.3.x -> h6.0.2.3656' (fixed in another branch) all of 5.3; 'QuMagie 2.8.2 ->
    2.9.1' the 2.8 branch up to 2.8.2. Rows marked 'Not affected' are left out."""
    products: dict[str, str] = {}
    affected: list[tuple[str, dict]] = []
    fixes: list[dict] = []
    for cell, status, fixed_cell in rows:
        if re.search(r"\bnot\s+affected\b", status + " " + fixed_cell, re.IGNORECASE):
            continue
        product, version, earlier = _qnap_split(cell)
        key = norm_product(product)
        if not key or not version:
            continue
        fixed_match = _QNAP_VERSION_RE.search(fixed_cell or "")
        fixed = fixed_match.group(1).lower() if fixed_match and "x" not in fixed_match.group(1).lower() else ""
        branch = _major_minor(version)
        same_branch = bool(fixed) and _major_minor(fixed) == branch
        rng: dict
        if version.endswith(".x"):
            rng = {"start_incl": branch, "end_excl": fixed} if same_branch else {"prefix": branch}
        elif earlier:
            rng = {"end_excl": fixed} if same_branch else {"end_incl": version}
        else:
            rng = {"start_incl": branch, "end_excl": fixed} if same_branch else {"start_incl": branch,
                                                                                 "end_incl": version}
        products.setdefault(key, product)
        if (key, rng) not in affected:
            affected.append((key, rng))
        fix = {"product": key, "name": product, "branch": branch, "fixed": fixed or None, "upcoming": False,
               "text": re.sub(r"\s+", " ", fixed_cell or status)[:200]}
        if fix not in fixes:
            fixes.append(fix)
    return list(products.values()), affected, fixes


def vuln_from_qnap(item: dict, page: str | None = None) -> Vuln:
    """Build a Vuln from one entry of QNAP's advisories list and, when it could be read, the advisory page."""
    adv_id = str(item.get("bulletin_id") or "").strip().upper()
    if not QNAP_ID_RE.match(adv_id):
        raise ValueError("no advisory ID")
    link = QNAP_ADVISORY_URL.format(adv_id.lower())
    summary = _html_to_text(str(item.get("summary") or ""))
    v = Vuln(id=adv_id, title=re.sub(r"\s+", " ", str(item.get("title") or "")).strip()[:300],
             description=summary[:3000], published=str(item.get("publication_date") or "")[:10],
             advisory=(adv_id, link), references=[link], source="qnap", vendor="qnap")
    v.cves = list(dict.fromkeys(CVE_RE.findall(str(item.get("cve_list") or "")) + CVE_RE.findall(summary)))[:200]
    scores = [_score(s) for s in re.findall(r"CVSS\s*(?:v?[0-9.]+)?\s*(?:base\s+score)?\s*:?\s*([0-9]{1,2}\.[0-9])",
                                            summary[:20000], re.IGNORECASE)][:200]
    v.score = max(scores, default=0.0)
    label = QNAP_SEVERITY.get(str(item.get("severity") or "").strip().lower(), "UNKNOWN")
    v.severity = severity_from_score(v.score) if v.score else label
    v.products, v.affected, v.fixes = qnap_affected(qnap_rows(page or ""))
    if not v.products:
        named = re.sub(r"\s+", " ", str(item.get("affected") or "")).strip()
        v.products = [named[:100]] if named else []
    return v


def fetch_qnap(cfg: Config, now: datetime | None = None, session=requests, sleep=None) -> list[Vuln]:
    """Advisories published by QNAP during the last `cfg.days_back` days."""
    now = now or datetime.now(timezone.utc)
    start = (now - timedelta(days=cfg.days_back)).strftime("%Y-%m-%d")
    r = http_get(session, QNAP_LIST_URL, params={"no_paginate": 1, "locale": "en", "search": "", "order": "asc"},
                 sleep=sleep, what="QNAP advisories list")
    try:
        data = r.json()
    except ValueError as exc:
        raise SourceError("QNAP advisories list: invalid JSON") from exc
    items = data.get("items") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise SourceError("QNAP advisories list: unexpected format")
    vulns = []
    for item in items:
        if not isinstance(item, dict):
            continue
        published = str(item.get("publication_date") or "")[:10]
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", published) or published < start:
            continue
        adv_id = str(item.get("bulletin_id") or "").strip().upper()
        if not QNAP_ID_RE.match(adv_id):
            print(f"[WARN] QNAP: advisory '{_truncate(adv_id, 30)}' has no valid ID, skipped")
            continue
        severity = str(item.get("severity") or "").strip().lower()
        status = str(item.get("status") or "").strip().lower()
        if severity in ("not affected", "none", "") and status in ("not affected", "information", "resolved", ""):
            print(f"[SKIP] {adv_id}: QNAP states that none of its products is affected (or information only)")
            continue
        page = None
        try:
            page = http_get(session, QNAP_ADVISORY_URL.format(adv_id.lower()), attempts=2, sleep=sleep,
                            what=f"QNAP {adv_id}").text
        except SourceError as exc:
            print(f"[WARN] {exc}, using the list entry")
        try:
            vuln = vuln_from_qnap(item, page)
        except (ValueError, TypeError, AttributeError, KeyError, IndexError) as exc:
            print(f"[WARN] QNAP {adv_id}: unusable ({type(exc).__name__}), skipped")
            continue
        if page is not None and not vuln.affected:
            print(f"[WARN] {adv_id}: no affected version could be read from the advisory page")
        vulns.append(vuln)
    return vulns


# ── Sophos (security advisories RSS + advisory pages) ─────────────────────────
SOPHOS_RSS_URL = "https://www.sophos.com/en-us/security-advisories/feed"
SOPHOS_ADVISORY_URL = "https://www.sophos.com/en-us/security-advisories/{}"
SOPHOS_ID_RE = re.compile(r"(sophos-sa-[0-9]{8}-[a-z0-9-]{1,80})", re.IGNORECASE)
SOPHOS_URL_RE = re.compile(r"https?://(?:www\.|community\.)?sophos\.com/(?:[a-z]{2}-[a-z]{2}/)?security-advisories/"
                           r"(sophos-sa-[0-9]{8}-[a-z0-9-]{1,80})", re.IGNORECASE)
SOPHOS_PAGE_MAX_CHARS = 1_500_000  # real pages are about 700 000 characters, most of it the site's own code
SOPHOS_SEVERITY = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}
SOPHOS_ALIASES = {
    "sfos": "sophosfirewall", "xgfirewall": "sophosfirewall", "sophosxgfirewall": "sophosfirewall",
    "sophosfirewallsfos": "sophosfirewall", "utm": "sophosutm", "sgutm": "sophosutm", "sophossgutm": "sophosutm",
    "interceptx": "sophosinterceptx", "sophosinterceptxendpoint": "sophosinterceptx",
}
_SOPHOS_NOT_AFFECTED_RE = re.compile(r"^\s*(?:not\s+(?:affected|vulnerable|impacted)|n/?a|unaffected)\b", re.IGNORECASE)


def sophos_product_hint(name: str) -> bool:
    """True if a normalised product name is a Sophos one."""
    return name.startswith("sophos") or name in ("sfos", "sgutm", "xgfirewall")


def sophos_rows(page: str) -> list[tuple[str, str, str]]:
    """Rows of the products table of an advisory page: (product, status, remediation or description). The table is
    'Product | Remediation' (every row affected) or 'Product or Service | Status | Description'."""
    page = (page or "")[:SOPHOS_PAGE_MAX_CHARS]
    lower = page.lower()
    at = lower.find("security-advisory-content")
    start = lower.find("<table", max(at, 0))
    rows: list[tuple[str, str, str]] = []
    while start >= 0 and len(rows) < 200:
        end = lower.find("</table", start)
        parsed = []
        for chunk in re.split(r"(?i)</tr\s*>", page[start: end if end > 0 else len(page)])[:200]:
            cells = []
            for part in re.split(r"(?i)</t[dh]\s*>", chunk)[:-1]:
                cut = max(part.lower().rfind("<td"), part.lower().rfind("<th"))
                if cut >= 0:
                    cells.append(_html_to_text(part[cut:].partition(">")[2][:3000]))
            if len(cells) >= 2:
                parsed.append(cells)
        header = [c.lower() for c in parsed[0]] if parsed else []
        if header and "product" in header[0]:
            status_col = next((i for i, h in enumerate(header) if h.startswith("status")), None)
            for cells in parsed[1:]:
                status = cells[status_col] if status_col is not None and status_col < len(cells) else "Affected"
                rows.append((cells[0], status, cells[-1] if len(cells) > 1 else ""))
        if end < 0:
            break
        start = lower.find("<table", end)
    return rows


def sophos_affected(rows: list[tuple[str, str, str]]) -> tuple[list[str], list[tuple[str, dict]], list[dict]]:
    """(affected products, ranges, fixes) from sophos_rows(). 'Sophos Firewall v23.0' affects the 23.0 branch,
    'Sophos Firewall v22.0 and earlier' every version below 22.1, 'Sophos Firewall' every version. Sophos describes
    its fixes in words (hotfixes, pattern updates): the fix keeps that text instead of a version."""
    products: dict[str, str] = {}
    affected: list[tuple[str, dict]] = []
    fixes: list[dict] = []
    for cell, status, detail in rows:
        if _SOPHOS_NOT_AFFECTED_RE.match(status):
            continue
        if re.match(r"\s*fixed\b", status, re.IGNORECASE) and re.search(r"\bSophos[- ]hosted\b|\bhosted\s+service\b",
                                                                       detail, re.IGNORECASE):
            continue  # a service hosted by Sophos, already fixed by Sophos (a product fixed by a hotfix is kept)

        m = re.search(r"\s+v?([0-9]+(?:\.[0-9]+)+)(?:\s+(?:and|or)\s+(earlier|older|below|lower))?\b", cell)
        product = re.sub(r"\s*\(.*?\)\s*$", "", cell[: m.start()] if m else cell).strip()[:100]
        key = norm_product(product)
        if not key:
            continue
        rng: dict
        if m and m.group(2):
            parts = [int(x) for x in m.group(1).split(".")[:2]] + [0]
            rng = {"end_excl": f"{parts[0]}.{parts[1] + 1}"}
        elif m:
            rng = {"prefix": m.group(1)}
        else:
            rng = {"all": True}
        products.setdefault(key, product)
        if (key, rng) not in affected:
            affected.append((key, rng))
        sentence = re.split(r"(?<=[.!?])\s", detail.strip(), maxsplit=1)[0][:160]
        fix = {"product": key, "name": product, "branch": m.group(1) if m and not m.group(2) else "", "fixed": None,
               "upcoming": False, "note": True,
               "text": f"{status}: {sentence}" if status and status != "Affected" else sentence}
        if sentence and fix not in fixes:
            fixes.append(fix)
    return list(products.values()), affected, fixes


def vuln_from_sophos(adv_id: str, title: str, description: str, published: str, page: str | None = None) -> Vuln:
    """Build a Vuln from one RSS item (severity, CVEs) and, when it could be read, the advisory page (overview,
    products table)."""
    link = SOPHOS_ADVISORY_URL.format(adv_id)
    clean = re.sub(r"\s+", " ", re.sub(r"^\s*Advisory:\s*", "", title or "", flags=re.IGNORECASE)).strip()[:300]
    v = Vuln(id=adv_id, title=clean, published=published, advisory=(adv_id, link), references=[link], source="sophos",
             vendor="sophos")
    label = re.search(r"Severity:\s*(?:</[^>]+>)?\s*([A-Za-z]+)", description or "")
    v.severity = SOPHOS_SEVERITY.get(label.group(1).lower(), "UNKNOWN") if label else "UNKNOWN"
    v.cves = list(dict.fromkeys(CVE_RE.findall((title or "") + " " + (description or ""))))[:200]
    page = (page or "")[:SOPHOS_PAGE_MAX_CHARS]
    overview = re.search(r"(?is)>\s*Overview\s*</h2>(.{0,20000}?)<h2", page)
    if overview:
        paragraphs = [_html_to_text(p) for p in re.split(r"(?i)</p\s*>", overview.group(1))[:3]]
        v.description = " ".join(p for p in paragraphs if p)[:3000]
    v.products, v.affected, v.fixes = sophos_affected(sophos_rows(page))
    if label and label.group(1).lower() == "informational":
        v.severity = "LOW" if v.affected else "UNKNOWN"  # Sophos's level for third-party flaws it has assessed
    return v


def fetch_sophos(cfg: Config, now: datetime | None = None, session=requests, sleep=None) -> list[Vuln]:
    """Advisories first published in Sophos's security advisories feed during the last `cfg.days_back` days."""
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=cfg.days_back)
    r = http_get(session, SOPHOS_RSS_URL, sleep=sleep, what="Sophos RSS")
    try:
        root = ElementTree.fromstring(r.content)
    except Exception as exc:  # defusedxml raises several exception types
        raise SourceError(f"Sophos RSS is not valid XML: {type(exc).__name__}") from exc

    vulns = []
    items = root.findall("./channel/item")
    in_window = 0
    for item in items:
        title = (item.findtext("title") or "").strip()
        description = item.findtext("description") or ""
        first = re.search(r"First Published:.{0,80}?datetime=[\"']([0-9]{4}-[0-9]{2}-[0-9]{2})", description, re.DOTALL)
        try:
            updated = parsedate_to_datetime(item.findtext("pubDate") or "")
        except (TypeError, ValueError, IndexError, OverflowError):
            print(f"[WARN] Sophos RSS: item '{_truncate(title, 60)}' has no valid pubDate, skipped")
            continue
        updated = updated if updated.tzinfo else updated.replace(tzinfo=timezone.utc)
        if updated < start:
            continue
        in_window += 1
        published = first.group(1) if first else updated.strftime("%Y-%m-%d")
        m = SOPHOS_ID_RE.search(item.findtext("link") or "") or SOPHOS_ID_RE.search(description)
        if not m:
            print(f"[WARN] Sophos RSS: item '{_truncate(title, 60)}' has no publication ID, skipped")
            continue
        adv_id = m.group(1).lower()
        if published < start.strftime("%Y-%m-%d"):
            print(f"[SKIP] {adv_id}: update of an advisory first published on {published}")
            continue
        page = None
        try:
            page = http_get(session, SOPHOS_ADVISORY_URL.format(adv_id), attempts=2, sleep=sleep,
                            what=f"Sophos {adv_id}").text
        except SourceError as exc:
            print(f"[WARN] {exc}, using the RSS text")
        try:
            vuln = vuln_from_sophos(adv_id, title, description, published, page)
        except (ValueError, TypeError, AttributeError, KeyError, IndexError) as exc:
            print(f"[WARN] Sophos RSS: item '{_truncate(title, 60)}' unusable ({type(exc).__name__}), skipped")
            continue
        if page is not None and sophos_rows(page) and not vuln.affected:
            print(f"[SKIP] {adv_id}: Sophos states that none of its products is affected")
            continue
        if vuln.severity == "UNKNOWN" and page is not None:
            print(f"[SKIP] {adv_id}: informational, no Sophos product listed as affected")
            continue
        vulns.append(vuln)
    if items and in_window == len(items):
        print(f"[WARN] Sophos: the {len(items)} advisories of the feed all fall in the look-back window; older ones "
              "of the window are not listed by Sophos")
    return vulns


# ── MikroTik (security advisories RSS) ────────────────────────────────────────
MIKROTIK_RSS_URL = "https://cdn.mikrotik.com/web-assets/supportsec/rss.xml"
MIKROTIK_ADVISORY_URL = "https://mikrotik.com/supportsec/{}/"
MIKROTIK_SLUG_RE = re.compile(r"mikrotik\.com/supportsec/([a-z0-9][a-z0-9-]{1,80})/?(?:[?#]|$)", re.IGNORECASE)
MIKROTIK_URL_RE = re.compile(r"https?://(?:www\.)?mikrotik\.com/supportsec/([a-z0-9][a-z0-9-]{1,80})/?(?:[?#]|$)",
                             re.IGNORECASE)
MIKROTIK_MAX_CVE_RECORDS = 10  # CVE.org records read per advisory, for the CVSS score
MIKROTIK_DESCRIPTION_MAX_CHARS = 100_000  # real descriptions are under 5 000 characters
MIKROTIK_ALIASES = {
    "mikrotikrouteros": "routeros", "ros": "routeros", "chr": "routeros", "mikrotikchr": "routeros",
    "cloudhostedrouter": "routeros", "routerboard": "routeros", "mikrotikrouterboard": "routeros",
    "mikrotikswos": "swos", "dude": "thedude", "mikrotikthedude": "thedude", "mikrotikwinbox": "winbox",
}
_MIKROTIK_VERSION = r"[67]\.[0-9]{1,3}(?:\.[0-9]{1,3})?(?:(?:beta|rc)[0-9]{1,3})?"
_MIKROTIK_VERSION_RE = re.compile(rf"(?<![\w.])v?({_MIKROTIK_VERSION})(?![0-9]|\.[0-9])")
_MIKROTIK_FIX_RES = (
    # 'v7 stable - fixed, since 7.25.1'
    re.compile(rf"\bfixed,?\s+since\s+(?:RouterOS\s+)?v?({_MIKROTIK_VERSION})", re.IGNORECASE),
    # '7.24 (stable)', '7.23.3 (long-term)'
    re.compile(rf"(?<![\w.])v?({_MIKROTIK_VERSION})\s*\((?:stable|long[- ]term|testing|development)\)", re.IGNORECASE),
    # 'Fixed in 7.24.2, 7.23.4 and 6.49.21', 'fixed in RouterOS versions 7.14 / 6.49.13'
    re.compile(rf"\bfixed\s+in\s+(?:RouterOS\s+)?(?:versions?\s+)?((?:v?{_MIKROTIK_VERSION}(?:\s*(?:,|/|\band\b|\bor\b)"
               rf"\s*)?){{1,8}})", re.IGNORECASE),
    # 'upgrade to RouterOS 7.20 or any later version'
    re.compile(rf"\bupgrade\s+to\s+(?:RouterOS\s+)?(?:version\s+)?v?({_MIKROTIK_VERSION})\s+or\s+(?:any\s+)?"
               r"(?:later|newer|above)", re.IGNORECASE),
)
# 'RouterOS versions before 7.21 (including RouterOS 6)': every older release, read when no fix is written otherwise
_MIKROTIK_BEFORE_RE = re.compile(rf"\b(?:versions?|releases?)\s+(?:before|prior\s+to|older\s+than|below)\s+"
                                 rf"(?:RouterOS\s+)?v?({_MIKROTIK_VERSION})", re.IGNORECASE)
_MIKROTIK_INTRO_RES = (
    re.compile(rf"\bintroduced\s+in\s+(?:RouterOS\s+)?v?({_MIKROTIK_VERSION})", re.IGNORECASE),
    re.compile(rf"\b(?:RouterOS\s+)?(?:versions?\s+)?v?({_MIKROTIK_VERSION})\s+and\s+(?:up|newer|later)\b",
               re.IGNORECASE),
)


def mikrotik_product_hint(name: str) -> bool:
    """True if a normalised product name is a MikroTik one."""
    return name.startswith("mikrotik") or name in ("routeros", "swos", "thedude", "winbox")


def _mikrotik_branch(version: str) -> str:
    return ".".join(version.split(".")[:2])


def _mikrotik_next_branch(branch: str) -> str:
    major, _, minor = branch.partition(".")
    return f"{major}.{int(minor or 0) + 1}"


def mikrotik_fixes(text: str, single: bool = True) -> tuple[list[tuple[str, dict]], list[dict]]:
    """(RouterOS ranges, fixes) from the text of an advisory. MikroTik writes its fixed releases in words: 'v7 stable -
    fixed, since 7.25.1', '7.23.3 (long-term)', 'Fixed in 7.24.2, 7.23.4 and 6.49.21', 'upgrade to RouterOS 7.20 or
    any later version'. The latest fix of each branch (7.24) is kept, so that an advisory gathering several CVEs
    gives the release that fixes them all. A version is affected below the fix of its branch, and below the
    lowest fixed branch of its major version (a branch without a fix must move to a fixed one); 'versions before
    7.21' alone affects every older release; 'introduced in 7.20'
    or '7.20 and up' sets where the flaw starts, only in an advisory about a single flaw (`single`: in an advisory
    gathering several CVEs, it may be true of one of them only). Beta and release-candidate builds are left out."""
    text = (text or "")[:MIKROTIK_DESCRIPTION_MAX_CHARS]
    latest: dict[str, str] = {}
    for rx in _MIKROTIK_FIX_RES:
        for m in rx.finditer(text):
            for version in _MIKROTIK_VERSION_RE.findall(m.group(1)):
                if re.search(r"[a-z]", version, re.IGNORECASE):
                    continue
                branch = _mikrotik_branch(version)
                if branch not in latest or _cmp(_vtuple(version), _vtuple(latest[branch])) > 0:
                    latest[branch] = version
    intro: dict[str, str] = {}
    for rx in _MIKROTIK_INTRO_RES if single else ():
        for m in rx.finditer(text):
            version = m.group(1)
            major = version.split(".")[0]
            if not re.search(r"[a-z]", version, re.IGNORECASE) and (
                    major not in intro or _cmp(_vtuple(version), _vtuple(intro[major])) < 0):
                intro[major] = version
    ranges: list[tuple[str, dict]] = []
    fixes: list[dict] = []
    before = _MIKROTIK_BEFORE_RE.search(text) if not latest else None
    if before and not re.search(r"[a-z]", before.group(1), re.IGNORECASE):
        fixed = before.group(1)
        return [("routeros", {"end_excl": fixed})], [{"product": "routeros", "name": "RouterOS",
                                                       "branch": _mikrotik_branch(fixed), "fixed": fixed,
                                                       "upcoming": False, "text": f"RouterOS {fixed}"}]
    for major in sorted({b.split(".")[0] for b in latest}, reverse=True):
        branches = sorted((b for b in latest if b.split(".")[0] == major), key=_vtuple)
        start = major
        for branch in branches:
            fixed = latest[branch]
            low = intro[major] if major in intro and _cmp(_vtuple(intro[major]), _vtuple(start)) > 0 else start
            if _cmp(_vtuple(low), _vtuple(fixed)) < 0:
                ranges.append(("routeros", {"start_incl": low, "end_excl": fixed}))
            start = _mikrotik_next_branch(branch)
        for branch in reversed(branches):
            fixes.append({"product": "routeros", "name": "RouterOS", "branch": branch, "fixed": latest[branch],
                          "upcoming": False, "text": f"RouterOS {latest[branch]}"})
    return ranges, fixes


def vuln_from_mikrotik(slug: str, title: str, description: str, published: str,
                       records: list[dict] | None = None) -> Vuln:
    """Build a Vuln from one item of MikroTik's security advisories feed. `records` are the CVE.org records of its
    CVEs: MikroTik gives no CVSS score, so the highest score of the records is used, and when the text names no
    fixed release, the RouterOS versions listed in the record of a single-CVE advisory."""
    slug = slug.lower()
    link = MIKROTIK_ADVISORY_URL.format(slug)
    raw = (description or "")[:MIKROTIK_DESCRIPTION_MAX_CHARS]
    text = _html_to_text(raw)
    clean = re.sub(r"\s+", " ", title or "").strip()[:200] or slug
    cves = list(dict.fromkeys(CVE_RE.findall((title or "").upper() + " " + text)))[:200]
    if re.fullmatch(r"cve-[0-9]{4}-[0-9]{4,}", slug):
        vid = slug.upper()
        cves = list(dict.fromkeys([vid, *cves]))
    else:
        vid = f"mikrotik-{slug}"
    first = re.split(r"(?<=[.!?])\s", text, maxsplit=1)[0][:200]
    full_title = f"{clean}: {first}" if first and CVE_RE.fullmatch(clean.upper()) else clean
    v = Vuln(id=vid, cves=cves, title=full_title[:300], description=text[:3000], published=published,
             advisory=(clean if CVE_RE.fullmatch(clean.upper()) else slug, link), references=[link],
             source="mikrotik", vendor="mikrotik")
    # '<li>7.24 (stable)</li><li>7.23.3 (long-term)</li>': keep the items apart for the patterns.
    v.affected, v.fixes = mikrotik_fixes(_html_to_text(re.sub(r"(?i)</li\s*>", " . ", raw)), len(cves) <= 1)
    products = ["RouterOS"]
    for name, rx in (("SwOS", r"\bSwOS\b"), ("The Dude", r"\bThe Dude\b")):
        if re.search(rx, clean + " " + text):
            products.append(name)
    v.products = products
    for record in (records or [])[:MIKROTIK_MAX_CVE_RECORDS]:
        try:
            other = vuln_from_cve5(record, VENDORS_REGISTRY["mikrotik"])
        except (ValueError, TypeError, AttributeError, KeyError, IndexError):
            continue
        if other.score > v.score:
            v.score, v.severity = other.score, other.severity
        if not v.affected and len(v.cves) == 1 and other.id == v.cves[0]:
            v.affected = [(p, rng) for p, rng in other.affected if p == "routeros"]
    return v


def fetch_mikrotik(cfg: Config, now: datetime | None = None, session=requests, sleep=None) -> list[Vuln]:
    """Advisories published in MikroTik's security advisories feed during the last `cfg.days_back` days, with the
    CVSS score of their CVE.org records."""
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=cfg.days_back)
    r = http_get(session, MIKROTIK_RSS_URL, sleep=sleep, what="MikroTik RSS")
    try:
        root = ElementTree.fromstring(r.content)
    except Exception as exc:  # defusedxml raises several exception types
        raise SourceError(f"MikroTik RSS is not valid XML: {type(exc).__name__}") from exc

    vulns = []
    items = root.findall("./channel/item")
    in_window = 0
    for item in items:
        title = (item.findtext("title") or "").strip()
        try:
            published_at = parsedate_to_datetime(item.findtext("pubDate") or "")
        except (TypeError, ValueError, IndexError, OverflowError):
            print(f"[WARN] MikroTik RSS: item '{_truncate(title, 60)}' has no valid pubDate, skipped")
            continue
        published_at = published_at if published_at.tzinfo else published_at.replace(tzinfo=timezone.utc)
        if published_at < start:
            continue
        in_window += 1
        m = MIKROTIK_SLUG_RE.search(item.findtext("link") or "") or MIKROTIK_SLUG_RE.search(item.findtext("guid") or "")
        if not m:
            print(f"[WARN] MikroTik RSS: item '{_truncate(title, 60)}' has no advisory link, skipped")
            continue
        description = item.findtext("description") or ""
        cves = list(dict.fromkeys(CVE_RE.findall(title.upper() + " " + _html_to_text(
            description[:MIKROTIK_DESCRIPTION_MAX_CHARS]))))
        records = [rec for rec in (fetch_cve_record(c, session=session, sleep=sleep)
                                   for c in cves[:MIKROTIK_MAX_CVE_RECORDS]) if rec]
        try:
            vuln = vuln_from_mikrotik(m.group(1), title, description, published_at.strftime("%Y-%m-%d"), records)
        except (ValueError, TypeError, AttributeError, KeyError, IndexError) as exc:
            print(f"[WARN] MikroTik RSS: item '{_truncate(title, 60)}' unusable ({type(exc).__name__}), skipped")
            continue
        if not vuln.affected:
            print(f"[WARN] {vuln.id}: no fixed RouterOS release could be read from the advisory")
        vulns.append(vuln)
    if items and in_window == len(items):
        print(f"[WARN] MikroTik: the {len(items)} advisories of the feed all fall in the look-back window; older "
              "ones of the window are not listed by MikroTik")
    return vulns


# ── Vendors read from their CVE Numbering Authority records (NVD + CVE.org) ───
CNA_MAX_CVES = 200  # CVE.org records read per run and vendor


def cna_title(v: Vuln) -> str:
    """A title for a CVE record that has none: the subject of the advisory address when it is written in words
    ('zyxel-security-advisory-for-buffer-overflow-in-gs1900-series-switches-12-15-2026' -> 'Buffer overflow in
    gs1900 series switches'), otherwise the first sentence of the description."""
    slug = v.advisory[0] if v.advisory else ""
    if slug.count("-") >= 4 and re.search(r"[a-z]{4}", slug):
        words = re.sub(r"^.*?security-advisory-(?:for|on|about)-", "", slug.lower())
        words = re.sub(r"-[0-9]{1,2}-[0-9]{1,2}-[0-9]{4}$", "", words).replace("-", " ").strip()
        if words:
            return (words[0].upper() + words[1:])[:200]
    first = re.split(r"(?<=[.!?])\s", v.description.strip(), maxsplit=1)[0]
    return _truncate(first, 160)


def split_upper_bounds(affected: list[tuple[str, dict]]) -> list[tuple[str, dict]]:
    """Several 'before X' bounds for one product (one per release line: 'before 2603.11 CR, before 2507.1 LTSR CU3')
    each bound their own line: only the lowest one also covers every older version, the next ones start after the
    major.minor of the previous bound."""
    out = list(affected)
    by_product: dict[str, list[dict]] = {}
    for product, rng in out:
        if set(rng) <= {"end_excl", "end_incl", "start_incl"} and not rng.get("start_incl") and (
                rng.get("end_excl") or rng.get("end_incl")):
            by_product.setdefault(product, []).append(rng)
    for bounds in by_product.values():
        bounds.sort(key=lambda r: _vtuple(r.get("end_excl") or r.get("end_incl") or ""))
        for previous, current in zip(bounds, bounds[1:], strict=False):
            parts = list(_vtuple((previous.get("end_excl") or previous.get("end_incl") or "").partition("-")[0])[:2])
            if len(parts) == 2:
                current["start_incl"] = f"{parts[0]}.{parts[1] + 1}"
    return out


def fetch_cna(cfg: Config, vendor: Vendor, now: datetime | None = None, session=requests, sleep=None) -> list[Vuln]:
    """Advisories of a vendor that publishes no machine-readable feed, rebuilt from the CVE records it publishes
    itself as CVE Numbering Authority: the CVEs it published during the last `cfg.days_back` days (NVD, filtered on
    the vendor's source identifier), each completed from its CVE.org record (affected versions as the vendor wrote
    them, title, CVSS 4.0). CVEs that share an advisory of the vendor (same reference) make one alert."""
    sleep = sleep or time.sleep
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=cfg.days_back)
    headers = {"apiKey": cfg.nvd_api_key} if cfg.nvd_api_key else {}
    items: list[dict] = []
    for i, source in enumerate(vendor.cna_ids):
        if i:
            sleep(6 if not cfg.nvd_api_key else 1)  # NVD public rate limit
        start_index = 0
        while True:
            params = {"sourceIdentifier": source, "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
                      "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"), "resultsPerPage": NVD_PAGE_SIZE,
                      "startIndex": start_index}
            if vendor.cna_keyword:
                params["keywordSearch"] = vendor.cna_keyword
            r = http_get(session, NVD_URL, params=params, headers=headers, sleep=sleep,
                         what=f"NVD ({vendor.name} CVE records)")
            try:
                data = r.json()
            except ValueError as exc:
                raise SourceError("NVD returned invalid JSON") from exc
            page = data.get("vulnerabilities") if isinstance(data, dict) else None
            if not isinstance(page, list):
                raise SourceError("NVD returned an unexpected format")
            items += page
            try:
                total = int(data.get("totalResults", 0))
            except (TypeError, ValueError):
                total = 0
            start_index += len(page)
            if not page or start_index >= total:
                break
            sleep(6 if not cfg.nvd_api_key else 1)
    grouped: dict[str, Vuln] = {}
    read = 0
    for item in items:
        try:
            v = vuln_from_nvd(item, vendor)
        except (ValueError, TypeError, AttributeError, KeyError, IndexError) as exc:
            print(f"[WARN] [{vendor.name}] NVD item unusable ({type(exc).__name__}), skipped")
            continue
        if not v.id or v.id in grouped or any(v.id in x.cves for x in grouped.values()):
            continue
        if vendor.cna_require_advisory and not v.advisory:
            continue  # not about a product of the vendor (VMware's CNA also publishes Spring and Salt CVEs)
        record = fetch_cve_record(v.id, session=session, sleep=sleep) if read < CNA_MAX_CVES else None
        read += 1
        if record:
            try:
                detail = vuln_from_cve5(record, vendor)
            except (ValueError, TypeError, AttributeError, KeyError, IndexError):
                detail = None
            if detail and detail.id == v.id:
                v.title = detail.title or v.title
                v.description = detail.description or v.description
                v.products, v.affected = (detail.products, detail.affected) if detail.affected else (
                    v.products, v.affected)
                if detail.score > v.score:
                    v.score, v.severity = detail.score, detail.severity
                v.advisory = v.advisory or detail.advisory
        v.source = vendor.advisory_source
        if not v.title:
            v.title = cna_title(v)
        v.affected = split_upper_bounds(v.affected)
        v.fixes = fixes_from_ranges(v)
        key = v.advisory[0] if v.advisory else v.id
        if key not in grouped:
            if v.advisory:
                v.id = v.advisory[0]  # one alert per advisory, named after it
            grouped[key] = v
            continue
        group = grouped[key]  # another CVE of the same advisory
        group.cves = list(dict.fromkeys(group.cves + v.cves))
        group.products = list(dict.fromkeys(group.products + v.products))
        group.affected += [a for a in v.affected if a not in group.affected]
        group.fixes += [f for f in v.fixes if f not in group.fixes]
        if v.score > group.score:
            group.score, group.severity = v.score, v.severity
    if read > CNA_MAX_CVES:
        print(f"[WARN] [{vendor.name}] {read} CVE records in the window: only {CNA_MAX_CVES} were completed from "
              "CVE.org")
    return list(grouped.values())


# ── Citrix and NetScaler (CVE records of the Citrix CNA) ──────────────────────
CITRIX_ARTICLE_URL = "https://support.citrix.com/support-home/kbsearch/article?articleNumber={}"
CITRIX_URL_RE = re.compile(r"https?://support\.citrix\.com/\S*?(?:articleNumber=|/article/|/external/article/)"
                           r"(?:CTX)?([0-9]{5,7})(?![0-9])", re.IGNORECASE)
CITRIX_PRODUCT_PREFIXES = ("citrix", "netscaler", "xenserver", "xenapp", "xendesktop", "workspaceapp", "uniconos",
                           "secureaccess", "securaccess", "virtualapps", "sharefile")
CITRIX_ALIASES = {
    "citrixadc": "netscaleradc", "netscaler": "netscaleradc", "netscalerapplicationdeliverycontroller": "netscaleradc",
    "citrixgateway": "netscalergateway",
    "citrixworkspaceapp": "citrixworkspaceappforwindows", "workspaceapp": "citrixworkspaceappforwindows",
    "citrixworkspaceappwindows": "citrixworkspaceappforwindows",
    "cvad": "citrixvirtualappsanddesktops", "virtualappsanddesktops": "citrixvirtualappsanddesktops",
}


def citrix_product_hint(name: str) -> bool:
    """True if a normalised product name is a Citrix or NetScaler one."""
    return name.startswith(CITRIX_PRODUCT_PREFIXES)


def citrix_cve5_product(vendor: str, product: str) -> str:
    """'NetScaler' + 'ADC' -> 'NetScaler ADC'; 'Citirx' (sic) + 'Workspace app for Windows' -> 'Citrix Workspace app
    for Windows'; a product that already names its brand is kept."""
    brand = "NetScaler" if "netscaler" in vendor.lower() or product.strip() in ("ADC", "Gateway") else "Citrix"
    product = re.sub(r"^(?:Citrix|Citirx)\s+(?=Citrix\b)", "", product.strip())
    return product if re.match(r"(?i)(?:citrix|netscaler|xenserver)\b", product) else f"{brand} {product}"


def branded(brand: str, short: bool = False) -> Callable[[str, str], str]:
    """A cve5_product hook that puts the brand in front of a product that does not name it ('ESXi' -> 'VMware ESXi').
    With short=True, the word 'firmware' is dropped too ('GS1900-24E firmware' -> 'Zyxel GS1900-24E')."""
    def name(_vendor: str, product: str) -> str:
        product = re.sub(r"\s+", " ", product).strip()
        if short:
            product = re.sub(r"\s+firmware$", "", product, flags=re.IGNORECASE)
        return product if product.lower().replace(" ", "").startswith(brand.lower().replace(" ", "")) \
            else f"{brand} {product}"
    return name


# ── Check Point (CVE records of the Check Point CNA) ──────────────────────────
CHECKPOINT_SK_URL = "https://support.checkpoint.com/results/sk/{}"
CHECKPOINT_URL_RE = re.compile(r"https?://(?:support|supportcenter)\.checkpoint\.com/\S*?(sk[0-9]{4,8})(?![0-9])",
                               re.IGNORECASE)
CHECKPOINT_PRODUCT_PREFIXES = ("checkpoint", "quantum", "harmony", "cloudguard", "gaia", "smartconsole", "zonealarm",
                               "infinity")
_CHECKPOINT_TAKE_RE = re.compile(r"^R?([0-9]{2}(?:\.[0-9]{1,2})?)\b.*?\btake\s+([0-9]{1,4})\s+(?:or|and)\s+"
                                 r"(?:below|lower|earlier)", re.IGNORECASE)
_CHECKPOINT_NO_JHF_RE = re.compile(r"^R?([0-9]{2}(?:\.[0-9]{1,2})?)\s+with\s+no\s+jumbo", re.IGNORECASE)
_CHECKPOINT_RELEASE_RE = re.compile(r"^R?([0-9]{2}(?:\.[0-9]{1,2})?)\s*(?:\(all\b.*\)|all\s+(?:jumbo|takes?)\b.*)?$",
                                    re.IGNORECASE)


def checkpoint_product_hint(name: str) -> bool:
    """True if a normalised product name is a Check Point one."""
    return name.startswith(CHECKPOINT_PRODUCT_PREFIXES)


def checkpoint_cve5_range(_product: str, rng: dict) -> dict:
    """'R82.10 with Jumbo Hotfix Take 43 or below' -> R82.10 up to take 43 (written R82.10-43); 'R82.20 with no
    Jumbo Hotfix' -> R82.20 without hotfix; 'R81.20' -> every take of R81.20."""
    text = str(rng.get("exact") or "")
    if (m := _CHECKPOINT_TAKE_RE.match(text)):
        return {"start_incl": f"R{m.group(1)}", "end_incl": f"R{m.group(1)}-{m.group(2)}"}
    if (m := _CHECKPOINT_NO_JHF_RE.match(text)):
        return {"start_incl": f"R{m.group(1)}", "end_incl": f"R{m.group(1)}-0"}
    if (m := _CHECKPOINT_RELEASE_RE.match(text)):
        return {"prefix": m.group(1)}
    return rng


# ── Zyxel (CVE records of the Zyxel CNA) ──────────────────────────────────────
ZYXEL_ADVISORY_URL = "https://www.zyxel.com/global/en/support/security-advisories/{}"
ZYXEL_URL_RE = re.compile(r"https?://(?:www\.)?zyxel\.com/[a-z]{2,8}/[a-z]{2}(?:-[a-z]{2})?/support/"
                          r"security-advisories/([a-z0-9-]{8,200})", re.IGNORECASE)


def zyxel_product_hint(name: str) -> bool:
    """True if a normalised product name is a Zyxel one (records name each model: 'Zyxel GS1900-24E')."""
    return name.startswith(("zyxel", "zywall", "nebula"))


def zyxel_cve5_range(_product: str, rng: dict) -> dict:
    """'<= 2.90(AAHK.2)C0' (Zyxel's firmware versions, one per model) -> every version up to it."""
    text = str(rng.get("exact") or "")
    m = re.match(r"^\s*(<=|<)\s*(\S+)", text)
    if m:
        return {"end_incl" if m.group(1) == "<=" else "end_excl": m.group(2)}
    return rng


# ── WatchGuard (CVE records of the WatchGuard CNA) ────────────────────────────
WATCHGUARD_URL_RE = re.compile(r"https?://(?:psirt\.watchguard\.com/|www\.watchguard\.com/wgrd-psirt/advisory/)"
                               r"((?:CVE-[0-9]{4}-[0-9]{4,7}|wgsa-[0-9]{4}-[0-9]{5}))", re.IGNORECASE)
WATCHGUARD_PRODUCT_PREFIXES = ("watchguard", "fireware", "firebox", "authpoint", "epdr", "wgagent", "accessportal",
                               "panda")
WATCHGUARD_ALIASES = {"fireboxfirewareos": "firewareos", "watchguardfirewareos": "firewareos", "fireware": "firewareos"}


def watchguard_product_hint(name: str) -> bool:
    """True if a normalised product name is a WatchGuard one."""
    return name.startswith(WATCHGUARD_PRODUCT_PREFIXES)


# ── VMware by Broadcom (CVE records of the VMware CNA) ────────────────────────
VMWARE_URL_RE = re.compile(r"https?://support\.broadcom\.com/web/ecx/support-content-notification/-/external/content/"
                           r"[Ss]ecurity-?[Aa]dvisories/0/([0-9]{4,7})(?![0-9])")
VMWARE_PRODUCT_PREFIXES = ("vmware", "esx", "vcenter", "vsphere", "nsx", "vcf", "aria", "vrealize", "hcx")
VMWARE_ALIASES = {
    "esxi": "vmwareesx", "esx": "vmwareesx", "vmwareesxi": "vmwareesx", "vsphereesxi": "vmwareesx",
    "vcenter": "vmwarevcenter", "vcenterserver": "vmwarevcenter", "vmwarevcenterserver": "vmwarevcenter",
    "vmwarevspherevcenterserver": "vmwarevcenter", "vmwareworkstationpro": "vmwareworkstation",
    "vmwarefusionpro": "vmwarefusion", "vcf": "vmwarecloudfoundation",
}


def vmware_product_hint(name: str) -> bool:
    """True if a normalised product name is a VMware one."""
    return name.startswith(VMWARE_PRODUCT_PREFIXES)


def _vmware_release(text: str) -> str:
    """'ESXi-9.1.2.0-25946735' -> '9.1.2.0'; 'ESXi80U3m-25926933' -> '8.0.3m'; '8.0 U3n' -> '8.0.3n';
    '9.1.x.x' -> '9.1'."""
    text = re.sub(r"\s+", " ", text or "").strip()
    m = re.match(r"(?i)^ESXi([0-9])([0-9])U([0-9]+)([a-z]?)(?:-[0-9]+)?$", text)
    if m:
        return f"{m.group(1)}.{m.group(2)}.{m.group(3)}{m.group(4).lower()}"
    m = re.match(r"(?i)^([0-9]+\.[0-9]+)\s*U(?:pdate\s*)?([0-9]+)([a-z]?)\b", text)
    if m:
        return f"{m.group(1)}.{m.group(2)}{m.group(3).lower()}"
    text = re.sub(r"(?i)^ESXi?-", "", text)
    text = re.sub(r"-[0-9]{6,}$", "", text)  # the build number
    return re.sub(r"(?:\.x)+$", "", text, flags=re.IGNORECASE)


def vmware_cve5_range(_product: str, rng: dict) -> dict:
    """Releases written as VMware writes them in its records ('8.0' up to '8.0 U3n', '9.0.x.x') -> comparable ones."""
    exact = str(rng.get("exact") or "")
    if exact:
        release = _vmware_release(exact)
        return {"prefix": release} if exact.lower().endswith(".x") else {"exact": release}
    out = {}
    for key, value in rng.items():
        out[key] = _vmware_release(value) if isinstance(value, str) and value else value
    return out


# ── Veeam (CVE records published through HackerOne) ───────────────────────────
VEEAM_KB_URL = "https://www.veeam.com/{}"
VEEAM_URL_RE = re.compile(r"https?://(?:www\.)?veeam\.com/(kb[0-9]{3,5})(?![0-9])", re.IGNORECASE)
VEEAM_ALIASES = {
    "veeambackupreplication": "veeambackupandreplication", "vbr": "veeambackupandreplication",
    "backupandreplication": "veeambackupandreplication", "backupreplication": "veeambackupandreplication",
    "veeamagentforwindows": "veeamagentformicrosoftwindows", "veeamone": "veeamone",
}


def citrix_cve5_range(product: str, rng: dict) -> dict:
    """NetScaler records give a branch and a build: version '14.1', lessThan '43.56' is 14.1-43.56."""
    start = str(rng.get("start_incl") or "")
    end = str(rng.get("end_excl") or rng.get("end_incl") or "")
    m = re.match(r"^([0-9]{1,2}\.[0-9]{1,2})\b", start)
    if m and re.fullmatch(r"[0-9]{2,3}\.[0-9]{1,4}", end) and "netscaler" in product.lower():
        key = "end_excl" if "end_excl" in rng else "end_incl"
        return {"start_incl": m.group(1), key: f"{m.group(1)}-{end}"}
    return rng


# ── Vendors ───────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class Vendor:
    """Everything that is specific to one vendor. Adding a vendor = one registry entry (+ its parsers)."""

    key: str  # value used in VENDORS and in Vuln.vendor
    name: str  # display name in messages
    advisory_source: str  # Vuln.source of its official advisories
    fetch_advisories: Callable[..., list[Vuln]]  # (cfg, now=, session=, sleep=) -> list[Vuln]; raises SourceError
    source_name: str  # display name of the official source (alert author)
    advisory_label: dict[str, str]  # link text per language
    nvd_keyword: str  # NVD keywordSearch
    kev_vendor: str  # CISA KEV vendorProject (case-insensitive)
    product_hint: Callable[[str], bool]  # True if a normalised product name belongs to this vendor
    advisory_url_re: re.Pattern  # finds the advisory in NVD / CVE.org references; group(1) = advisory ID
    advisory_url: str = ""  # advisory link built from the ID ('{}'); empty = keep the reference URL
    default_products: tuple[str, ...] = ()  # watched when WATCHED_PRODUCTS names none of them; empty = all
    aliases: dict[str, str] = field(default_factory=dict)  # normalised device name -> advisory product name
    advisory_id: str = "{}"  # advisory ID built from advisory_url_re's group(1)
    enrich_nvd: Callable[[Vuln], None] | None = None  # completes a Vuln read from NVD (e.g. no CPE data)
    upper_id: bool = True  # advisory IDs are written in capitals (FG-IR-...); False keeps their case (cisco-sa-...)
    kev_aliases: tuple[str, ...] = ()  # other CISA KEV vendorProject names (a former company name)
    nvd_extra_keywords: tuple[str, ...] = ()  # other NVD keyword searches (a product sold under another name)
    cna_ids: tuple[str, ...] = ()  # NVD source identifiers of the vendor as CVE Numbering Authority (fetch_cna)
    cna_keyword: str = ""  # with a CNA shared by many vendors (HackerOne): keep its CVEs that name this vendor
    cna_require_advisory: bool = False  # keep only the CVEs that point to an advisory of the vendor
    cve5_product: Callable[[str, str], str] | None = None  # (vendor field, product field) of CVE.org -> product name
    cve5_range: Callable[[str, dict], dict] | None = None  # (product, range) read from CVE.org -> corrected range


VENDORS_REGISTRY: dict[str, Vendor] = {
    "checkpoint": Vendor(
        key="checkpoint",
        name="Check Point",
        advisory_source="checkpoint",
        fetch_advisories=lambda cfg, **kw: fetch_cna(cfg, VENDORS_REGISTRY["checkpoint"], **kw),
        source_name="Check Point Security Advisories",
        advisory_label={"en": "Check Point advisory", "fr": "Avis Check Point"},
        nvd_keyword="check point",
        kev_vendor="Check Point",
        product_hint=checkpoint_product_hint,
        advisory_url_re=CHECKPOINT_URL_RE,
        advisory_url=CHECKPOINT_SK_URL,
        default_products=(),
        upper_id=False,
        cna_ids=("cve@checkpoint.com",),
        cve5_product=branded("Check Point"),
        cve5_range=checkpoint_cve5_range,
    ),
    "cisco": Vendor(
        key="cisco",
        name="Cisco",
        advisory_source="cisco",
        fetch_advisories=fetch_cisco,
        source_name="Cisco PSIRT",
        advisory_label={"en": "Cisco advisory", "fr": "Avis Cisco"},
        nvd_keyword="cisco",
        kev_vendor="Cisco",
        product_hint=cisco_product_hint,
        advisory_url_re=CISCO_URL_RE,
        advisory_url=CISCO_ADVISORY_URL,
        default_products=CISCO_DEFAULT_PRODUCTS,
        aliases=CISCO_ALIASES,
        upper_id=False,
    ),
    "citrix": Vendor(
        key="citrix",
        name="Citrix",
        advisory_source="citrix",
        fetch_advisories=lambda cfg, **kw: fetch_cna(cfg, VENDORS_REGISTRY["citrix"], **kw),
        source_name="Citrix Security Bulletins",
        advisory_label={"en": "Citrix bulletin", "fr": "Bulletin Citrix"},
        nvd_keyword="citrix",
        nvd_extra_keywords=("netscaler",),
        kev_vendor="Citrix",
        product_hint=citrix_product_hint,
        advisory_url_re=CITRIX_URL_RE,
        advisory_url=CITRIX_ARTICLE_URL,
        advisory_id="CTX{}",
        default_products=(),
        aliases=CITRIX_ALIASES,
        cna_ids=("secure@citrix.com",),
        cve5_product=citrix_cve5_product,
        cve5_range=citrix_cve5_range,
    ),
    "cohesity": Vendor(
        key="cohesity",
        name="Cohesity",
        advisory_source="cohesity",
        fetch_advisories=fetch_cohesity,
        source_name="Cohesity Security Advisories",
        advisory_label={"en": "Cohesity advisory", "fr": "Avis Cohesity"},
        nvd_keyword="cohesity",
        nvd_extra_keywords=("netbackup",),
        kev_vendor="Cohesity",
        kev_aliases=("Veritas",),
        product_hint=cohesity_product_hint,
        advisory_url_re=COHESITY_URL_RE,
        advisory_url=COHESITY_ADVISORY_URL,
        default_products=(),
        aliases=COHESITY_ALIASES,
    ),
    "fortinet": Vendor(
        key="fortinet",
        name="Fortinet",
        advisory_source="fortiguard",
        fetch_advisories=fetch_fortiguard,
        source_name="FortiGuard PSIRT",
        advisory_label={"en": "FortiGuard advisory", "fr": "Avis FortiGuard"},
        nvd_keyword="fortinet",
        kev_vendor="fortinet",
        product_hint=lambda name: name.startswith("forti"),
        advisory_url_re=FORTIGUARD_URL_RE,
        advisory_url="https://fortiguard.fortinet.com/psirt/{}",
        default_products=tuple(DEFAULT_PRODUCTS),
        aliases=PRODUCT_ALIASES,
    ),
    "mikrotik": Vendor(
        key="mikrotik",
        name="MikroTik",
        advisory_source="mikrotik",
        fetch_advisories=fetch_mikrotik,
        source_name="MikroTik Security Advisories",
        advisory_label={"en": "MikroTik advisory", "fr": "Avis MikroTik"},
        nvd_keyword="mikrotik",
        kev_vendor="MikroTik",
        product_hint=mikrotik_product_hint,
        advisory_url_re=MIKROTIK_URL_RE,
        advisory_url=MIKROTIK_ADVISORY_URL,
        default_products=(),
        aliases=MIKROTIK_ALIASES,
        upper_id=False,
    ),
    "paloalto": Vendor(
        key="paloalto",
        name="Palo Alto Networks",
        advisory_source="paloalto",
        fetch_advisories=fetch_paloalto,
        source_name="Palo Alto Networks Security Advisories",
        advisory_label={"en": "Palo Alto Networks advisory", "fr": "Avis Palo Alto Networks"},
        nvd_keyword="palo alto networks",
        kev_vendor="Palo Alto Networks",
        product_hint=paloalto_product_hint,
        advisory_url_re=PALOALTO_URL_RE,
        advisory_url=PALOALTO_ADVISORY_URL,
        default_products=PALOALTO_DEFAULT_PRODUCTS,
        aliases=PALOALTO_ALIASES,
    ),
    "qnap": Vendor(
        key="qnap",
        name="QNAP",
        advisory_source="qnap",
        fetch_advisories=fetch_qnap,
        source_name="QNAP Security Advisories",
        advisory_label={"en": "QNAP advisory", "fr": "Avis QNAP"},
        nvd_keyword="qnap",
        kev_vendor="QNAP",
        product_hint=qnap_product_hint,
        advisory_url_re=QNAP_URL_RE,
        advisory_url=QNAP_ADVISORY_URL,
        default_products=(),
        aliases=QNAP_ALIASES,
    ),
    "sophos": Vendor(
        key="sophos",
        name="Sophos",
        advisory_source="sophos",
        fetch_advisories=fetch_sophos,
        source_name="Sophos Security Advisories",
        advisory_label={"en": "Sophos advisory", "fr": "Avis Sophos"},
        nvd_keyword="sophos",
        kev_vendor="Sophos",
        product_hint=sophos_product_hint,
        advisory_url_re=SOPHOS_URL_RE,
        advisory_url=SOPHOS_ADVISORY_URL,
        default_products=(),
        aliases=SOPHOS_ALIASES,
        upper_id=False,
    ),
    "stormshield": Vendor(
        key="stormshield",
        name="Stormshield",
        advisory_source="stormshield",
        fetch_advisories=fetch_stormshield,
        source_name="Stormshield Security Advisories",
        advisory_label={"en": "Stormshield advisory", "fr": "Avis Stormshield"},
        nvd_keyword="stormshield",
        kev_vendor="Stormshield",
        product_hint=stormshield_product_hint,
        advisory_url_re=STORMSHIELD_URL_RE,
        advisory_id="STORM-{}",
        default_products=(),
        aliases=STORMSHIELD_ALIASES,
    ),
    "synology": Vendor(
        key="synology",
        name="Synology",
        advisory_source="synology",
        fetch_advisories=fetch_synology,
        source_name="Synology Security Advisories",
        advisory_label={"en": "Synology advisory", "fr": "Avis Synology"},
        nvd_keyword="synology",
        kev_vendor="Synology",
        product_hint=synology_product_hint,
        advisory_url_re=SYNOLOGY_URL_RE,
        advisory_id="Synology-SA-{}",
        default_products=(),
        aliases=SYNOLOGY_ALIASES,
    ),
    "unifi": Vendor(
        key="unifi",
        name="Ubiquiti",
        advisory_source="ubiquiti",
        fetch_advisories=fetch_unifi,
        source_name="Ubiquiti Security Advisories",
        advisory_label={"en": "Ubiquiti bulletin", "fr": "Bulletin Ubiquiti"},
        nvd_keyword="ubiquiti",
        kev_vendor="Ubiquiti",
        product_hint=unifi_product_hint,
        advisory_url_re=UBIQUITI_URL_RE,
        advisory_id="UI-SAB-{}",
        default_products=(),
        aliases=UNIFI_ALIASES,
        enrich_nvd=enrich_unifi_nvd,
    ),
    "veeam": Vendor(
        key="veeam",
        name="Veeam",
        advisory_source="veeam",
        fetch_advisories=lambda cfg, **kw: fetch_cna(cfg, VENDORS_REGISTRY["veeam"], **kw),
        source_name="Veeam Security Bulletins",
        advisory_label={"en": "Veeam KB article", "fr": "Article KB Veeam"},
        nvd_keyword="veeam",
        kev_vendor="Veeam",
        product_hint=lambda name: name.startswith("veeam"),
        advisory_url_re=VEEAM_URL_RE,
        advisory_url=VEEAM_KB_URL,
        default_products=(),
        aliases=VEEAM_ALIASES,
        cna_ids=("support@hackerone.com",),
        cna_keyword="veeam",
        cna_require_advisory=True,
        cve5_product=branded("Veeam"),
    ),
    "vmware": Vendor(
        key="vmware",
        name="VMware",
        advisory_source="vmware",
        fetch_advisories=lambda cfg, **kw: fetch_cna(cfg, VENDORS_REGISTRY["vmware"], **kw),
        source_name="VMware Security Advisories (Broadcom)",
        advisory_label={"en": "Broadcom advisory", "fr": "Avis Broadcom"},
        nvd_keyword="vmware",
        kev_vendor="VMware",
        kev_aliases=("Broadcom",),
        product_hint=vmware_product_hint,
        advisory_url_re=VMWARE_URL_RE,
        advisory_id="Broadcom-SA-{}",
        default_products=(),
        aliases=VMWARE_ALIASES,
        cna_ids=("security@vmware.com",),
        cna_require_advisory=True,
        cve5_product=branded("VMware"),
        cve5_range=vmware_cve5_range,
    ),
    "watchguard": Vendor(
        key="watchguard",
        name="WatchGuard",
        advisory_source="watchguard",
        fetch_advisories=lambda cfg, **kw: fetch_cna(cfg, VENDORS_REGISTRY["watchguard"], **kw),
        source_name="WatchGuard PSIRT",
        advisory_label={"en": "WatchGuard advisory", "fr": "Avis WatchGuard"},
        nvd_keyword="watchguard",
        kev_vendor="WatchGuard",
        product_hint=watchguard_product_hint,
        advisory_url_re=WATCHGUARD_URL_RE,
        default_products=(),
        aliases=WATCHGUARD_ALIASES,
        cna_ids=("5d1c2695-1a31-4499-88ae-e847036fd7e3",),
        cve5_product=branded("WatchGuard"),
    ),
    "zyxel": Vendor(
        key="zyxel",
        name="Zyxel",
        advisory_source="zyxel",
        fetch_advisories=lambda cfg, **kw: fetch_cna(cfg, VENDORS_REGISTRY["zyxel"], **kw),
        source_name="Zyxel Security Advisories",
        advisory_label={"en": "Zyxel advisory", "fr": "Avis Zyxel"},
        nvd_keyword="zyxel",
        kev_vendor="Zyxel",
        product_hint=zyxel_product_hint,
        advisory_url_re=ZYXEL_URL_RE,
        advisory_url=ZYXEL_ADVISORY_URL,
        default_products=(),
        upper_id=False,
        cna_ids=("security@zyxel.com.tw",),
        cve5_product=branded("Zyxel", short=True),
        cve5_range=zyxel_cve5_range,
    ),
}


def get_vendor(key: str) -> Vendor:
    """The registry entry for `key`, Fortinet if unknown."""
    return VENDORS_REGISTRY.get(key) or VENDORS_REGISTRY["fortinet"]


def vendor_names(keys: list[str]) -> str:
    """['fortinet'] -> 'Fortinet', three vendors -> 'A, B & C'."""
    names = [VENDORS_REGISTRY[k].name if k in VENDORS_REGISTRY else k for k in keys]
    return " & ".join([", ".join(names[:-1]), names[-1]]) if len(names) > 1 else "".join(names)


def product_owner(name: str) -> str | None:
    """Key of the vendor a WATCHED_PRODUCTS entry belongs to, or None if it matches no vendor."""
    raw = re.sub(r"[^a-z0-9]", "", name.lower())
    # A name listed in a vendor's aliases belongs to that vendor ('Cisco Expressway' is not a UniFi Express).
    owner = next((v.key for v in VENDORS_REGISTRY.values() if raw in v.aliases), None)
    key = norm_product(name)
    return owner or next((v.key for v in VENDORS_REGISTRY.values() if v.product_hint(key)), None)


def products_for(cfg: Config, vendor_key: str) -> list[str]:
    """Watched products of one vendor: its WATCHED_PRODUCTS entries plus the entries that match no
    vendor; its default products when it has no entry of its own (and the list names another vendor's
    products, or nothing matches no vendor). An empty list means every product."""
    if not cfg.products:
        return []
    owners = [product_owner(p) for p in cfg.products]
    shared = [p for p, owner in zip(cfg.products, owners, strict=True) if owner is None]
    if vendor_key in owners:
        return [p for p, owner in zip(cfg.products, owners, strict=True) if owner in (vendor_key, None)]
    vendor = VENDORS_REGISTRY.get(vendor_key)
    defaults = list(vendor.default_products) if vendor else []
    # The list names products of another vendor and none of this one: its entries that match no vendor
    # ('Media Server', a Synology package) must not replace this vendor's default products.
    if defaults and any(owner is not None for owner in owners):
        return defaults + shared
    return shared or defaults


# ── CVE.org (CVE 5 records) ───────────────────────────────────────────────────
def vuln_from_cve5(record: dict, vendor: Vendor | None = None) -> Vuln:
    vendor = vendor or VENDORS_REGISTRY["fortinet"]
    meta = record.get("cveMetadata", {})
    containers = record.get("containers", {})
    cna = containers.get("cna", {})
    cve_id = meta.get("cveId", "")
    v = Vuln(id=cve_id, cves=[cve_id], source="cve.org", title=cna.get("title", ""),
             published=(meta.get("datePublished") or "")[:10], vendor=vendor.key)
    v.description = next(
        (d.get("value", "") for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), "")
    for metric in cna.get("metrics", []) + [m for adp in containers.get("adp", []) for m in adp.get("metrics", [])]:
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            cvss = metric.get(key)
            if cvss and _score(cvss.get("baseScore")) > v.score:
                v.score = _score(cvss.get("baseScore"))
                v.severity = _severity(v.score, cvss.get("baseSeverity"))
    for aff in cna.get("affected", []):
        product = aff.get("product", "")
        if product and vendor.cve5_product:
            product = vendor.cve5_product(str(aff.get("vendor") or ""), product)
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
            if vendor.cve5_range:
                rng = vendor.cve5_range(product, rng)
            v.affected.append((norm_product(product), rng))
    v.references = [r.get("url", "") for r in cna.get("references", []) if r.get("url")]
    for url in v.references:
        m = vendor.advisory_url_re.match(url)
        if m:
            v.advisory = (vendor.advisory_id.format(m.group(1).upper() if vendor.upper_id else m.group(1)), url)
            break
    return v


def fetch_cve_record(cve_id: str, session=requests, sleep=None) -> dict | None:
    try:
        record = http_get(session, CVE_ORG_URL.format(cve_id), attempts=2, sleep=sleep,
                          what=f"CVE.org {cve_id}").json()
    except (SourceError, ValueError) as exc:
        print(f"[WARN] {exc}")
        return None
    return record if isinstance(record, dict) else None


def vuln_from_kev(cve_id: str, info: dict, session=requests, sleep=None) -> Vuln:
    """Vuln for a CVE newly added to CISA KEV: details from CVE.org, or the KEV entry alone when the
    CVE.org record is missing or malformed."""
    vendor = get_vendor(info.get("vendor", ""))
    record = fetch_cve_record(cve_id, session=session, sleep=sleep)
    v = None
    if record:
        try:
            v = vuln_from_cve5(record, vendor)
        except (ValueError, TypeError, AttributeError, KeyError, IndexError) as exc:
            print(f"[WARN] CVE.org record of {cve_id} unusable ({type(exc).__name__}), using the KEV entry")
    if v is None or v.id != cve_id:
        v = Vuln(id=cve_id, cves=[cve_id], title=info.get("name") or "", description=info.get("description") or "",
                 vendor=vendor.key)
    v.kev, v.source = info, "cisa-kev"
    v.title = v.title or str(info.get("name") or "")  # a CVE record without a title: CISA's name of the flaw
    return v


# ── CISA KEV ──────────────────────────────────────────────────────────────────
def fetch_kev(session=requests, sleep=None, vendors: list[str] | None = None) -> dict[str, dict] | None:
    """Entries of the CISA KEV catalog for the given vendor keys (default: Fortinet) as {cve: info},
    or None if unavailable. info["vendor"] is the vendor key."""
    wanted = {name.lower(): k for k in (vendors or ["fortinet"])
              for name in (VENDORS_REGISTRY[k].kev_vendor, *VENDORS_REGISTRY[k].kev_aliases)}
    try:
        data = http_get(session, KEV_URL, attempts=2, sleep=sleep, what="CISA KEV").json()
    except (SourceError, ValueError) as exc:
        print(f"[WARN] {exc}")
        return None
    entries = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        print("[WARN] CISA KEV: unexpected format, catalog ignored for this run")
        return None

    def text(value) -> str:
        return value if isinstance(value, str) else ""

    return {
        v["cveID"]: {
            "added": text(v.get("dateAdded")),
            "due": text(v.get("dueDate")),
            "name": text(v.get("vulnerabilityName")),
            "description": text(v.get("shortDescription")),
            "ransomware": text(v.get("knownRansomwareCampaignUse")),
            "vendor": wanted[str(v.get("vendorProject", "")).lower()],
        }
        for v in entries
        if isinstance(v, dict) and str(v.get("vendorProject", "")).lower() in wanted
        and isinstance(v.get("cveID"), str) and v["cveID"]
    }


# ── NVD (optional / fallback) ─────────────────────────────────────────────────
def fetch_nvd_cves(cfg: Config, vendor: Vendor, now: datetime | None = None, session=requests,
                   sleep=None) -> list[dict]:
    """Return raw NVD items for the vendor's CVEs modified during the last `cfg.days_back` days (one search per
    keyword of the vendor, each CVE once)."""
    sleep = sleep or time.sleep
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=cfg.days_back)
    headers = {"apiKey": cfg.nvd_api_key} if cfg.nvd_api_key else {}
    results: list[dict] = []
    seen: set[str] = set()
    for i, keyword in enumerate((vendor.nvd_keyword, *vendor.nvd_extra_keywords)):
        if i:
            sleep(6 if not cfg.nvd_api_key else 1)  # NVD public rate limit
        for item in _nvd_search(cfg, keyword, start, now, headers, session, sleep):
            cve = item.get("cve") if isinstance(item, dict) else None
            cve_id = str(cve.get("id") or "") if isinstance(cve, dict) else ""
            if cve_id not in seen or not cve_id:
                seen.add(cve_id)
                results.append(item)
    return results


def _nvd_search(cfg: Config, keyword: str, start: datetime, now: datetime, headers: dict, session,
                sleep) -> list[dict]:
    """Every page of one NVD keyword search."""
    results: list[dict] = []
    start_index = 0
    while True:
        params = {
            "keywordSearch": keyword,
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
        page = data.get("vulnerabilities") if isinstance(data, dict) else None
        if not isinstance(page, list):
            raise SourceError("NVD returned an unexpected format")
        results.extend(page)
        try:
            total = int(data.get("totalResults", len(results)))
        except (TypeError, ValueError):
            total = len(results)
        start_index += len(page)
        if not page or start_index >= total:
            return results
        sleep(6 if not cfg.nvd_api_key else 1)  # NVD public rate limit


def fetch_fortinet_cves(cfg: Config, now: datetime | None = None, session=requests, sleep=None) -> list[dict]:
    """Backwards-compatible name: NVD items for Fortinet."""
    return fetch_nvd_cves(cfg, VENDORS_REGISTRY["fortinet"], now=now, session=session, sleep=sleep)


def parse_severity(cve_item: dict) -> tuple[str, float]:
    """(severity, score) of an NVD item, preferring CVSS v4.0 > v3.1 > v3.0 > v2."""
    metrics = cve_item.get("cve", {}).get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entry = next((m for m in entries if m.get("type") == "Primary"), entries[0])
        cvss = entry.get("cvssData", {})
        score = _score(cvss.get("baseScore"))
        return _severity(score, cvss.get("baseSeverity") or entry.get("baseSeverity")), score
    return "UNKNOWN", 0.0


def cpe_matches(cve_item: dict) -> list[dict]:
    """Every cpeMatch entry of an NVD 2.0 item (configurations[].nodes[].cpeMatch[])."""
    out: list[dict] = []
    for config in cve_item.get("cve", {}).get("configurations", []):
        for node in config.get("nodes", []):
            out.extend(m for m in node.get("cpeMatch", []) if m.get("criteria"))
    return out


def vuln_from_nvd(cve_item: dict, vendor: Vendor | None = None) -> Vuln:
    vendor = vendor or VENDORS_REGISTRY["fortinet"]
    cve = cve_item.get("cve", {})
    cve_id = cve.get("id", "")
    severity, score = parse_severity(cve_item)
    v = Vuln(id=cve_id, cves=[cve_id], source="nvd", severity=severity, score=score,
             published=cve.get("published", "")[:10], vendor=vendor.key)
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
        m = vendor.advisory_url_re.match(url)
        if m:
            adv_id = vendor.advisory_id.format(m.group(1).upper() if vendor.upper_id else m.group(1))
            v.advisory = (adv_id, vendor.advisory_url.format(adv_id) if vendor.advisory_url else url)
            break
    if cve.get("cisaExploitAdd"):
        v.kev = {"added": cve.get("cisaExploitAdd"), "due": cve.get("cisaActionDue"),
                 "name": cve.get("cisaVulnerabilityName")}
    if vendor.enrich_nvd:
        vendor.enrich_nvd(v)
    return v


# ── Collection and filters ────────────────────────────────────────────────────
def collect(cfg: Config, now: datetime | None = None, session=requests, sleep=None) -> list[Vuln]:
    """Query the configured sources of every configured vendor. A vendor whose official source
    fails falls back to NVD.

    Raises SourceError only when every source of every vendor failed.
    """
    vulns: list[Vuln] = []
    covered: set[str] = set()
    wanted = [SOURCE_ALIASES.get(s, s) for s in cfg.sources]
    attempts = 0
    errors = []

    def add(v: Vuln, official: bool = False) -> None:
        # A vendor may publish several advisories for the same CVEs (one per product): keep each of them.
        # An NVD item is dropped when its CVE is already covered.
        if official:
            if any(x.id == v.id for x in vulns):
                return
        elif v.cves and all(c in covered for c in v.cves):
            return
        covered.update(v.cves)
        vulns.append(v)

    def failed(vendor: Vendor, exc: SourceError) -> None:
        errors.append(f"{vendor.name}: {exc}")
        print(f"[WARN] [{vendor.name}] {exc}")

    for key in cfg.vendors:
        vendor = VENDORS_REGISTRY[key]
        sources = list(wanted)
        if "vendor" in sources:
            attempts += 1
            try:
                found = vendor.fetch_advisories(cfg, now=now, session=session, sleep=sleep)
                print(f"[{vendor.name}] {vendor.source_name}: {len(found)} advisory(ies) published "
                      f"in the last {cfg.days_back} day(s).")
                for v in found:
                    v.vendor, v.source = vendor.key, v.source or vendor.advisory_source
                    add(v, official=True)
            except SourceError as exc:
                failed(vendor, exc)
                if "nvd" not in sources:
                    print(f"[WARN] [{vendor.name}] Falling back to NVD.")
                    sources.append("nvd")
        if "nvd" in sources:
            attempts += 1
            try:
                items = fetch_nvd_cves(cfg, vendor, now=now, session=session, sleep=sleep)
                print(f"[{vendor.name}] NVD: {len(items)} CVE(s) updated in the last {cfg.days_back} day(s).")
                for item in items:
                    try:
                        add(vuln_from_nvd(item, vendor))
                    except (ValueError, TypeError, AttributeError, KeyError, IndexError) as exc:
                        print(f"[WARN] [{vendor.name}] NVD item unusable ({type(exc).__name__}), skipped")
            except SourceError as exc:
                failed(vendor, exc)
    if errors and len(errors) >= attempts:
        raise SourceError("; ".join(errors))
    return vulns


def is_watched(vuln: Vuln, products: list[str]) -> bool:
    """True if the advisory concerns one of the watched products."""
    if not products:
        return True
    names = {norm_product(p) for p in vuln.products} | {p for p, _ in vuln.affected}
    text = " ".join([vuln.title, vuln.description, *vuln.products]).lower()
    # A name is looked for as whole words: 'IOS' is not in 'scenarios', 'ASA' not in 'Pasadena'.
    return any(norm_product(p) in names or re.search(r"(?<![a-z0-9])" + re.escape(p.lower()) + r"(?![a-z0-9])", text)
               for p in products)


def should_notify(severity: str, cfg: Config) -> bool:
    if severity not in SEVERITY_ORDER:
        return cfg.notify_unscored
    return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[cfg.min_severity]


def fetch_epss(cve_ids: list[str], session=requests, sleep=None) -> dict[str, tuple[float, float]]:
    """{cve_id: (EPSS probability, percentile)} from FIRST. Never raises: EPSS is optional."""
    out: dict[str, tuple[float, float]] = {}
    for i in range(0, len(cve_ids), EPSS_BATCH):
        batch = cve_ids[i:i + EPSS_BATCH]
        try:
            r = http_get(session, EPSS_URL, params={"cve": ",".join(batch)}, attempts=2, sleep=sleep, what="EPSS")
            for row in r.json().get("data", []):
                out[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
        except SourceError as exc:
            print(f"[WARN] {exc}")
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            print(f"[WARN] EPSS lookup failed: {type(exc).__name__}")
    return out


# ── Alerts ────────────────────────────────────────────────────────────────────
TEXTS: dict[str, dict[str, Any]] = {
    "en": {
        "sev": {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "UNKNOWN": "NOT SCORED"},
        "exploited": "ACTIVELY EXPLOITED (CISA KEV)",
        "now_exploited": "NOW EXPLOITED",
        "fix_due": "CISA fix deadline {due}",
        "what": "What to do",
        "upgrade": "Upgrade {name} {installed} → **{fixed}** or later",
        "upcoming": "Fix announced in {name} {fixed} (not released yet): apply the workaround from the advisory",
        "other_branch": "No fix listed for your branch {name} {installed}: move to {fixes}",
        "fix_line": "{name} {branch} → {fixed}",
        "fix_line_upcoming": "{name} {branch} → {fixed} (upcoming)",
        "see_advisory": "Read the advisory for fixes and workarounds",
        "affected": "{name} {installed} affected",
        "published": "Published",
        "products": "Products",
        "your_version": "Your version",
        "links": "Links",
        "scan_ok": "✅ {vendors} scan OK: nothing new in the last {days} day(s) ({tracked} IDs tracked).",
        "digest_title": "📋 {n} new {vendor} advisories",
        "digest_title_multi": "📋 {n} new security advisories ({vendors})",
        "digest_more": "… and {n} more",
        "no_desc": "No description available.",
        "colon": ":",
    },
    "fr": {
        "sev": {"CRITICAL": "CRITIQUE", "HIGH": "ÉLEVÉE", "MEDIUM": "MOYENNE", "LOW": "FAIBLE", "UNKNOWN": "NON NOTÉE"},
        "exploited": "EXPLOITÉE ACTIVEMENT (CISA KEV)",
        "now_exploited": "DÉSORMAIS EXPLOITÉE",
        "fix_due": "à corriger avant le {due} selon la CISA",
        "what": "Que faire",
        "upgrade": "Mettre à jour {name} {installed} → **{fixed}** ou plus récent",
        "upcoming": "Correctif annoncé en {name} {fixed} (pas encore sorti) : appliquer le contournement de l'avis",
        "other_branch": "Pas de correctif listé pour votre branche {name} {installed} : passer en {fixes}",
        "fix_line": "{name} {branch} → {fixed}",
        "fix_line_upcoming": "{name} {branch} → {fixed} (à venir)",
        "see_advisory": "Lire l'avis pour les correctifs et contournements",
        "affected": "{name} {installed} touchée",
        "published": "Publié le",
        "products": "Produits",
        "your_version": "Votre version",
        "links": "Liens",
        "scan_ok": "✅ Analyse {vendors} OK : rien de nouveau ces {days} dernier(s) jour(s) "
                   "({tracked} identifiants suivis).",
        "digest_title": "📋 {n} nouveaux avis {vendor}",
        "digest_title_multi": "📋 {n} nouveaux avis de sécurité ({vendors})",
        "digest_more": "… et {n} autres",
        "no_desc": "Pas de description disponible.",
        "colon": " :",
    },
}

FOOTER = "{} Security Monitor"  # alert signature, with the vendor(s) of the advisory: 'Synology Security Monitor'
SOURCE_NAMES = {"nvd": "NVD", "cisa-kev": "CISA KEV", "cve.org": "CVE.org"}  # + each vendor's source_name


@dataclass
class Alert:
    title: str
    body: str  # Markdown (**bold**, [text](url)), adapted to each channel
    embed: dict | None = None


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _display_name(vuln: Vuln, product: str) -> str:
    for name in vuln.products:
        if norm_product(name) == product:
            return name
    for fix in vuln.fixes:
        if fix["product"] == product:
            return fix["name"]
    return product


def advice(vuln: Vuln, installed: dict[str, str] | None = None, lang: str = "en") -> str:
    """The 'what to do' line: the fixed version for the installed branch when it is known."""
    t = TEXTS[lang]
    fixes = vuln.fixes or fixes_from_ranges(vuln)
    for product, version in (installed or {}).items():
        mine = [f for f in fixes if f["product"] == product]
        ranges = [rng for p, rng in vuln.affected if p == product]
        if not mine or (ranges and not any(in_range(version, rng) for rng in ranges)):
            continue  # nothing listed for it, or this installed version is outside every affected range
        name = _display_name(vuln, product)
        same_branch = [f for f in mine if _vtuple(version)[: len(_vtuple(f["branch"]))] == _vtuple(f["branch"])]
        if same_branch:
            above = [x for x in same_branch if x["fixed"] and _cmp(_vtuple(x["fixed"]), _vtuple(version)) > 0]
            f = min(above, key=lambda x: _vtuple(x["fixed"])) if above else same_branch[0]
            if f["fixed"] and not f["upcoming"]:
                return t["upgrade"].format(name=name, installed=version, fixed=f["fixed"])
            if f["fixed"]:
                return t["upcoming"].format(name=name, fixed=f["fixed"])
        elif any(p == product and in_range(version, rng) for p, rng in vuln.affected):
            listed = ", ".join(f["fixed"] for f in mine if f["fixed"] and not f["upcoming"])
            if listed:
                return t["other_branch"].format(name=name, installed=version, fixes=listed)
    # One line per product branch: the latest fix (PAN-OS lists one fix per hotfix train of a branch).
    latest: dict[tuple, dict] = {}
    for f in fixes:
        key = (f["name"], f["branch"], f["upcoming"])
        if f["fixed"] and (key not in latest or _cmp(_vtuple(f["fixed"]), _vtuple(latest[key]["fixed"])) > 0):
            latest[key] = f
    lines = [re.sub(r"\s+→", " →", t["fix_line_upcoming" if f["upcoming"] else "fix_line"].format(**f))
             for f in latest.values()]  # no double space when the product has no branch ('Prisma Browser')
    if lines:
        more = f" (+{len(lines) - 4})" if len(lines) > 4 else ""
        return "; ".join(lines[:4]) + more
    # Fixes described in words by the vendor (Sophos hotfixes): quote them.
    notes = [f"{f['name']}{' ' + f['branch'] if f['branch'] else ''}: {f['text']}" for f in fixes
             if f.get("note") and f.get("text")]
    if notes:
        return _truncate("; ".join(notes[:2]), 300)
    return t["see_advisory"]


def affected_label(vuln: Vuln, installed: dict[str, str] | None, lang: str = "en") -> str:
    for product, version in (installed or {}).items():
        if any(p == product and in_range(version, rng) for p, rng in vuln.affected):
            return TEXTS[lang]["affected"].format(name=_display_name(vuln, product), installed=version)
    return ""


def alert_url(vuln: Vuln) -> str:
    if vuln.advisory:
        return vuln.advisory[1]
    return f"https://nvd.nist.gov/vuln/detail/{vuln.cves[0] if vuln.cves else vuln.id}"


def build_alert(vuln: Vuln, epss: tuple[float, float] | None = None, version: str = "unknown",
                kev_update: bool = False, now: datetime | None = None, lang: str = "en",
                installed: dict[str, str] | None = None) -> Alert:
    """Build the message for one advisory, in English or French."""
    now = now or datetime.now(timezone.utc)
    t = TEXTS[lang]
    vendor = get_vendor(vuln.vendor)
    emoji = SEVERITY_EMOJI.get(vuln.severity, chr(0x26AA))
    sev = t["sev"].get(vuln.severity, vuln.severity)
    product = vuln.products[0] if vuln.products else ""
    head = f"{WARNING} {t['now_exploited']} · " if kev_update else ""
    title = f"{head}{emoji} {sev}" + (f" · {product}" if product else "") + f" — {vuln.title or vuln.id}"
    title = _truncate(title, 256)
    url = alert_url(vuln)

    banner = ""
    if vuln.kev:
        due = vuln.kev.get("due")
        banner = f"{WARNING} **{t['exploited']}**" + (f" — {t['fix_due'].format(due=due)}" if due else "")
    what = f"👉 **{t['what']}**{t['colon']} {advice(vuln, installed, lang)}"
    desc = _truncate(vuln.description or t["no_desc"], 300)
    mine = affected_label(vuln, installed, lang) if version == "affected" else ""
    cves = ", ".join(vuln.cves[:8]) + (" …" if len(vuln.cves) > 8 else "")

    fields = [
        {"name": "CVSS", "value": f"**{vuln.score}** / 10" if vuln.score else "—", "inline": True},
        {"name": "EPSS", "value": f"**{epss[0]:.1%}**" if epss else "—", "inline": True},
        {"name": t["published"], "value": vuln.published or "—", "inline": True},
    ]
    if mine:
        fields.append({"name": t["your_version"], "value": f"{WARNING} {mine}", "inline": False})
    if vuln.products:
        fields.append({"name": t["products"], "value": _truncate(", ".join(vuln.products[:8]), 1024),
                       "inline": False})
    if vuln.cves and vuln.cves != [vuln.id]:
        fields.append({"name": "CVE", "value": _truncate(cves, 1024), "inline": False})
    links = [f"[{vendor.advisory_label[lang]}]({url})" if vuln.advisory else f"[NVD]({url})"]
    if vuln.advisory and vuln.cves:
        links.append(f"[NVD](https://nvd.nist.gov/vuln/detail/{vuln.cves[0]})")
    fields.append({"name": t["links"], "value": " · ".join(links), "inline": False})

    source = vendor.source_name if vuln.source == vendor.advisory_source else SOURCE_NAMES.get(
        vuln.source, vuln.source or vendor.name)
    embed = {
        "author": {"name": f"{source} · {vuln.id}", "url": url},
        "title": title,
        "url": url,
        "description": _truncate("\n\n".join(x for x in (banner, desc, what) if x), 4096),
        "color": 0x8B0000 if vuln.kev else SEVERITY_COLOR.get(vuln.severity, 0x808080),
        "fields": fields,
        "footer": {"text": FOOTER.format(vendor.name)},
        "timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

    scores = [f"CVSS **{vuln.score}**" if vuln.score else f"CVSS {t['sev']['UNKNOWN'].lower()}"]
    if epss:
        scores.append(f"EPSS **{epss[0]:.1%}**")
    if vuln.published:
        scores.append(f"{t['published']} {vuln.published}")
    lines = [x for x in (banner, desc) if x] + ["", what, " · ".join(scores)]
    if mine:
        lines.append(f"{t['your_version']}{t['colon']} {WARNING} {mine}")
    if vuln.products:
        lines.append(f"{t['products']}{t['colon']} {', '.join(vuln.products[:8])}")
    if vuln.cves and vuln.cves != [vuln.id]:
        lines.append(f"CVE{t['colon']} {cves}")
    lines.append(f"🔗 {vuln.id}: {url}")
    return Alert(title=title, body="\n".join(lines).strip(), embed=embed)


def build_digest(items: list[tuple[Vuln, str]], lang: str = "en", now: datetime | None = None,
                 installed: dict[str, str] | None = None, limit: int = 20) -> Alert:
    """One summary message for many advisories at once (e.g. Fortinet's monthly release)."""
    now = now or datetime.now(timezone.utc)
    t = TEXTS[lang]
    order = sorted(items, key=lambda x: (-SEVERITY_ORDER.get(x[0].severity, 0), -x[0].score))
    lines = []
    for vuln, version in order[:limit]:
        sev = t["sev"].get(vuln.severity, vuln.severity)
        product = f" · {vuln.products[0]}" if vuln.products else ""
        line = f"{SEVERITY_EMOJI.get(vuln.severity, chr(0x26AA))} **{sev}**{product} — [{vuln.id}]({alert_url(vuln)})"
        if vuln.title:
            line += f" {_truncate(vuln.title, 70)}"
        if version == "affected":
            line += f" — {WARNING} **{affected_label(vuln, installed, lang) or t['your_version']}**"
        lines.append(line)
    if len(order) > limit:
        lines.append(t["digest_more"].format(n=len(order) - limit))
    vendors = list(dict.fromkeys(v.vendor for v, _ in items))
    if len(vendors) > 1:
        title = t["digest_title_multi"].format(n=len(items), vendors=vendor_names(vendors))
    else:
        title = t["digest_title"].format(n=len(items), vendor=get_vendor(vendors[0] if vendors else "").name)
    worst = order[0][0].severity if order else "UNKNOWN"
    embed = {
        "title": title,
        "description": _truncate("\n".join(lines), 4096),
        "color": SEVERITY_COLOR.get(worst, 0x808080),
        "footer": {"text": FOOTER.format(vendor_names(vendors) if vendors else get_vendor("").name)},
        "timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return Alert(title=title, body="\n".join(lines), embed=embed)


def post_discord(cfg: Config, payload: dict, session=requests, sleep=None) -> None:
    """Post to the webhook, retrying on rate limits (HTTP 429) and server errors (HTTP 5xx).
    Errors never include the webhook URL."""
    sleep = sleep or time.sleep
    for attempt in range(DISCORD_MAX_RETRIES + 1):
        try:
            r = session.post(cfg.webhook_url, json=payload, timeout=10)
        except requests.RequestException as exc:
            raise requests.RequestException(f"Discord request failed: {type(exc).__name__}") from None
        if r.status_code == 429:
            try:
                wait = float(r.json().get("retry_after", 1.0))
            except (ValueError, TypeError, AttributeError):
                wait = 1.0
            sleep(min(max(wait, 0.0), 30.0))
            continue
        if r.status_code in DISCORD_RETRY_STATUS and attempt < DISCORD_MAX_RETRIES:
            sleep(2.0 * (attempt + 1))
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
    if not apobj.notify(title=alert.title, body=alert.body, body_format=apprise.NotifyFormat.MARKDOWN):
        raise requests.RequestException("Apprise could not deliver the notification to every service")


def whatsapp_text(alert: Alert) -> str:
    """WhatsApp message: bold title, then the plain-text body, within CallMeBot's practical limit."""
    body = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1: \2", alert.body).replace("**", "*")
    text = f"*{alert.title}*\n\n{body}" if alert.body != alert.title else alert.title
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


CHANNELS = ("discord", "apprise", "whatsapp")


class DeliveryError(requests.RequestException):
    """Raised by send_alert when at least one channel failed.

    `delivered` and `failed` list the channel names, so that the caller can retry the failed ones
    only and never send the same alert twice to a channel that already received it.
    """

    def __init__(self, message: str, delivered: list[str], failed: list[str]):
        super().__init__(message)
        self.delivered = delivered
        self.failed = failed


def configured_channels(cfg: Config) -> list[str]:
    """Names of the channels the configuration enables, in sending order."""
    enabled = {"discord": cfg.webhook_url, "apprise": cfg.notify_urls, "whatsapp": cfg.callmebot_phone}
    return [name for name in CHANNELS if enabled[name]]


def send_alert(cfg: Config, alert: Alert, session=requests, only: list[str] | None = None) -> None:
    """Send an alert to every configured channel, or to the channels of `only` that are configured.

    Every channel is tried even when another one fails. Raises DeliveryError (a
    requests.RequestException) when at least one channel failed.
    """
    if cfg.dry_run:
        print("[DRY RUN] " + json.dumps({"title": alert.title, "body": alert.body})[:600])
        return
    delivered, failed, messages = [], [], []
    for channel in configured_channels(cfg):
        if only is not None and channel not in only:
            continue
        try:
            if channel == "discord":
                payload = {"embeds": [alert.embed]} if alert.embed else {"content": alert.title}
                post_discord(cfg, payload, session=session)
            elif channel == "apprise":
                post_apprise(cfg, alert)
            else:
                post_callmebot(cfg, alert, session=session)
            delivered.append(channel)
        except requests.RequestException as exc:
            failed.append(channel)
            messages.append(str(exc))
    if failed:
        raise DeliveryError("; ".join(messages), delivered, failed)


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

    kev = fetch_kev(session=session, vendors=cfg.vendors)
    if kev is not None:
        for v in vulns:
            hit = next((kev[c] for c in v.cves if c in kev), None)
            v.kev = hit or v.kev
        # CVEs of the watched vendors recently added to KEV that no advisory of the window covers.
        covered = {c for v in vulns for c in v.cves}
        for cve_id, info in sorted(kev.items()):
            if (info.get("added") or "") >= window_start and cve_id not in covered:
                vulns.append(vuln_from_kev(cve_id, info, session=session))

    # (vuln, version status, kev update, channels to send to: None = every configured channel)
    to_send: list[tuple[Vuln, str, bool, list[str] | None]] = []
    skipped = 0
    channels = configured_channels(cfg)
    for v in vulns:
        known = [k for k in v.keys if k in seen]
        if known and v.id not in seen and v.source == get_vendor(v.vendor).advisory_source and all(
                seen[k].get("via") not in (None, v.id) and not CVE_RE.fullmatch(seen[k]["via"]) for k in known):
            known = []  # its CVEs were announced by another advisory of the vendor: this one is new
        if known:
            if v.kev and not any(seen[k].get("kev") for k in known):
                if (v.kev.get("added") or "") >= window_start:
                    to_send.append((v, version_status(v, cfg.installed_versions), True, None))
                    continue
                for k in known:  # added to KEV long ago: just remember it
                    seen[k]["kev"] = True
            # Channels that failed on an earlier run while another one delivered: retry those only.
            # Read from the advisory's own entry: a CVE it shares with another advisory may carry that
            # other advisory's failed channels, which already received this one.
            own = [v.id] if v.id in seen else known
            pending = [c for c in channels if any(c in (seen[k].get("pending") or []) for k in own)]
            if pending and not cfg.dry_run:
                to_send.append((v, version_status(v, cfg.installed_versions), False, pending))
                continue
            skipped += 1
            continue
        if not is_watched(v, products_for(cfg, v.vendor)):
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
        to_send.append((v, version, False, None))

    all_cves = list(dict.fromkeys(c for v, *_ in to_send for c in v.cves))
    epss = fetch_epss(all_cves, session=session) if cfg.epss and all_cves else {}

    new_count = errors = 0
    today = now.strftime("%Y-%m-%d")

    def remember(v: Vuln, failed: list[str]) -> None:
        for k in v.keys:
            entry = seen.setdefault(k, {"notified": today})
            entry.setdefault("via", v.id)  # the advisory (or CVE) that announced this ID first
            entry["kev"] = bool(v.kev)
            if failed:
                entry["pending"] = list(failed)
            else:
                entry.pop("pending", None)

    def deliver(alert: Alert, covered: list[Vuln], only: list[str] | None, label: str) -> bool:
        """Send one message and record its advisories. True if at least one channel received it.

        When some channels fail and others deliver, the advisories are remembered with the failed
        channels as 'pending': the next run retries those only, so no channel gets a duplicate.
        """
        nonlocal errors
        failed: list[str] = []
        try:
            send_alert(cfg, alert, session=session, only=only)
        except DeliveryError as exc:
            print(f"[ERROR] {label}: {exc}")
            errors += 1
            if not exc.delivered:
                return False
            failed = exc.failed
            print(f"[WARN] {label}: delivered to {', '.join(exc.delivered)}; "
                  f"{', '.join(failed)} will be retried on the next run")
        except requests.RequestException as exc:
            print(f"[ERROR] {label}: {exc}")
            errors += 1
            return False
        for v in covered:
            remember(v, failed)
        return True

    # Many advisories at once (Fortinet's monthly release): one summary message,
    # but exploited (KEV) ones always get their own alert.
    batches: dict[tuple[str, ...] | None, list[tuple[Vuln, str]]] = {}
    for v, version, kev_update, only in to_send:
        if not v.kev and not kev_update:
            batches.setdefault(tuple(only) if only else None, []).append((v, version))
    for key, batch in batches.items():
        if not cfg.digest_threshold or len(batch) <= cfg.digest_threshold:
            continue
        in_digest = {id(v) for v, _ in batch}
        to_send = [x for x in to_send if id(x[0]) not in in_digest]
        digest = build_digest(batch, lang=cfg.language, now=now, installed=cfg.installed_versions)
        if deliver(digest, [v for v, _ in batch], list(key) if key else None, "summary message"):
            new_count += len(batch)
            print(f"[OK] Summary message for {len(batch)} advisories")

    for v, version, kev_update, only in to_send:
        scores = [epss[c] for c in v.cves if c in epss]
        alert = build_alert(v, max(scores) if scores else None, version, kev_update, now=now,
                            lang=cfg.language, installed=cfg.installed_versions)
        if not deliver(alert, [v], only, f"notification for {v.id}"):
            continue
        new_count += 1
        print(f"[OK] Notified {v.id}{' (now in KEV)' if kev_update else ''}"
              f"{' (retry: ' + ', '.join(only) + ')' if only else ''}")
        time.sleep(0 if cfg.dry_run else 1)

    removed = prune_seen(seen, cfg.seen_retention_days, now)
    if removed:
        print(f"[INFO] {removed} ID(s) notified more than {cfg.seen_retention_days} days ago removed "
              f"from {cfg.seen_file}")
    save_seen(cfg.seen_file, seen)
    print(f"\nSummary: {new_count} notified, {skipped} skipped, {errors} error(s).")

    if new_count == 0 and errors == 0 and cfg.send_ok_message:
        title = TEXTS[cfg.language]["scan_ok"].format(vendors=vendor_names(cfg.vendors), days=cfg.days_back,
                                                      tracked=len(seen))
        try:
            send_alert(cfg, Alert(title=title, body=title), session=session)
        except requests.RequestException as exc:
            print(f"[ERROR] summary notification: {exc}")
            errors += 1
    return 1 if errors else 0


def describe_config(cfg: Config) -> str:
    """Summary of the effective configuration for --check. Never includes a secret (webhook, URLs,
    phone number, keys)."""
    channels = {"discord": "Discord", "apprise": f"Apprise ({len(cfg.notify_urls)} URL(s))",
                "whatsapp": "WhatsApp (CallMeBot)"}
    names = [channels[c] for c in configured_channels(cfg)]
    lines = [
        f"Vendors: {vendor_names(cfg.vendors)}",
        f"Sources: {', '.join(dict.fromkeys(SOURCE_ALIASES.get(s, s) for s in cfg.sources))}",
    ]
    for key in cfg.vendors:
        products = products_for(cfg, key)
        lines.append(f"Watched products ({VENDORS_REGISTRY[key].name}): {', '.join(products) or 'all'}")
    installed = ", ".join(f"{name} {version}" for name, version in cfg.installed_versions.items())
    lines += [
        f"Installed versions: {installed or 'none (no version filter)'}",
        f"Minimum severity: {cfg.min_severity} (known exploited vulnerabilities are always notified)",
        f"Look-back window: {cfg.days_back} day(s)",
        f"Channels: {', '.join(names) or 'none'}" + (" [DRY_RUN: nothing is sent]" if cfg.dry_run else ""),
        f"Alert language: {cfg.language}",
        f"Summary message above: {cfg.digest_threshold or 'never'}",
        f"NVD API key: {'set' if cfg.nvd_api_key else 'not set'}",
        *([f"Cisco openVuln API: {'set' if cfg.cisco_client_id else 'not set'} (fixed releases for IOS, IOS XE, "
           "NX-OS, ASA, FTD, FMC, FXOS)"] if "cisco" in cfg.vendors else []),
        f"State file: {cfg.seen_file} (IDs kept "
        f"{str(cfg.seen_retention_days) + ' days' if cfg.seen_retention_days else 'forever'})",
        f"Mode: {'one scan' if not cfg.interval_minutes else f'one scan every {cfg.interval_minutes} minute(s)'}",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="security-monitor",
        description="Watches the security advisories of network, security and storage vendors (Fortinet, "
                    "Palo Alto Networks, Cisco, Synology, QNAP... see VENDORS) and sends alerts. Settings are "
                    "environment variables, see .env.example.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--check", action="store_true",
                        help="validate the configuration, print a summary without secrets and exit "
                             "(0 = valid, 2 = invalid); nothing is fetched or sent")
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    try:
        cfg = Config.from_env()
        if args.check:
            print(describe_config(cfg))
            print("[OK] Configuration is valid.")
            return 0
        if not cfg.interval_minutes:
            return run(cfg)
        print(f"[LOOP] Scanning every {cfg.interval_minutes} minute(s). Stop with Ctrl+C.")
        while True:
            try:
                run(cfg)
            except Exception as exc:  # one bad scan must not stop the loop (Docker); the message may hold a URL
                print(f"[ERROR] scan stopped by an unexpected error ({type(exc).__name__}); "
                      f"next scan in {cfg.interval_minutes} minute(s)")
                traceback.print_tb(exc.__traceback__, file=sys.stdout)
            time.sleep(cfg.interval_minutes * 60)
    except ConfigError as exc:
        print(f"[CONFIG] {exc}")
        return 2
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
