#!/usr/bin/env python3
"""
Fortinet Security Monitor.

Fetches recently published or updated Fortinet CVEs from the public NVD API,
enriches them (CISA KEV, FIRST EPSS, FortiGuard advisory) and posts the new ones
to Discord and/or any service supported by Apprise. Already notified CVEs are kept
in a small JSON file so that each CVE is announced once, plus once more if it is
later added to the CISA Known Exploited Vulnerabilities catalog.

Configuration is read from environment variables (see .env.example).
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import requests

__version__ = "1.1.0"

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
USER_AGENT = f"fortinet-security-monitor/{__version__} (+https://github.com/DerriereT0i/fortinet-security-monitor)"

DEFAULT_PRODUCTS = [
    "FortiOS", "FortiGate", "FortiManager", "FortiAnalyzer",
    "FortiSwitch", "FortiProxy", "FortiAP", "FortiClient",
    "FortiWeb", "FortiMail", "FortiSIEM",
]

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
NVD_PAGE_SIZE = 200
NVD_TIMEOUT = 60
NVD_ATTEMPTS = 3
NVD_BACKOFF_SECONDS = 15
NVD_RETRY_STATUS = {403, 429, 500, 502, 503, 504}  # NVD answers 403 when rate-limited
EPSS_BATCH = 100
DISCORD_MAX_RETRIES = 3
FORTIGUARD_RE = re.compile(r"https?://(?:www\.)?fortiguard\.com/psirt/(FG-IR-[0-9]{2}-[0-9]+)", re.IGNORECASE)


class ConfigError(Exception):
    """Raised when the configuration is missing or invalid."""


class NvdError(Exception):
    """Raised when the NVD API cannot be queried."""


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
        out[name.strip().lower().replace(" ", "_")] = version.strip()
    return out


@dataclass
class Config:
    webhook_url: str = ""
    notify_urls: list[str] = field(default_factory=list)
    products: list[str] = field(default_factory=lambda: list(DEFAULT_PRODUCTS))
    installed_versions: dict[str, str] = field(default_factory=dict)
    min_severity: str = "LOW"
    days_back: int = 3
    notify_unscored: bool = False
    send_ok_message: bool = True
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
        if not cfg.webhook_url and not cfg.notify_urls and not cfg.dry_run:
            raise ConfigError("set DISCORD_WEBHOOK and/or NOTIFY_URLS (or DRY_RUN=true to print alerts instead)")
        if cfg.notify_urls and not cfg.dry_run:
            try:
                import apprise  # noqa: F401
            except ImportError as exc:
                raise ConfigError("NOTIFY_URLS needs the optional 'apprise' package (pip install apprise)") from exc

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
        cfg.send_ok_message = _env_bool(env, "SEND_OK_MESSAGE", True)
        cfg.epss = _env_bool(env, "EPSS", True)
        cfg.seen_file = env.get("SEEN_FILE", "seen_cves.json").strip() or "seen_cves.json"
        cfg.nvd_api_key = env.get("NVD_API_KEY", "").strip()
        return cfg


# ── Seen store ────────────────────────────────────────────────────────────────
def load_seen(path: str) -> dict[str, dict]:
    """Load notified CVEs as {cve_id: {"notified": date, "kev": bool}}.

    The old format (a plain list of IDs) is still accepted.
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


# ── NVD API ───────────────────────────────────────────────────────────────────
def _nvd_get(session, params: dict, headers: dict, sleep=None) -> dict:
    """GET one NVD page, retrying on timeouts, connection errors, rate limits and 5xx errors.

    The NVD API is often slow or briefly unavailable. Raises NvdError after the last attempt.
    """
    sleep = sleep or time.sleep
    last_error = ""
    for attempt in range(NVD_ATTEMPTS):
        if attempt:
            wait = NVD_BACKOFF_SECONDS * attempt
            print(f"[WARN] NVD attempt {attempt}/{NVD_ATTEMPTS} failed ({last_error}), retrying in {wait}s")
            sleep(wait)
        try:
            r = session.get(NVD_URL, params=params, headers=headers, timeout=NVD_TIMEOUT)
        except (requests.Timeout, requests.ConnectionError) as exc:
            last_error = type(exc).__name__
            continue
        except requests.RequestException as exc:
            raise NvdError(f"NVD request failed: {exc}") from exc
        if r.status_code in NVD_RETRY_STATUS:
            last_error = f"HTTP {r.status_code}"
            continue
        try:
            r.raise_for_status()
            return r.json()
        except (requests.RequestException, ValueError) as exc:
            raise NvdError(f"NVD request failed: {exc}") from exc
    raise NvdError(f"NVD request failed after {NVD_ATTEMPTS} attempts: {last_error}")


def fetch_fortinet_cves(cfg: Config, now: datetime | None = None, session=requests,
                        sleep=None) -> list[dict]:
    """Return Fortinet CVEs modified during the last `cfg.days_back` days.

    The search uses the last-modified date, not the publication date, so a CVE
    that NVD scores (or that CISA adds to KEV) after publication is still picked up.
    Raises NvdError if the API cannot be queried.
    """
    sleep = sleep or time.sleep
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=cfg.days_back)
    headers = {"User-Agent": USER_AGENT}
    if cfg.nvd_api_key:
        headers["apiKey"] = cfg.nvd_api_key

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
        data = _nvd_get(session, params, headers, sleep)
        page = data.get("vulnerabilities", [])
        results.extend(page)
        total = int(data.get("totalResults", len(results)))
        start_index += len(page)
        if not page or start_index >= total:
            return results
        sleep(6 if not cfg.nvd_api_key else 1)  # NVD public rate limit


def parse_severity(cve_item: dict) -> tuple[str, float]:
    """Return (severity label, CVSS base score), preferring CVSS v4.0 > v3.1 > v3.0 > v2."""
    metrics = cve_item.get("cve", {}).get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        # Prefer the NVD "Primary" score, fall back to the first one (often the CNA's).
        entry = next((m for m in entries if m.get("type") == "Primary"), entries[0])
        cvss = entry.get("cvssData", {})
        score = float(cvss.get("baseScore", 0.0))
        severity = (cvss.get("baseSeverity") or entry.get("baseSeverity") or "").upper()
        if severity not in SEVERITY_ORDER:
            severity = severity_from_score(score)
        return severity, score
    return "UNKNOWN", 0.0


def severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def cpe_matches(cve_item: dict) -> list[dict]:
    """Return every cpeMatch entry of an NVD 2.0 item (configurations[].nodes[].cpeMatch[])."""
    out = []
    for config in cve_item.get("cve", {}).get("configurations", []):
        for node in config.get("nodes", []):
            out.extend(m for m in node.get("cpeMatch", []) if m.get("criteria"))
    return out


def cpe_criteria(cve_item: dict) -> list[str]:
    return [m["criteria"] for m in cpe_matches(cve_item)]


def affected_products(cve_item: dict) -> list[str]:
    products = set()
    for cpe in cpe_criteria(cve_item):
        parts = cpe.split(":")
        if len(parts) >= 5:
            products.add(parts[4].replace("_", " ").title())
    return sorted(products)


def is_watched(cve_item: dict, products: list[str]) -> bool:
    """True if the CVE mentions one of the watched products (description or CPE)."""
    if not products:
        return True
    cve = cve_item.get("cve", {})
    text = " ".join(d.get("value", "") for d in cve.get("descriptions", []))
    text = (text + " " + " ".join(cpe_criteria(cve_item))).lower()
    return any(p.lower() in text for p in products)


def should_notify(severity: str, cfg: Config) -> bool:
    if severity not in SEVERITY_ORDER:
        return cfg.notify_unscored
    return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[cfg.min_severity]


# ── Enrichment ────────────────────────────────────────────────────────────────
def kev_info(cve_item: dict) -> dict | None:
    """CISA KEV data that NVD embeds in the CVE, or None if not known exploited."""
    cve = cve_item.get("cve", {})
    if not cve.get("cisaExploitAdd"):
        return None
    return {
        "added": cve.get("cisaExploitAdd"),
        "due": cve.get("cisaActionDue"),
        "name": cve.get("cisaVulnerabilityName"),
    }


def fortiguard_advisory(cve_item: dict) -> tuple[str, str] | None:
    """Return (advisory ID, URL) of the FortiGuard PSIRT advisory, if referenced."""
    for ref in cve_item.get("cve", {}).get("references", []):
        m = FORTIGUARD_RE.match(ref.get("url", ""))
        if m:
            adv_id = m.group(1).upper()
            return adv_id, f"https://www.fortiguard.com/psirt/{adv_id}"
    return None


def fetch_epss(cve_ids: list[str], session=requests) -> dict[str, tuple[float, float]]:
    """Return {cve_id: (epss probability, percentile)} from FIRST. Never raises: EPSS is optional."""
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
            print(f"[WARN] EPSS lookup failed: {exc}")
    return out


# ── Version filter ────────────────────────────────────────────────────────────
def _vtuple(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"[0-9]+", version))


def _in_range(version: str, match: dict) -> bool:
    v = _vtuple(version)
    parts = match["criteria"].split(":")
    exact = parts[5] if len(parts) > 5 else "*"
    if exact not in ("*", "-", ""):
        return v == _vtuple(exact)
    bounds = (
        ("versionStartIncluding", lambda b: v >= b),
        ("versionStartExcluding", lambda b: v > b),
        ("versionEndIncluding", lambda b: v <= b),
        ("versionEndExcluding", lambda b: v < b),
    )
    for key, check in bounds:
        if match.get(key) and not check(_vtuple(match[key])):
            return False
    return True


def version_status(cve_item: dict, installed: dict[str, str]) -> str:
    """Compare the CVE's CPE ranges with the installed versions.

    Returns "affected", "not_affected", or "unknown" (no installed version given
    for the products in the CPE data, or no CPE data yet).
    """
    if not installed:
        return "unknown"
    relevant = []
    for match in cpe_matches(cve_item):
        parts = match["criteria"].split(":")
        if match.get("vulnerable", True) and len(parts) > 4 and parts[4].lower() in installed:
            relevant.append((parts[4].lower(), match))
    if not relevant:
        return "unknown"
    if any(_in_range(installed[product], match) for product, match in relevant):
        return "affected"
    return "not_affected"


# ── Alerts ────────────────────────────────────────────────────────────────────
@dataclass
class Alert:
    title: str
    body: str
    embed: dict | None = None


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def build_alert(cve_item: dict, epss: tuple[float, float] | None = None, version: str = "unknown",
                kev_update: bool = False, now: datetime | None = None) -> Alert:
    now = now or datetime.now(timezone.utc)
    cve = cve_item.get("cve", {})
    cve_id = cve.get("id", "N/A")
    desc = next(
        (d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"),
        "No description available.",
    )
    severity, score = parse_severity(cve_item)
    kev = kev_info(cve_item)
    advisory = fortiguard_advisory(cve_item)
    products = affected_products(cve_item)
    refs = cve.get("references", [])
    refs_text = "\n".join(f"- [{r.get('source', 'ref')}]({r.get('url', '')})" for r in refs[:3])

    prefix = f"{WARNING} NOW EXPLOITED " if kev_update else ""
    title = f"{prefix}{SEVERITY_EMOJI.get(severity, chr(0x26AA))} [{severity}] {cve_id}"
    fields = [
        ("CVSS", str(score) if severity != "UNKNOWN" else "not scored yet", True),
        ("EPSS", f"{epss[0]:.1%} (top {100 - epss[1] * 100:.1f}%)" if epss else "N/A", True),
        ("Published", cve.get("published", "")[:10] or "N/A", True),
    ]
    if kev:
        fields.append(("CISA KEV", f"{WARNING} Known exploited, added {kev['added']}, "
                                   f"fix due {kev['due'] or 'N/A'}", False))
    if version != "unknown":
        fields.append(("Your version", "AFFECTED" if version == "affected" else "not affected", True))
    if advisory:
        fields.append(("FortiGuard", f"[{advisory[0]}]({advisory[1]})", True))
    fields.append(("Products", ", ".join(products[:6]) or "N/A", False))
    fields.append(("References", refs_text or "None", False))

    color = 0x8B0000 if kev else SEVERITY_COLOR.get(severity, 0x808080)
    embed = {
        "title": title,
        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "description": _truncate(desc, 350),
        "color": color,
        "fields": [{"name": n, "value": _truncate(v, 1024), "inline": i} for n, v, i in fields],
        "footer": {"text": f"NVD API • {now.strftime('%Y-%m-%d %H:%M UTC')}"},
    }
    body = _truncate(desc, 350) + "\n" + "\n".join(f"{n}: {v}" for n, v, _ in fields[:-1])
    body += f"\nhttps://nvd.nist.gov/vuln/detail/{cve_id}"
    return Alert(title=title, body=body, embed=embed)


def post_discord(cfg: Config, payload: dict, session=requests, sleep=time.sleep) -> None:
    """Post a payload to the webhook, waiting and retrying when Discord rate-limits (HTTP 429)."""
    for _attempt in range(DISCORD_MAX_RETRIES + 1):
        r = session.post(cfg.webhook_url, json=payload, timeout=10)
        if r.status_code != 429:
            r.raise_for_status()
            return
        try:
            wait = float(r.json().get("retry_after", 1.0))
        except ValueError:
            wait = 1.0
        sleep(min(wait, 30.0))
    raise requests.HTTPError("Discord rate limit: too many retries")


def post_apprise(cfg: Config, alert: Alert) -> None:
    try:
        import apprise
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise ConfigError("NOTIFY_URLS needs the optional 'apprise' package (pip install apprise)") from exc
    apobj = apprise.Apprise()
    for url in cfg.notify_urls:
        apobj.add(url)
    if not apobj.notify(title=alert.title, body=alert.body):
        raise requests.RequestException("Apprise could not deliver the notification to every service")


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


# ── Main ──────────────────────────────────────────────────────────────────────
def run(cfg: Config, session=requests) -> int:
    """Run one scan. Returns the process exit code."""
    seen = load_seen(cfg.seen_file)
    try:
        cves = fetch_fortinet_cves(cfg, session=session)
    except NvdError as exc:
        print(f"[ERROR] {exc}")
        return 1
    print(f"[NVD] {len(cves)} Fortinet CVE(s) updated in the last {cfg.days_back} day(s).")

    to_send: list[tuple[dict, str, bool]] = []  # (item, version status, kev update)
    skipped = 0
    for item in cves:
        cve_id = item.get("cve", {}).get("id", "")
        if not cve_id:
            continue
        if cve_id in seen:
            # Already notified: alert again only if it became known exploited since.
            if kev_info(item) and not seen[cve_id].get("kev"):
                to_send.append((item, version_status(item, cfg.installed_versions), True))
            else:
                skipped += 1
            continue
        if not is_watched(item, cfg.products):
            print(f"[SKIP] {cve_id}: product not watched")
            skipped += 1
            continue
        severity, _score = parse_severity(item)
        if not should_notify(severity, cfg):
            print(f"[SKIP] {cve_id}: severity {severity} below threshold")
            skipped += 1
            continue
        version = version_status(item, cfg.installed_versions)
        if version == "not_affected":
            print(f"[SKIP] {cve_id}: installed version not affected")
            skipped += 1
            continue
        to_send.append((item, version, False))

    epss = fetch_epss([i["cve"]["id"] for i, _, _ in to_send], session=session) if cfg.epss and to_send else {}

    new_count = errors = 0
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for item, version, kev_update in to_send:
        cve_id = item["cve"]["id"]
        alert = build_alert(item, epss.get(cve_id), version, kev_update)
        try:
            send_alert(cfg, alert, session=session)
        except requests.RequestException as exc:
            print(f"[ERROR] notification for {cve_id}: {exc}")
            errors += 1
            continue
        entry = seen.setdefault(cve_id, {"notified": today})
        entry["kev"] = bool(kev_info(item))
        new_count += 1
        print(f"[OK] Notified {cve_id}{' (now in KEV)' if kev_update else ''}")
        time.sleep(0 if cfg.dry_run else 1)

    save_seen(cfg.seen_file, seen)
    print(f"\nSummary: {new_count} notified, {skipped} skipped, {errors} error(s).")

    if new_count == 0 and errors == 0 and cfg.send_ok_message:
        title = (f"✅ Fortinet scan OK: no new CVE in the last {cfg.days_back} day(s) "
                 f"({len(seen)} CVE tracked).")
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
