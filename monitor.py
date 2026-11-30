#!/usr/bin/env python3
"""
Fortinet Security Monitor.

Fetches recently published or updated Fortinet CVEs from the public NVD API
and posts the new ones to a Discord webhook. Already notified CVE IDs are kept
in a small JSON file so that each CVE is announced only once.

Configuration is read from environment variables (see .env.example).
"""

from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import requests

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
USER_AGENT = "fortinet-security-monitor (+https://github.com/guillaumemen/fortinet-security-monitor)"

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

NVD_PAGE_SIZE = 200
DISCORD_MAX_RETRIES = 3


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


@dataclass
class Config:
    webhook_url: str = ""
    products: list[str] = field(default_factory=lambda: list(DEFAULT_PRODUCTS))
    min_severity: str = "LOW"
    days_back: int = 3
    notify_unscored: bool = False
    send_ok_message: bool = True
    seen_file: str = "seen_cves.json"
    nvd_api_key: str = ""
    dry_run: bool = False

    @classmethod
    def from_env(cls, env: dict | None = None) -> Config:
        env = dict(os.environ if env is None else env)
        cfg = cls()
        cfg.dry_run = _env_bool(env, "DRY_RUN", False)
        cfg.webhook_url = env.get("DISCORD_WEBHOOK", "").strip()
        if not cfg.webhook_url and not cfg.dry_run:
            raise ConfigError("DISCORD_WEBHOOK is not set (or set DRY_RUN=true to print alerts instead)")

        products = env.get("WATCHED_PRODUCTS", "").strip()
        if products:
            cfg.products = [p.strip() for p in products.split(",") if p.strip()]

        min_sev = env.get("MIN_SEVERITY", "LOW").strip().upper() or "LOW"
        if min_sev not in SEVERITY_ORDER:
            raise ConfigError(f"MIN_SEVERITY must be one of {', '.join(SEVERITY_ORDER)}, got '{min_sev}'")
        cfg.min_severity = min_sev

        days = env.get("DAYS_BACK", "3").strip() or "3"
        try:
            cfg.days_back = int(days)
        except ValueError as exc:
            raise ConfigError(f"DAYS_BACK must be an integer, got '{days}'") from exc
        if not 1 <= cfg.days_back <= 120:
            raise ConfigError("DAYS_BACK must be between 1 and 120 (NVD limit)")

        cfg.notify_unscored = _env_bool(env, "NOTIFY_UNSCORED", False)
        cfg.send_ok_message = _env_bool(env, "SEND_OK_MESSAGE", True)
        cfg.seen_file = env.get("SEEN_FILE", "seen_cves.json").strip() or "seen_cves.json"
        cfg.nvd_api_key = env.get("NVD_API_KEY", "").strip()
        return cfg


# ── Cache ─────────────────────────────────────────────────────────────────────
def load_seen(path: str) -> set[str]:
    if not os.path.exists(path):
        return set()
    with open(path, encoding="utf-8") as f:
        return set(json.load(f))


def save_seen(path: str, seen: set[str]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(sorted(seen), f, indent=2)
        f.write("\n")


# ── NVD API ───────────────────────────────────────────────────────────────────
def fetch_fortinet_cves(cfg: Config, now: datetime | None = None, session=requests) -> list[dict]:
    """Return Fortinet CVEs modified during the last `cfg.days_back` days.

    The search uses the last-modified date, not the publication date, so a CVE
    that NVD scores a few days after publication is still picked up.
    Raises NvdError if the API cannot be queried.
    """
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
        try:
            r = session.get(NVD_URL, params=params, headers=headers, timeout=30)
            r.raise_for_status()
            data = r.json()
        except (requests.RequestException, ValueError) as exc:
            raise NvdError(f"NVD request failed: {exc}") from exc

        page = data.get("vulnerabilities", [])
        results.extend(page)
        total = int(data.get("totalResults", len(results)))
        start_index += len(page)
        if not page or start_index >= total:
            return results
        time.sleep(6 if not cfg.nvd_api_key else 1)  # NVD public rate limit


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


def cpe_criteria(cve_item: dict) -> list[str]:
    """Return every CPE string of an NVD 2.0 item (configurations[].nodes[].cpeMatch[])."""
    out = []
    for config in cve_item.get("cve", {}).get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                criteria = match.get("criteria")
                if criteria:
                    out.append(criteria)
    return out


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


# ── Discord ───────────────────────────────────────────────────────────────────
def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def build_embed(cve_item: dict, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    cve = cve_item.get("cve", {})
    cve_id = cve.get("id", "N/A")
    desc = next(
        (d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"),
        "No description available.",
    )
    severity, score = parse_severity(cve_item)
    refs = cve.get("references", [])
    refs_text = "\n".join(f"- [{r.get('source', 'ref')}]({r.get('url', '')})" for r in refs[:3])
    products = affected_products(cve_item)

    return {
        "title": f"{SEVERITY_EMOJI.get(severity, chr(0x26AA))} [{severity}] {cve_id}",
        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "description": _truncate(desc, 350),
        "color": SEVERITY_COLOR.get(severity, 0x808080),
        "fields": [
            {"name": "CVSS", "value": str(score) if severity != "UNKNOWN" else "not scored yet", "inline": True},
            {"name": "Published", "value": cve.get("published", "")[:10] or "N/A", "inline": True},
            {"name": "Updated", "value": cve.get("lastModified", "")[:10] or "N/A", "inline": True},
            {"name": "Products", "value": _truncate(", ".join(products[:6]) or "N/A", 1024), "inline": False},
            {"name": "References", "value": _truncate(refs_text or "None", 1024), "inline": False},
        ],
        "footer": {"text": f"NVD API • {now.strftime('%Y-%m-%d %H:%M UTC')}"},
    }


def post_discord(cfg: Config, payload: dict, session=requests, sleep=time.sleep) -> None:
    """Post a payload to the webhook, waiting and retrying when Discord rate-limits (HTTP 429)."""
    if cfg.dry_run:
        print("[DRY RUN] " + json.dumps(payload)[:500])
        return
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

    new_count = skipped = errors = 0
    for item in cves:
        cve_id = item.get("cve", {}).get("id", "")
        if not cve_id or cve_id in seen:
            skipped += 1
            continue
        if not is_watched(item, cfg.products):
            print(f"[SKIP] {cve_id}: product not watched")
            skipped += 1
            continue
        severity, score = parse_severity(item)
        if not should_notify(severity, cfg):
            print(f"[SKIP] {cve_id}: severity {severity} below threshold")
            skipped += 1
            continue
        try:
            post_discord(cfg, {"embeds": [build_embed(item)]}, session=session)
        except requests.RequestException as exc:
            print(f"[ERROR] Discord for {cve_id}: {exc}")
            errors += 1
            continue
        seen.add(cve_id)
        new_count += 1
        print(f"[OK] Notified {cve_id} ({severity} {score})")
        time.sleep(0 if cfg.dry_run else 1)

    save_seen(cfg.seen_file, seen)
    print(f"\nSummary: {new_count} notified, {skipped} skipped, {errors} error(s).")

    if new_count == 0 and errors == 0 and cfg.send_ok_message:
        try:
            post_discord(cfg, {"content": (
                f"✅ **Fortinet scan OK**: no new CVE in the last {cfg.days_back} day(s) "
                f"({len(seen)} CVE tracked)."
            )}, session=session)
        except requests.RequestException as exc:
            print(f"[ERROR] Discord summary: {exc}")
            errors += 1
    return 1 if errors else 0


def main() -> int:
    try:
        cfg = Config.from_env()
    except ConfigError as exc:
        print(f"[CONFIG] {exc}")
        return 2
    return run(cfg)


if __name__ == "__main__":
    sys.exit(main())
