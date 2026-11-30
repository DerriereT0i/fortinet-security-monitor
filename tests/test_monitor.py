"""Tests for monitor.py. All network calls are faked: no request leaves the machine."""

import json
from datetime import datetime, timezone

import pytest
import requests

import monitor
from monitor import Config, ConfigError


def make_item(cve_id="CVE-2099-0001", desc="A flaw in FortiOS allows...", severity="CRITICAL",
              score=9.8, cpes=None, metric_key="cvssMetricV31"):
    metrics = {}
    if severity:
        metrics[metric_key] = [{"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": severity}}]
    return {"cve": {
        "id": cve_id,
        "published": "2099-01-01T00:00:00.000",
        "lastModified": "2099-01-02T00:00:00.000",
        "descriptions": [{"lang": "en", "value": desc}],
        "metrics": metrics,
        "configurations": [{"nodes": [{"cpeMatch": [{"criteria": c} for c in (cpes or [])]}]}],
        "references": [{"source": "example", "url": "https://example.invalid/advisory"}],
    }}


class FakeResponse:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self._payload = payload or {}

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


class FakeSession:
    def __init__(self, get_responses=(), post_responses=()):
        self.get_responses = list(get_responses)
        self.post_responses = list(post_responses)
        self.gets, self.posts = [], []

    def get(self, url, params=None, headers=None, timeout=None):
        self.gets.append(params)
        resp = self.get_responses.pop(0)
        if isinstance(resp, Exception):
            raise resp
        return resp

    def post(self, url, json=None, timeout=None):
        self.posts.append(json)
        return self.post_responses.pop(0) if self.post_responses else FakeResponse(204)


@pytest.fixture
def cfg(tmp_path):
    return Config(webhook_url="https://discord.invalid/webhook", seen_file=str(tmp_path / "seen.json"))


# ── Config ────────────────────────────────────────────────────────────────────
def test_config_requires_webhook():
    with pytest.raises(ConfigError):
        Config.from_env({})


def test_config_dry_run_without_webhook():
    assert Config.from_env({"DRY_RUN": "true"}).dry_run is True


def test_config_parses_values():
    cfg = Config.from_env({
        "DISCORD_WEBHOOK": "https://discord.invalid/x",
        "WATCHED_PRODUCTS": "FortiOS, FortiWeb",
        "MIN_SEVERITY": "high",
        "DAYS_BACK": "7",
        "SEND_OK_MESSAGE": "false",
    })
    assert cfg.products == ["FortiOS", "FortiWeb"]
    assert cfg.min_severity == "HIGH"
    assert cfg.days_back == 7
    assert cfg.send_ok_message is False


@pytest.mark.parametrize("env", [
    {"MIN_SEVERITY": "SEVERE"}, {"DAYS_BACK": "abc"}, {"DAYS_BACK": "500"}, {"DRY_RUN": "maybe"},
])
def test_config_rejects_bad_values(env):
    with pytest.raises(ConfigError):
        Config.from_env({"DISCORD_WEBHOOK": "https://discord.invalid/x", **env})


# ── Parsing ───────────────────────────────────────────────────────────────────
def test_cpe_read_from_nvd2_nodes():
    item = make_item(cpes=["cpe:2.3:o:fortinet:fortios:7.4.0:*:*:*:*:*:*:*"])
    assert monitor.affected_products(item) == ["Fortios"]


def test_is_watched_matches_cpe_only():
    item = make_item(desc="Generic description", cpes=["cpe:2.3:a:fortinet:fortiweb:7.0:*:*:*:*:*:*:*"])
    assert monitor.is_watched(item, ["FortiWeb"])
    assert not monitor.is_watched(item, ["FortiMail"])


def test_parse_severity_v2_computed():
    item = make_item(severity="", metric_key="cvssMetricV2")
    item["cve"]["metrics"] = {"cvssMetricV2": [{"cvssData": {"baseScore": 7.5}}]}
    assert monitor.parse_severity(item) == ("HIGH", 7.5)


def test_parse_severity_unscored():
    assert monitor.parse_severity(make_item(severity=None)) == ("UNKNOWN", 0.0)


def test_should_notify_threshold(cfg):
    cfg.min_severity = "HIGH"
    assert monitor.should_notify("CRITICAL", cfg)
    assert not monitor.should_notify("MEDIUM", cfg)
    assert not monitor.should_notify("UNKNOWN", cfg)
    cfg.notify_unscored = True
    assert monitor.should_notify("UNKNOWN", cfg)


def test_build_embed_limits():
    embed = monitor.build_embed(make_item(desc="x" * 2000), now=datetime(2099, 1, 1, tzinfo=timezone.utc))
    assert len(embed["description"]) == 350
    assert embed["title"].endswith("[CRITICAL] CVE-2099-0001")


# ── NVD ───────────────────────────────────────────────────────────────────────
def test_fetch_uses_last_modified_and_paginates(cfg, monkeypatch):
    monkeypatch.setattr(monitor.time, "sleep", lambda s: None)
    session = FakeSession(get_responses=[
        FakeResponse(payload={"totalResults": 2, "vulnerabilities": [make_item("CVE-2099-0001")]}),
        FakeResponse(payload={"totalResults": 2, "vulnerabilities": [make_item("CVE-2099-0002")]}),
    ])
    items = monitor.fetch_fortinet_cves(cfg, session=session)
    assert [i["cve"]["id"] for i in items] == ["CVE-2099-0001", "CVE-2099-0002"]
    assert "lastModStartDate" in session.gets[0]
    assert session.gets[1]["startIndex"] == 1


def test_fetch_error_raises(cfg):
    session = FakeSession(get_responses=[requests.ConnectionError("down")])
    with pytest.raises(monitor.NvdError):
        monitor.fetch_fortinet_cves(cfg, session=session)


# ── Discord ───────────────────────────────────────────────────────────────────
def test_post_retries_on_rate_limit(cfg):
    waits = []
    session = FakeSession(post_responses=[FakeResponse(429, {"retry_after": 0.5}), FakeResponse(204)])
    monitor.post_discord(cfg, {"content": "x"}, session=session, sleep=waits.append)
    assert waits == [0.5]
    assert len(session.posts) == 2


# ── run() ─────────────────────────────────────────────────────────────────────
def test_run_nvd_failure_sends_no_ok_message(cfg):
    session = FakeSession(get_responses=[requests.ConnectionError("down")])
    assert monitor.run(cfg, session=session) == 1
    assert session.posts == []


def test_run_notifies_once_and_saves(cfg, monkeypatch):
    monkeypatch.setattr(monitor.time, "sleep", lambda s: None)
    payload = {"totalResults": 2, "vulnerabilities": [
        make_item("CVE-2099-0001"),
        make_item("CVE-2099-0002", desc="Unrelated vendor product", cpes=[]),
    ]}
    session = FakeSession(get_responses=[FakeResponse(payload=payload)])
    assert monitor.run(cfg, session=session) == 0
    assert len(session.posts) == 1 and "embeds" in session.posts[0]
    with open(cfg.seen_file, encoding="utf-8") as f:
        assert json.load(f) == ["CVE-2099-0001"]

    # Second run: already seen, so only the "scan OK" message is sent.
    session = FakeSession(get_responses=[FakeResponse(payload=payload)])
    assert monitor.run(cfg, session=session) == 0
    assert len(session.posts) == 1 and "content" in session.posts[0]


def test_unscored_cve_is_retried_later(cfg, monkeypatch):
    monkeypatch.setattr(monitor.time, "sleep", lambda s: None)
    cfg.send_ok_message = False
    session = FakeSession(get_responses=[FakeResponse(payload={
        "totalResults": 1, "vulnerabilities": [make_item(severity=None)]})])
    monitor.run(cfg, session=session)
    assert session.posts == []
    assert monitor.load_seen(cfg.seen_file) == set()
