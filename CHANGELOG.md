# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [semantic versioning](https://semver.org/).

## [Unreleased]

### Added
- New alert layout: readable title (severity, product, advisory title), **"What to do"** line with the fixed
  version for your branch (from Fortinet's remediation data), exploited banner, one-line scores, links.
- Alerts in English or French (`ALERT_LANGUAGE`).
- One summary message when many advisories arrive at once (`DIGEST_THRESHOLD`, default 5); KEV alerts stay separate.
- Markdown formatting for Apprise channels (HTML e-mail, Telegram, ntfy…) and WhatsApp bold text.
- FortiGuard PSIRT RSS + CSAF advisories as the main source: alerts the day Fortinet publishes, one alert per
  advisory with all its CVEs, exact affected version ranges (`SOURCES`, NVD as automatic fallback).
- CISA KEV read directly from CISA; Fortinet CVEs newly added to KEV are alerted even if old (details from CVE.org).
- Documentation site (GitHub Pages): step-by-step setup guides in English and French for every app
  (WhatsApp, Telegram, ntfy, e-mail, Discord, Slack, Teams, Home Assistant, Signal) and an offline configurator.
- WhatsApp notifications through the CallMeBot gateway (`CALLMEBOT_PHONE`, `CALLMEBOT_APIKEY`).
- `FortiGate` accepted as an alias of FortiOS in `INSTALLED_VERSIONS`.

### Changed
- Quiet by default: `SEND_OK_MESSAGE` now defaults to `false`, so a message is sent only when a vulnerability is detected.
- Known exploited (KEV) vulnerabilities bypass `MIN_SEVERITY`.
- Error messages never include the Discord webhook URL.
- New dependency: `defusedxml` (safe XML parsing).

### Fixed
- NVD requests are retried up to 3 times (timeouts, connection errors, HTTP 403/429/5xx) with a longer 60 s timeout.

### Changed
- Repository links now point to `DerriereT0i/fortinet-security-monitor` (the account was renamed).

## [1.1.0] - 2026-11-30

### Added
- CISA KEV flag in alerts, and a second alert when an already notified CVE becomes known exploited.
- FIRST EPSS exploitation probability in alerts (`EPSS=false` to disable).
- Direct link to the FortiGuard PSIRT advisory when NVD references it.
- Notifications to e-mail, Slack, Teams, Telegram, ntfy, Matrix, Home Assistant and more through Apprise (`NOTIFY_URLS`).
- Installed-version filter (`INSTALLED_VERSIONS=FortiOS=7.4.3`) based on NVD CPE version ranges.
- pip package with the `fortinet-monitor` command, Docker image, docker-compose file and loop mode (`INTERVAL_MINUTES`).
- Dependabot, CodeQL, OpenSSF Scorecard, actions pinned by commit SHA, Docker build in CI.
- Issue and pull request templates, code of conduct, this changelog.

### Changed
- `seen_cves.json` now stores the notification date and KEV status of each CVE (the old list format is still read).

## [1.0.0] - 2026-11-30

### Added
- MIT license, README, contributing and security policies, example configuration.
- Configuration through environment variables, `DRY_RUN` mode, optional NVD API key.
- pytest suite and GitHub Actions CI (ruff + pytest).

### Fixed
- Affected products were never read (NVD 2.0 CPE structure).
- CVEs scored by NVD more than 3 days after publication were never notified (search now uses the last-modified date, with pagination).
- "Scan OK" was posted even when the NVD request failed.
- Discord rate limits (HTTP 429) are now retried; a missing webhook gives a clear error.
