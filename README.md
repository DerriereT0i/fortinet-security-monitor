# Fortinet Security Monitor

[![Tests](https://github.com/guillaumemen/fortinet-security-monitor/actions/workflows/tests.yml/badge.svg)](https://github.com/guillaumemen/fortinet-security-monitor/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A small Python bot that watches the public [NVD](https://nvd.nist.gov/) database for new
**Fortinet CVEs** (FortiOS, FortiGate, FortiProxy, FortiWeb…) and posts an alert to a
**Discord** channel. It runs for free on a GitHub Actions schedule, with no server to maintain.

> **Not affiliated with Fortinet.** This is an independent community project. Fortinet,
> FortiGate, FortiOS and other product names are trademarks of Fortinet, Inc. Always check
> the official [FortiGuard PSIRT advisories](https://www.fortiguard.com/psirt) before acting.

## What it does

1. Queries the NVD CVE API 2.0 for Fortinet CVEs **updated** during the last few days
   (so a CVE scored by NVD a few days after publication is not missed).
2. Keeps only the products you watch and the severities you care about.
3. Posts one Discord embed per new CVE: severity, CVSS score, dates, affected products, references.
4. Remembers notified CVE IDs in `seen_cves.json`, so each CVE is announced once.
5. Optionally posts a short "scan OK" message when nothing new was found.

Example alert (fictitious data):

```
🔴 [CRITICAL] CVE-2099-0001
A flaw in FortiOS allows a remote unauthenticated attacker to ...
CVSS 9.8 · Published 2099-01-01 · Updated 2099-01-02
Products: Fortios
References: - [example](https://example.invalid/advisory)
```

## Quick start with GitHub Actions (recommended)

1. **Fork** this repository (or use it as a template).
2. In Discord, create a webhook: *Server settings → Integrations → Webhooks → New webhook*, then copy its URL.
3. In your fork, go to *Settings → Secrets and variables → Actions* and add:
   - secret `DISCORD_WEBHOOK`: the webhook URL (required);
   - secret `NVD_API_KEY`: a free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) (optional, higher rate limit);
   - variables (optional) from the table below, for example `MIN_SEVERITY=HIGH`.
4. Empty `seen_cves.json` (replace its content with `[]`) so you start from a clean state.
5. Open the *Actions* tab, enable workflows, and run **Fortinet CVE monitor** once by hand.

The workflow then runs twice a day (06:00 and 11:00 UTC; GitHub may start scheduled jobs late)
and commits the updated `seen_cves.json`.

## Running locally

Requires Python 3.10 or newer.

```bash
git clone https://github.com/guillaumemen/fortinet-security-monitor.git
cd fortinet-security-monitor
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env             # then edit .env
set -a; source .env; set +a      # load the variables (bash/zsh)
python monitor.py
```

To try it without a webhook, print the alerts instead of sending them:

```bash
DRY_RUN=true DAYS_BACK=7 SEEN_FILE=/tmp/seen.json python monitor.py
```

## Configuration

All settings are environment variables. See [`.env.example`](.env.example) for a commented example.

| Variable | Default | Description |
|---|---|---|
| `DISCORD_WEBHOOK` | *(required)* | Discord webhook URL. Not needed when `DRY_RUN=true`. |
| `NVD_API_KEY` | *(empty)* | Optional NVD API key. |
| `WATCHED_PRODUCTS` | main Fortinet products | Comma-separated names matched against the CVE description and CPE data, e.g. `FortiOS,FortiWeb`. |
| `MIN_SEVERITY` | `LOW` | Lowest severity to notify: `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`. |
| `DAYS_BACK` | `3` | Look-back window in days (1 to 120). |
| `NOTIFY_UNSCORED` | `false` | Also notify CVEs that NVD has not scored yet. When `false`, they are retried on later runs. |
| `SEND_OK_MESSAGE` | `true` | Post a "scan OK" message when nothing new is found. |
| `SEEN_FILE` | `seen_cves.json` | File that stores notified CVE IDs. |
| `DRY_RUN` | `false` | Print alerts instead of sending them. |

Exit codes: `0` success, `1` NVD or Discord error (the workflow run shows as failed), `2` invalid configuration.

## Development

```bash
pip install -r requirements-dev.txt
ruff check .
pytest
```

Tests use fake NVD and Discord responses; they never call the network.

## Limits

- The NVD is the only source. Its analysis can lag behind Fortinet's own advisories by several
  days, and CPE data (affected products) is often missing on recent CVEs.
- The product filter is a simple text match on the description and CPE strings: a CVE that only
  names an unlisted product will be skipped.
- Alerts are sent only to Discord.
- Without an API key the NVD allows about 5 requests per 30 seconds; the script waits between pages.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
