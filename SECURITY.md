# Security policy

## Reporting a vulnerability in this project

Please do **not** open a public issue. Use GitHub's private
[vulnerability reporting](https://github.com/DerriereT0i/fortinet-security-monitor/security/advisories/new)
instead. You should get a first answer within 7 days.

Only the latest version on the `main` branch is supported.

## Vulnerabilities in the products it watches

This project is not affiliated with Fortinet, Ubiquiti or Synology. It only relays public information: each
vendor's own security advisories as its main source, the NVD as a fallback, the CISA KEV catalog, CVE.org records
and FIRST EPSS scores.
Report a vulnerability in a product to its vendor. Their security pages:
[Fortinet PSIRT](https://www.fortiguard.com/psirt),
[Ubiquiti security bulletins](https://community.ui.com/releases?tags=security),
[Synology security advisories](https://www.synology.com/security/advisory).

## Keeping your secrets safe

Store `DISCORD_WEBHOOK`, `NOTIFY_URLS`, `CALLMEBOT_PHONE`, `CALLMEBOT_APIKEY` and `NVD_API_KEY` as GitHub Actions secrets or in a local `.env`
file (ignored by git). If a webhook URL leaks, delete it in Discord and create a new one.
